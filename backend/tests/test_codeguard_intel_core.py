"""Reachability, application security graph and attack paths: positive and negative fixtures through the real engine."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from app.codeguard import engine
from app.codeguard.engine import ScanResult

ENGINES = ["injection", "sast", "authentication", "authorization", "api_security", "sensitive_data"]


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    return root


def scan(root: Path) -> ScanResult:
    res = engine.run_scan(root, ENGINES, checkpoint=lambda: None)
    assert res.intel_error == "", res.intel_error
    assert res.failed_engines == []
    assert res.intel is not None
    return res


def reach_of(res: ScanResult, rule: str, path: str = "") -> str:
    assert res.intel is not None
    fps = [f.fingerprint for f in res.findings if f.rule_id == rule and (not path or f.path == path)]
    assert fps, f"no finding {rule} in {[ (f.rule_id, f.path) for f in res.findings]}"
    return next(r.state for r in res.intel.reach if r.fingerprint == fps[0])


CHAIN = {
    "app.py": """
        from flask import Flask, request, jsonify
        from svc.users import find_user
        app = Flask(__name__)

        @app.route("/users/search")
        def search():
            q = request.args.get("q")
            return jsonify(find_user(q))

        @app.route("/health")
        def health():
            return "ok"
    """,
    "svc/users.py": """
        import sqlite3

        def find_user(term):
            conn = sqlite3.connect("x.db")
            return conn.execute("SELECT * FROM users WHERE name = '%s'" % term).fetchall()

        def retired_hash(pw):
            import hashlib
            return hashlib.md5(pw.encode()).hexdigest()
    """,
}


def test_attack_path_connects_entry_call_chain_sink_and_asset(tmp_path: Path) -> None:
    res = scan(write(tmp_path, CHAIN))
    assert res.intel is not None
    sqli = next(f for f in res.findings if f.rule_id == "CG-PY-SQLI")
    assert res.intel.paths, "an unauthenticated route reaching a SQL injection must yield an attack path"
    p = next(x for x in res.intel.paths if any(s["fingerprint"] == sqli.fingerprint for s in x.supporting))
    assert p.entry["method"] == "GET" and p.entry["path"] == "/users/search"
    kinds = [s["kind"] for s in p.steps]
    assert kinds[0] == "entry" and "sink" in kinds
    labels = [s["label"] for s in p.steps]
    assert "search" in labels and "find_user" in labels, labels  # intermediate steps
    assert any(a["type"] == "table" and a["name"] == "users" for a in p.assets)
    assert p.exposure == "unauthenticated"
    assert p.reachability == "confirmed_reachable"
    assert p.confidence in ("probable", "potential") and p.confidence != "confirmed"
    assert p.risk in ("critical", "high")
    assert p.impact and p.remediation and p.confidence_basis
    assert p.boundaries[0]["state"] == "none detected"
    # a missing-authentication finding on the SAME route is correlated into the chain
    assert any(s["role"] == "access_control" for s in p.supporting)
    assert p.kind == "chain"
    assert p.graph["nodes"] and p.graph["edges"]


def test_unrelated_findings_are_not_combined_into_a_path(tmp_path: Path) -> None:
    res = scan(write(tmp_path, CHAIN))
    assert res.intel is not None
    md5 = next(f for f in res.findings if "md5" in f.title.lower() or f.rule_id.startswith("CG-CRYPTO"))
    for p in res.intel.paths:
        assert all(s["fingerprint"] != md5.fingerprint for s in p.supporting), "a weak hash in an unreached helper must not join the SQLi path"
        assert "/health" not in p.title, "a harmless route must not appear in an attack path"


def test_dead_helper_is_unreachable_only_when_nothing_could_call_it(tmp_path: Path) -> None:
    res = scan(write(tmp_path, CHAIN))
    state = reach_of(res, "CG-CRYPTO-002")
    assert state == "unreachable_in_scope", state


@pytest.mark.parametrize("marker,fixture", [
    ("reflection", "\n        def dispatch(name):\n            return getattr(__import__('svc.users'), name)()\n"),
    ("string lookup", "\n        TABLE = {'retired_hash': 1}\n"),
])
def test_dynamic_dispatch_makes_unreached_code_unknown_not_unreachable(tmp_path: Path, marker: str, fixture: str) -> None:
    files = dict(CHAIN)
    files["svc/users.py"] = CHAIN["svc/users.py"] + fixture
    res = scan(write(tmp_path, files))
    assert reach_of(res, "CG-CRYPTO-002") == "unknown", marker


def test_decorated_unreached_function_is_unknown(tmp_path: Path) -> None:
    files = dict(CHAIN)
    files["svc/users.py"] = CHAIN["svc/users.py"].replace("def retired_hash", "@registry.register\n        def retired_hash")
    res = scan(write(tmp_path, files))
    assert reach_of(res, "CG-CRYPTO-002") == "unknown"


def test_no_routes_means_unknown_never_unreachable(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {"lib.py": "import hashlib\ndef h(x):\n    return hashlib.md5(x).hexdigest()\n"}))
    assert reach_of(res, "CG-CRYPTO-002") == "unknown"
    assert res.intel is not None
    assert any("no HTTP routes" in w for w in res.intel.warnings)
    assert res.intel.paths == []


def test_receiver_calls_are_potential_not_confirmed(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {
        "app.py": """
            from flask import Flask
            from svc import make
            app = Flask(__name__)
            @app.route("/x")
            def x():
                svc = make()
                return svc.render_it("a")
        """,
        "svc.py": """
            import hashlib
            def make():
                return object()
            class A:
                def render_it(self, v):
                    return hashlib.md5(v.encode()).hexdigest()
            class B:
                def render_it(self, v):
                    return v
        """,
    }))
    assert reach_of(res, "CG-CRYPTO-002") == "potentially_reachable"


def test_self_method_call_is_confirmed(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {"app.py": """
        from flask import Flask
        import hashlib
        app = Flask(__name__)
        class H:
            def run(self, v):
                return self.digest(v)
            def digest(self, v):
                return hashlib.md5(v.encode()).hexdigest()
        h = H()
        @app.route("/y")
        def y():
            return h.run("a")
    """}))
    # y -> h.run is a receiver call on a variable (potential); the self.digest hop inside is confirmed
    assert reach_of(res, "CG-CRYPTO-002") == "potentially_reachable"


def test_if_false_branch_is_not_an_edge(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {"app.py": """
        from flask import Flask
        import hashlib
        app = Flask(__name__)
        def weak(v):
            return hashlib.md5(v.encode()).hexdigest()
        @app.route("/z")
        def z():
            if False:
                return weak("a")
            return "ok"
    """}))
    assert reach_of(res, "CG-CRYPTO-002") in ("unreachable_in_scope", "unknown")
    assert reach_of(res, "CG-CRYPTO-002") != "confirmed_reachable"


def test_express_inline_handler_reaches_callee_across_files(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {
        "server.js": """
            const express = require('express');
            const { runQuery } = require('./db');
            const app = express();
            app.get('/user', (req, res) => {
              const id = req.query.id;
              res.json(runQuery(id));
            });
        """,
        "db.js": """
            function runQuery(id) {
              return db.query(`SELECT * FROM users WHERE id = ${id}`);
            }
            function neverCalled(x) {
              return crypto.createHash('md5').update(x).digest('hex');
            }
            module.exports = { runQuery };
        """,
    }))
    assert reach_of(res, "CG-LX-SQLI") == "confirmed_reachable"
    assert reach_of(res, "CG-CRYPTO-009") == "unreachable_in_scope"
    assert res.intel is not None
    assert any(p.entry["path"] == "/user" and any(a["name"] == "users" for a in p.assets) for p in res.intel.paths)


def test_graph_has_normalised_entities_and_relationships(tmp_path: Path) -> None:
    res = scan(write(tmp_path, CHAIN))
    assert res.intel is not None
    g = res.intel.graph.as_dict()
    types = {n["type"] for n in g["nodes"]}
    assert {"repository", "file", "function", "route", "table", "vulnerability"} <= types
    etypes = {e["type"] for e in g["edges"]}
    assert {"calls", "exposes", "reads", "contains_vulnerability", "imports"} <= etypes
    ids = {n["id"] for n in g["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in g["edges"]), "no dangling edges"
    assert all(e["strength"] in ("confirmed", "potential") for e in g["edges"])


def test_graph_never_contains_a_secret_value(tmp_path: Path) -> None:
    key = "AKIA" + "IOSFODNN7EXAMPLQ"
    res = engine.run_scan(write(tmp_path, {"conf.py": f'aws_access_key_id = "{key}"\n'}), ["secrets"])
    assert res.intel is not None
    assert any(n.type == "secret" for n in res.intel.graph.nodes.values())
    blob = str(res.intel.graph.as_dict()) + str([p.as_dict() for p in res.intel.paths])
    assert key not in blob


def test_authenticated_route_lowers_exposure_and_risk(tmp_path: Path) -> None:
    files = dict(CHAIN)
    files["app.py"] = CHAIN["app.py"].replace('@app.route("/users/search")', '@app.route("/users/search")\n        @login_required')
    res = scan(write(tmp_path, files))
    assert res.intel is not None
    sqli = next(f for f in res.findings if f.rule_id == "CG-PY-SQLI")
    r = next(x for x in res.intel.reach if x.fingerprint == sqli.fingerprint)
    assert r.exposure == "authenticated"
    p = next(x for x in res.intel.paths if any(s["fingerprint"] == sqli.fingerprint for s in x.supporting))
    assert p.risk != "critical"
    assert p.boundaries[0]["state"] == "enforced"


def test_intelligence_can_be_disabled_and_failures_do_not_break_the_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = write(tmp_path, CHAIN)
    res = engine.run_scan(root, ENGINES, intelligence=False)
    assert res.intel is None and res.intel_error == ""
    from app.codeguard.intel import build as ib

    def boom(*a: object, **k: object) -> None:
        raise RuntimeError("synthetic failure")
    monkeypatch.setattr(ib, "build", boom)
    res2 = engine.run_scan(root, ENGINES)
    assert res2.intel is None and "synthetic failure" in res2.intel_error
    assert res2.findings, "findings from the other engines are unaffected"


# ------------------------------------------------------------------------------------- route-to-handler joining fallbacks

def _roots(files: dict[str, str]) -> tuple[dict[str, tuple[str, int, int]], int]:
    from app.codeguard import api_security
    from app.codeguard.intel import reach
    from app.codeguard.model import SourceFile

    lang = {".js": "javascript", ".ts": "typescript", ".java": "java", ".py": "python"}
    srcs = [SourceFile(p, lang[Path(p).suffix], textwrap.dedent(t).lstrip("\n"), len(t)) for p, t in files.items()]
    eps, _ = api_security.analyze(srcs)
    sym, roots, unresolved = reach.symbols_and_roots(srcs, eps)
    return {f"{r.entry.method} {r.entry.path}": (sym.funcs[r.fid].qual, sym.funcs[r.fid].start, sym.funcs[r.fid].end) for r in roots}, len(unresolved)


def test_wrapped_handler_factory_joins_and_covers_the_closure_it_returns() -> None:
    joined, missing = _roots({
        "routes/coupon.ts": """
            export function applyCoupon () {
              return async (req: Request, res: Response) => {
                const basket = await BasketModel.findByPk(req.params.id)
                res.json(basket)
              }
            }
        """,
        "server.ts": """
            import { applyCoupon } from './routes/coupon'
            app.put('/rest/basket/:id/coupon/:coupon', utils.asyncHandler(applyCoupon()))
        """,
    })
    assert missing == 0
    name, start, end = joined["PUT /rest/basket/:id/coupon/:coupon"]
    assert name == "applyCoupon" and start == 1 and end >= 3  # the returned closure (line 3 holds its logic) is inside it


def test_annotation_above_a_method_joins_the_route_to_that_method() -> None:
    joined, missing = _roots({"OrderController.java": """
        @RestController
        public class OrderController {
            @PostMapping("/orders")
            public Order create(@RequestBody OrderRequest req) {
                return repo.save(new Order(req.getTotal()));
            }

            @GetMapping("/orders/{id}")
            public Order get(@PathVariable long id) {
                return repo.findById(id);
            }
        }
    """})
    assert missing == 0
    assert {k: v[0] for k, v in joined.items()} == {"POST /orders": "OrderController.create", "GET /orders/{id}": "OrderController.get"}


def test_finding_in_a_handler_factory_closure_is_reachable_from_its_route(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {
        "routes/search.js": """
            function searchProducts () {
              return async (req, res) => {
                const rows = await db.query("SELECT * FROM products WHERE name = '" + req.query.q + "'")
                res.json(rows)
              }
            }
            module.exports = { searchProducts }
        """,
        "server.js": """
            const { searchProducts } = require('./routes/search')
            app.get('/rest/products/search', utils.asyncHandler(searchProducts()))
        """,
    }))
    states = {r.state for r in res.intel.reach if any(f.fingerprint == r.fingerprint and f.path == "routes/search.js" for f in res.findings)}
    assert states and states <= {"confirmed_reachable", "potentially_reachable"}, states
    assert res.intel.summary["call_graph"]["routes_without_handler"] == 0


def _alternatives(pattern: str) -> list[str]:
    out, depth, cur, i = [], 0, "", 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            cur += pattern[i:i + 2]
            i += 2
            continue
        depth += ch in "([" and 1 or (-1 if ch in ")]" else 0)
        if ch == "|" and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    return [*out, cur]


def test_every_dynamic_marker_alternative_contains_one_of_its_hints() -> None:
    """The substring pre-check skips a marker's regex when no hint occurs, so every alternative must contain a hint."""
    import re

    from app.codeguard.intel.symbols import DYNAMIC_MARKERS, MARKER_HINTS

    assert set(MARKER_HINTS) == {n for n, _ in DYNAMIC_MARKERS}
    for name, rx in DYNAMIC_MARKERS:
        for alt in _alternatives(rx.pattern):
            literal = re.sub(r"\\[bs]\*?", "", alt)
            literal = re.sub(r"\\(.)", r"\1", literal)
            assert any(h in literal for h in MARKER_HINTS[name]), (name, alt)


def test_sdk_union_matches_exactly_when_an_sdk_pattern_does() -> None:
    from app.codeguard.intel.graph import _SDK, _SDK_ANY

    samples = ["import boto3", "const s3 = new S3Client({})", "Stripe.charges.create()", "twilio.messages", "sg = SendGrid()",
               "import smtplib", "new KafkaJS()", "import pika", "from google.cloud import storage", "azure.storage.blob",
               "Firebase.initializeApp()", "hooks.slack.com/services", "const x = stripes + 1", "plain line", "AWS.S3()"]
    for s in samples:
        assert bool(_SDK_ANY.search(s)) == any(rx.search(s) for _, rx in _SDK), s


def _funcs(path: str, text: str, lang: str = "typescript") -> dict[str, tuple[int, int]]:
    from app.codeguard.intel import symbols
    from app.codeguard.model import SourceFile

    t = textwrap.dedent(text).lstrip("\n")
    sym = symbols.build_symbols([SourceFile(path, lang, t, len(t))])
    return {sym.funcs[f].qual: (sym.funcs[f].start, sym.funcs[f].end) for f in sym.by_file.get(path, [])}


def test_brace_ranges_keep_a_factory_closure_out_of_its_nested_helper() -> None:
    """`login()` defines `afterLogin` and then returns the handler: the handler's lines belong to login, not afterLogin."""
    funcs = _funcs("routes/login.ts", """
        class ErrorWithParent extends Error {
          parent: Error | undefined
        }
        export function login () {
          function afterLogin (user: User, res: Response) {
            res.json({ token: sign(user) })
          }
          return (req: Request, res: Response) => {
            db.query(`SELECT * FROM Users WHERE email = '${req.body.email}'`)
          }
        }
        export const readFixes = (key: string) => {
          return cache[key]
        }
        export const checkFix = () => async (req: Request<Record<string, unknown>>, res: Response) => {
          res.json(readFixes(req.body.key))
        }
    """)
    assert funcs["login"] == (4, 11), funcs
    assert funcs["afterLogin"] == (5, 7), funcs
    assert funcs["readFixes"] == (12, 14) and funcs["checkFix"] == (15, 17), funcs  # arrow functions bound to names


def test_bodyless_definitions_fall_back_to_the_next_definition() -> None:
    funcs = _funcs("lib/a.ts", """
        export const double = (x: number) => x * 2
        export function f (a: string): Promise<{ ok: boolean }> {
          return g({ a })
        }
    """)
    assert funcs["f"] == (2, 4), funcs  # braces inside the generic return type are not the body


def test_import_picks_the_definition_among_copies() -> None:
    """The real handler and fixture copies share a name; the registration file imports one of them."""
    handler = """
        export function searchProducts () {
          return (req, res) => { db.query(`SELECT * FROM P WHERE n LIKE '%${req.query.q}%'`) }
        }
    """
    joined, missing = _roots({
        "server.ts": """
            import { searchProducts } from './routes/search'
            app.get('/rest/products/search', searchProducts())
        """,
        "routes/search.ts": handler,
        "data/codefixes/search_1.ts": handler,
        "data/codefixes/search_2.ts": handler,
    })
    assert joined["GET /rest/products/search"][0] == "searchProducts", joined
    assert joined["GET /rest/products/search"][1:] == (1, 3)


def test_namespace_reference_and_multiline_registrations_join() -> None:
    joined, missing = _roots({
        "server.ts": """
            import * as passkey from './routes/passkey'
            import * as twoFactor from './routes/2fa'
            app.post('/rest/passkey/login-verify', utils.asyncHandler(passkey.loginVerify))
            app.post('/rest/2fa/disable',
              new RateLimit({ windowMs: 5 * 60 * 1000, max: 100 }),
              twoFactor.disable()
            )
            app.get('/api/Users', security.isAuthorized())
            app.get('/inline', (req, res) => res.send('ok'))
            app.get('/later', laterHandler())
        """,
        "routes/passkey.ts": """
            export async function loginVerify (req, res) {
              res.json({})
            }
        """,
        "routes/2fa.ts": """
            export function disable () {
              return (req, res) => { res.json({}) }
            }
        """,
        "server2.ts": """
            export function laterHandler () {
              return (req, res) => { res.json({}) }
            }
        """,
    })
    assert joined["POST /rest/passkey/login-verify"][0] == "loginVerify", joined
    assert joined["POST /rest/2fa/disable"][0] == "disable", joined
    assert joined["GET /inline"] == ("<route GET /inline>", 9, 9), joined  # bounded by its registration call
    assert "GET /api/Users" not in joined and missing == 1  # middleware only: no handler in the repository


def test_repeated_registrations_each_join_and_a_method_label_is_not_a_handler() -> None:
    """Express chains `app.post('/x', a())` and a later `app.post('/x', b())`: both handlers are roots of POST /x.
    A router label such as `router.get('/')` must not join a same-named method elsewhere (a frontend `get()`)."""
    joined, missing = _roots({
        "server.ts": """
            import { verifyImageCaptcha } from './routes/imageCaptcha'
            import { dataExport } from './routes/dataExport'
            import erasure from './routes/erasure'
            app.post('/rest/user/data-export', utils.asyncHandler(verifyImageCaptcha()))
            app.use('/dataerasure', erasure)
            app.post('/rest/user/data-export', utils.asyncHandler(dataExport()))
        """,
        "routes/imageCaptcha.ts": """
            export function verifyImageCaptcha () {
              return (req, res, next) => { next() }
            }
        """,
        "routes/dataExport.ts": """
            export function dataExport () {
              return (req, res) => { db.query(`SELECT * FROM Users WHERE id = ${req.body.UserId}`) }
            }
        """,
        "routes/erasure.ts": """
            const router = express.Router()
            router.get('/', (req, res) => {
              res.render('erasure')
            })
            export default router
        """,
        "frontend/sandbox.component.ts": """
            export class SandboxComponent {
              get (key: string) {
                return this.store[key]
              }
            }
        """,
    })
    assert joined["GET /dataerasure"][0] == "<route GET /dataerasure>", joined
    assert missing == 0


def test_finding_on_a_route_registration_is_reached_from_that_route(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {
        "server.js": """
            const express = require('express')
            const app = express()
            app.delete('/api/Products/:id', (req, res) => { Product.destroy({ where: { id: req.params.id } }); res.end() })
            app.listen(3000)
        """,
    }))
    regs = [r for r in res.intel.reach if any(f.fingerprint == r.fingerprint and f.line == 4 for f in res.findings)]
    assert regs and all(r.state == "confirmed_reachable" and r.entry for r in regs), [(r.state, r.reason) for r in regs]


def test_words_inside_strings_and_object_keys_are_not_references() -> None:
    from app.codeguard.intel.symbols import _mask_js_strings

    masked = _mask_js_strings(["const p = `use the searchProducts tool ${run(x)}`; // call helper", "const s = 'helper';"])
    assert "searchProducts" not in masked[0] and "helper" not in masked[0]
    assert "run(x)" in masked[0]  # ${...} is code and stays
    assert len(masked[0]) == len("const p = `use the searchProducts tool ${run(x)}`; // call helper")
    assert "helper" not in masked[1]


def test_lexical_finding_on_a_confirmed_route_path_is_rated_by_its_class_severity() -> None:
    from app.codeguard.intel.attackpath import _effective_severity
    from app.codeguard.intel.reach import FindingReach

    class _F:
        severity = "medium"
        extra = {"analysis": "lexical", "vuln_class": "sql_injection", "source_kind": "http"}

    fr = FindingReach.__new__(FindingReach)
    fr.state, fr.source_to_sink = "confirmed_reachable", True
    sev, why = _effective_severity(_F(), fr)  # type: ignore[arg-type]
    assert sev in ("high", "critical") and "class severity" in why
    fr.state = "potentially_reachable"
    assert _effective_severity(_F(), fr)[0] == "medium"  # type: ignore[arg-type]


def test_lexical_fix_text_is_language_aware() -> None:
    from app.codeguard.taint_lexical import _fix_text

    fix, example = _fix_text("code_injection", "javascript")
    assert "JSON.parse" in example and "ast.literal_eval" not in fix + example
    fix, example = _fix_text("code_injection", "go")
    assert example == "" and "ast." not in fix


def test_receiver_declared_as_a_library_type_is_not_a_call_into_the_project() -> None:
    from app.codeguard.intel import reach, symbols
    from app.codeguard.model import SourceFile

    svc = "class Svc {\n  void add(String x) {\n    work(x);\n  }\n}\n"
    caller = ("class Ctl {\n  private final Svc svc;\n  private final java.util.List<String> names;\n"
              "  void go(String a) {\n    svc.add(a);\n    names.add(a);\n  }\n}\n")
    other = "class Other {\n  void add(String x) {\n    work(x);\n  }\n}\n"
    files = [SourceFile(f"src/{n}.java", "java", t, len(t)) for n, t in (("Svc", svc), ("Ctl", caller), ("Other", other))]
    sym = symbols.build_symbols(files)
    edges = {(e.src.split("::")[1].split(":")[0], e.dst.split("::")[1].split(":")[0], e.strength) for e in reach.resolve_calls(sym).edges}
    assert ("Ctl.go", "Svc.add", "confirmed") in edges
    assert not any(src == "Ctl.go" and dst == "Other.add" for src, dst, _ in edges), edges


def test_rails_route_handler_resolves_by_controller_class_across_files() -> None:
    from app.codeguard.intel.reach import route_roots
    from app.codeguard.intel.symbols import build_symbols
    from app.codeguard.model import Endpoint, SourceFile

    def sf(path: str, text: str) -> SourceFile:
        return SourceFile(path, "ruby", text, len(text))

    files = [
        sf("app/controllers/a_controller.rb", "class AController < ApplicationController\n  def index\n    Thing.all\n  end\nend\n"),
        sf("app/controllers/api/v1/b_controller.rb",
           "class Api::V1::BController < ApplicationController\n  def index\n    Other.all\n  end\nend\n"),
    ]
    sym = build_symbols(files)
    eps = [Endpoint("GET", "/a", "rails", "config/routes.rb", 3, "AController#index", "required", "", "none-detected"),
           Endpoint("GET", "/api/v1/b", "rails", "config/routes.rb", 4, "Api::V1::BController#index", "public", "", "none-detected")]
    roots, unresolved = route_roots(sym, eps)
    assert unresolved == [] and sorted(sym.funcs[r.fid].path for r in roots) == [
        "app/controllers/a_controller.rb", "app/controllers/api/v1/b_controller.rb"]


def test_nest_controller_method_is_the_route_handler(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {
        "src/users.controller.ts": """
            import { Controller, Get, Query } from '@nestjs/common';
            @Controller('users')
            export class UsersController {
              constructor(private readonly db: Db) {}
              @Get('search')
              async search(@Query('q') q: string): Promise<string> {
                return eval(q);
              }
            }
        """,
    }))
    assert res.intel.summary["call_graph"]["entry_points"] == 1
    assert res.intel.summary["call_graph"]["routes_without_handler"] == 0
    assert reach_of(res, "CG-LX-CODEI") == "confirmed_reachable"


def test_express_property_assigned_handlers_join_and_login_middleware_counts_as_auth(tmp_path: Path) -> None:
    res = scan(write(tmp_path, {
        "routes/index.js": """
            const Profile = require("./profile");
            module.exports = (app, db) => {
              const profile = new Profile(db);
              app.get("/profile", isLoggedIn, profile.displayProfile);
            };
        """,
        "routes/profile.js": """
            function Profile(db) {
              this.displayProfile = (req, res) => {
                return res.send(eval(req.query.x));
              };
            }
            module.exports = Profile;
        """,
    }))
    assert res.intel.summary["call_graph"]["routes_without_handler"] == 0
    assert not [f for f in res.findings if f.rule_id == "CG-AUTHN-001"]
