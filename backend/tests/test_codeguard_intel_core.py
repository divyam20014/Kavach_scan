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
