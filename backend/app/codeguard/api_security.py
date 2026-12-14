"""API inventory + authentication / authorization analysis.

Routes are extracted per framework; each endpoint then gets an *evidence-based* verdict:

  auth   : required (with the mechanism that provides it: decorator, dependency, router/blueprint
           hook, middleware, guard, global policy) | public (intentional-looking) | none-detected
  authz  : ownership-check | role-check | none-detected   (looked for inside the handler body)

Findings are raised only when the evidence supports them, and they say what was *not* found rather
than claiming the control is absent: "no local decorator" is never treated as proof. Global/inherited
controls (FastAPI router/app dependencies, Flask before_request, Express `app.use`, Nest guards,
Spring SecurityFilterChain, ASP.NET fallback policy, Laravel route groups, DRF defaults) are
resolved first. Python frameworks use the AST; the others use a structural-lexical extractor
(documented limitation).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.model import Endpoint, EngineFinding, SourceFile, TraceStep
from app.codeguard.pyparse import parse_python

AUTH_NAME = re.compile(
    r"(?i)(login_required|jwt_required|auth(enticat\w*|orized?|_required)?\b|logged_?in|is_?authed|current_user|get_user\b|get_current|verify_token|"
    r"require_(auth|login|user|role|permission|scope)|oauth2|bearer|api_key|apikey|token_required|permission|IsAuthenticated|"
    r"is_authenticated|session_required|protect\b|passport|guard|requires_auth|security|admin_required|staff_member_required)")
ROLE_NAME = re.compile(
    r"(?i)(is_admin|is_staff|is_superuser|has_role|has_permission|has_perm|hasRole|hasAuthority|hasAnyRole|role|roles|"
    r"require_role|require_admin|admin_only|roles_required|admin_required|permission_required|IsAdminUser|can\(|Gate::|@Roles|RolesGuard|"
    r"PreAuthorize|Secured|RolesAllowed|\bscopes?\b|policy|authorize\(|"
    r"require_\w*admin\w*|require_permissions?|require_policy|require_service_token|require_scim_token)")
OWNER_NAME = re.compile(
    r"(?i)(owner|tenant|organi[sz]ation_id|org_id|user_id|userId|ownerId|tenantId|created_by|belongs_to|"
    r"check_object_permissions|has_object_permission|can_access|check_permission|assert_owner|authorize\(|"
    r"get_object_or_404\([^)]*(user|owner)|\.user\b|current_user|request\.user|req\.user|g\.user|principal|"
    r"Principal|User\.Identity|User\.FindFirst|currentUser|Auth::|auth\(\)|\$this->authorize)")
PUBLIC_PATH = re.compile(
    r"(?i)(^|/)(login|logout|signin|sign-in|signup|sign-up|register|registration|token|oauth\w*|auth|callback|health\w*|"
    r"ready\w*|live\w*|ping|status|metrics?|docs?|openapi(\.json)?|swagger\w*|redoc|static|favicon\.ico|robots\.txt|"
    r"webhooks?|forgot\w*|reset\w*|verify\w*|public|version|\.well-known|sitemap\.xml|index|home|about|contact|csrf)(/|$|\.)")
SENSITIVE_PATH = re.compile(
    r"(?i)(admin|user|account|profile|order|payment|billing|invoice|secret|config|settings|internal|manage|"
    r"customer|member|employee|patient|document|file|upload|delete|export|report|key|token|role|permission|"
    r"transaction|wallet|card|message|inbox)")
ADMIN_PATH = re.compile(r"(?i)(^|/)(admin|administrator|manage|management|internal|superuser|backoffice|staff)(/|$|_)")
ID_PARAM = re.compile(r"^(id|pk|uuid|guid|slug|(\w+[_-])?id|\w+Id|\w+_uuid|\w+_pk)$")
DATA_ACCESS = re.compile(
    r"(?i)(\.get\(|\.filter\(|\.filter_by\(|\.find\w*\(|\.first\(|\.one\(|\.delete\(|\.update\(|\.select\w*\(|\.execute\(|"
    r"get_object_or_404|\.query\.|session\.get|findById|findOne|findByPk|findByIdAnd\w+|getById|\.Find\w*\(|FirstOrDefault|"
    r"SingleOrDefault|findOrFail|::find\(|->find\(|->where\(|\.where\(|\.destroy\(|\.remove\(|\.save\()")
RATE_LIMIT = re.compile(
    r"(?i)(slowapi|limiter\.limit|RateLimit(er)?\b|rate_?limit|throttl|express-rate-limit|rateLimit\(|@Throttle|"
    r"EnableRateLimiting|RateLimiter::for|throttle:|django_ratelimit|ratelimit\()")
AUTH_ENDPOINT = re.compile(r"(?i)(login|signin|token|otp|verify|reset|forgot|password|2fa|mfa)")
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


@dataclass
class _Route:
    method: str
    path: str
    framework: str
    file: str
    line: int
    handler: str
    params: list[str] = field(default_factory=list)
    auth_evidence: list[str] = field(default_factory=list)
    public_evidence: str = ""
    role_evidence: str = ""
    owner_evidence: str = ""
    body: str = ""
    param_use: list[str] = field(default_factory=list)  # id params that reach a data-access call
    notes: list[str] = field(default_factory=list)
    includes: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------------- helpers

def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        b = _dotted(node.value)
        return f"{b}.{node.attr}" if b else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _join_path(*parts: str) -> str:
    segs = [p.strip("/") for p in parts if p and p.strip("/")]
    return "/" + "/".join(segs)


def _nest_decorators(lines: list[str], verb_idx: int, cls_idx: int) -> str:
    """Every decorator of the method whose HTTP verb decorator is on `verb_idx`, above and below it (Nest accepts any
    order: `@Get('x')` then `@UseGuards(AuthGuard)` then `@ApiOperation({...})`), up to the method signature."""
    indent = len(lines[verb_idx]) - len(lines[verb_idx].lstrip())
    pad = " " * indent
    cont = ("@", ")", "}", "]", "//", "*", "/*")
    start = verb_idx
    for k in range(verb_idx - 1, cls_idx, -1):
        ln = lines[k]
        if ln.rstrip() == pad + "}" or (ln.strip() and len(ln) - len(ln.lstrip()) <= indent and not ln.lstrip().startswith(cont)):
            break  # the end or the signature of the previous member
        start = k
    end = verb_idx
    for k in range(verb_idx + 1, min(len(lines), verb_idx + 80)):
        ln = lines[k]
        if not ln.strip():
            continue
        if len(ln) - len(ln.lstrip()) <= indent and not ln.lstrip().startswith(cont):
            break  # the method signature
        end = k
    return "\n".join(lines[start: end + 1])


def _brace_region(lines: list[str], start: int, limit: int = 150) -> str:
    """Text from `start` (0-based) through the matching closing brace (or `limit` lines)."""
    depth = 0
    seen = False
    out: list[str] = []
    for i in range(start, min(len(lines), start + limit)):
        out.append(lines[i])
        depth += lines[i].count("{") - lines[i].count("}")
        if "{" in lines[i]:
            seen = True
        if seen and depth <= 0:
            break
    return "\n".join(out)


# ----------------------------------------------------------------------------------- Python

def _django_pattern(pat: str) -> str:
    """A Django URL pattern as a route template: named groups and `<int:id>` converters become `{id}`, anchors and
    regex escapes are dropped."""
    pat = re.sub(r"\(\?P<(\w+)>(?:[^()]|\([^()]*\))*\)", r"{\1}", pat.strip())
    pat = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", pat)
    pat = pat.lstrip("^").rstrip("$").replace("\\/", "/").replace("\\.", ".").replace("/?", "")
    return pat


def _auth_subject_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Names that stand for the request's user: `request.user`, `current_user`, `g.user` and variables assigned from them."""
    names = {"request.user", "current_user", "g.user", "self.request.user"}
    for st in ast.walk(fn):
        if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) \
                and ast.unparse(st.value) in names:
            names.add(st.targets[0].id)
    return names


def _py_session_enforced(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Evidence when a view checks `<user>.is_authenticated` and REJECTS (return/raise/abort) when it is false:
    `if not user.is_authenticated: return ...`, `if user.is_authenticated: ... else: return ...`, or `if
    user.is_authenticated: ...` followed only by a final return/raise. Reading the flag without rejecting is not evidence."""
    subjects = _auth_subject_names(fn)

    def is_auth(e: ast.expr) -> bool:
        if isinstance(e, ast.Call):
            e = e.func
        return isinstance(e, ast.Attribute) and e.attr == "is_authenticated" and ast.unparse(e.value) in subjects

    def rejects(stmts: list[ast.stmt]) -> bool:
        if not stmts:
            return False
        last = stmts[-1]
        if isinstance(last, (ast.Return, ast.Raise)):
            return True
        return isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) and _dotted(last.value.func).endswith("abort")

    def scan(stmts: list[ast.stmt]) -> bool:
        for i, st in enumerate(stmts):
            if not isinstance(st, ast.If):
                continue
            t = st.test
            if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and is_auth(t.operand) and rejects(st.body):
                return True
            if is_auth(t):
                after = stmts[i + 1:]
                if st.orelse and rejects(st.orelse):
                    return True
                if not st.orelse and after and len(after) <= 2 and rejects(after) \
                        and all(isinstance(x, (ast.Return, ast.Raise)) for x in after):
                    return True
        return False

    for node in ast.walk(fn):
        for field_name in ("body", "orelse"):
            block = getattr(node, field_name, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt) and scan(block):
                return "handler rejects unauthenticated requests (is_authenticated check)"
    return ""


class _PyAnalyzer:
    def __init__(self, files: list[SourceFile]) -> None:
        self.files = files
        self.trees: dict[str, ast.Module] = {}
        self.funcs: dict[str, list[tuple[SourceFile, ast.FunctionDef | ast.AsyncFunctionDef]]] = {}
        for sf in files:
            try:
                tree = parse_python(sf.text)
            except (SyntaxError, ValueError, RecursionError):
                continue
            self.trees[sf.path] = tree
            for n in ast.walk(tree):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.funcs.setdefault(n.name, []).append((sf, n))
        # module-level `_Ctx = Depends(require_permission("x"))` aliases, reused as `ctx: SessionContext = _Ctx`
        self.dep_alias: dict[tuple[str, str], ast.Call] = {}
        for tp, tr in self.trees.items():
            for st in tr.body:
                if (isinstance(st, ast.Assign) and isinstance(st.value, ast.Call)
                        and _dotted(st.value.func).endswith(("Depends", "Security"))):
                    for tg in st.targets:
                        if isinstance(tg, ast.Name):
                            self.dep_alias[(tp, tg.id)] = st.value
        self.global_auth: list[str] = []
        self.router_deps: dict[str, list[str]] = {}  # variable -> auth evidence
        self.router_prefix: dict[str, str] = {}
        self.router_public: set[str] = set()
        self.hooks: dict[str, str] = {}  # blueprint/app var -> before_request evidence
        self.drf_default_auth = False
        self.drf_default_open = False
        self.django_paths: dict[str, str] = {}
        self.django_detail: dict[str, str] = {}  # DRF viewset class -> its detail route (`/users/{pk}`)
        self._scan_config()

    def _is_auth_fn(self, name: str, depth: int = 0) -> bool:
        if AUTH_NAME.search(name):
            return True
        cands = self.funcs.get(name.split(".")[-1], [])
        if len(cands) == 1 and depth < 2:
            _, fn = cands[0]
            txt = ast.unparse(fn)
            if re.search(r"(?i)401|403|Unauthorized|Forbidden|credentials|jwt\.decode|decode_token|verify_token|is_authenticated|"
                         r"HTTP_401|HTTP_403|abort\(\s*40[13]", txt):
                return True
        return False

    def _deps_of(self, call: ast.Call) -> list[str]:
        out: list[str] = []
        for kw in call.keywords:
            if kw.arg == "dependencies" and isinstance(kw.value, (ast.List, ast.Tuple)):
                for el in kw.value.elts:
                    if isinstance(el, ast.Call) and _dotted(el.func).endswith(("Depends", "Security")) and el.args:
                        nm = _dotted(el.args[0])
                        if nm and self._is_auth_fn(nm):
                            out.append(f"dependency {nm}")
        return out

    def _scan_config(self) -> None:
        for tree_path, tree in self.trees.items():
            for n in ast.walk(tree):
                if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
                    fn = _dotted(n.value.func)
                    targets = [t.id for t in n.targets if isinstance(t, ast.Name)]
                    if fn.endswith(("FastAPI", "APIRouter")):
                        deps = self._deps_of(n.value)
                        for t in targets:
                            if deps:
                                self.router_deps[t] = deps
                                if fn.endswith("FastAPI"):
                                    self.global_auth.extend(f"app {d}" for d in deps)
                            # Per-file entries: every module typically names its router `router`, so the name alone is not an identity.
                            self.router_deps[f"{tree_path}::{t}"] = deps
                            self.router_prefix[f"{tree_path}::{t}"] = ""
                            for kw in n.value.keywords:
                                if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                                    self.router_prefix[t] = str(kw.value.value)
                                    self.router_prefix[f"{tree_path}::{t}"] = str(kw.value.value)
                    if fn.endswith("Blueprint"):
                        for t in targets:
                            if len(n.value.keywords):
                                for kw in n.value.keywords:
                                    if kw.arg == "url_prefix" and isinstance(kw.value, ast.Constant):
                                        self.router_prefix[t] = str(kw.value.value)
                if isinstance(n, ast.Call):
                    fn = _dotted(n.func)
                    if fn.endswith("include_router") and n.args:
                        rname = _dotted(n.args[0])
                        deps = self._deps_of(n)
                        if deps:
                            self.router_deps.setdefault(rname, []).extend(deps)
                            if f"{tree_path}::{rname}" in self.router_deps:
                                self.router_deps[f"{tree_path}::{rname}"] = [*self.router_deps[f"{tree_path}::{rname}"], *deps]
                        for kw in n.keywords:
                            if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                                self.router_prefix[rname] = str(kw.value.value) + self.router_prefix.get(rname, "")
                                local = f"{tree_path}::{rname}"
                                if local in self.router_prefix:  # router declared in this same file
                                    self.router_prefix[local] = str(kw.value.value) + self.router_prefix[local]
                    if fn.endswith("add_middleware") and n.args:
                        mw = _dotted(n.args[0])
                        if AUTH_NAME.search(mw) and "CORS" not in mw:
                            self.global_auth.append(f"middleware {mw}")
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in n.decorator_list:
                        d = _dotted(dec)
                        if d.endswith("before_request") or d.endswith("before_app_request"):
                            if re.search(r"(?i)401|403|abort\(|is_authenticated|session\[|jwt|token|Authorization|login_required|verify", ast.unparse(n)):
                                owner = d.rsplit(".", 1)[0]
                                self.hooks[owner] = f"before_request hook {n.name}()"
                                if d.startswith(("app.", "application.")):
                                    self.global_auth.append(f"app-level before_request {n.name}()")
                        if d.endswith(".middleware") and isinstance(dec, ast.Call):
                            if re.search(r"(?i)401|403|Authorization|jwt|token|verify|Unauthorized", ast.unparse(n)):
                                self.global_auth.append(f"http middleware {n.name}()")
                if isinstance(n, ast.Assign):
                    for tgt in n.targets:
                        if isinstance(tgt, ast.Name) and tgt.id == "REST_FRAMEWORK":
                            txt = ast.unparse(n.value)
                            if "IsAuthenticated" in txt or "DjangoModelPermissions" in txt:
                                self.drf_default_auth = True
                                self.global_auth.append("DRF DEFAULT_PERMISSION_CLASSES")
                            if "AllowAny" in txt:
                                self.drf_default_open = True
        self._django_urls()

    def _django_urls(self) -> None:
        """Route templates for Django views from the URLconf: `path()`/`re_path()`/`url()` with `include()` followed from the
        root URLconf down (matched to `app/urls.py` by module path), `X.as_view()` classes, wrapped views (`csrf_exempt(v)`),
        and DRF router registrations (`router.register(r'users', UserViewSet)` gives `users` and `users/{pk}`)."""
        confs = {sf.path: self.trees[sf.path] for sf in self.files if sf.path in self.trees and "urlpatterns" in sf.text}
        if not confs:
            return
        wrappers = {"csrf_exempt", "login_required", "permission_required", "never_cache", "cache_page", "require_http_methods",
                    "require_GET", "require_POST", "method_decorator", "staff_member_required", "user_passes_test"}

        def module_file(dotted: str) -> str | None:
            suffix = "/".join(dotted.split(".")) + ".py"
            hits = [p for p in confs if p == suffix or p.endswith("/" + suffix)]
            return hits[0] if len(hits) == 1 else None

        def unwrap(node: ast.AST) -> ast.AST:
            for _ in range(4):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Call) and node.args:  # cache_page(60)(view)
                    node = node.args[0]
                elif isinstance(node, ast.Call) and _dotted(node.func).split(".")[-1] in wrappers and node.args:
                    node = node.args[0]
                else:
                    break
            return node

        # per file: (pattern, kind, target); kind is "view", "class", "module" (include) or "router"
        entries: dict[str, list[tuple[str, str, str]]] = {}
        routers: dict[str, dict[str, list[tuple[str, str]]]] = {}
        for fpath, tree in confs.items():
            ent: list[tuple[str, str, str]] = []
            regs: dict[str, list[tuple[str, str]]] = {}
            for n in ast.walk(tree):
                if not isinstance(n, ast.Call):
                    continue
                fname = _dotted(n.func).split(".")[-1]
                if fname == "register" and isinstance(n.func, ast.Attribute) and len(n.args) >= 2 \
                        and isinstance(n.func.value, ast.Name) and isinstance(n.args[0], ast.Constant):
                    regs.setdefault(n.func.value.id, []).append((str(n.args[0].value).strip("^$/"), _dotted(n.args[1]).split(".")[-1]))
                    continue
                if fname not in ("path", "re_path", "url") or len(n.args) < 2 or not isinstance(n.args[0], ast.Constant) \
                        or not isinstance(n.args[0].value, str):
                    continue
                pat = _django_pattern(n.args[0].value)
                tgt = unwrap(n.args[1])
                if isinstance(tgt, ast.Call) and _dotted(tgt.func).split(".")[-1] == "include" and tgt.args:
                    inc = tgt.args[0]
                    if isinstance(inc, ast.Tuple) and inc.elts:
                        inc = inc.elts[0]
                    if isinstance(inc, ast.Constant) and isinstance(inc.value, str):
                        ent.append((pat, "module", inc.value))
                    elif isinstance(inc, ast.Attribute) and inc.attr == "urls" and isinstance(inc.value, ast.Name):
                        ent.append((pat, "router", inc.value.id))
                elif isinstance(tgt, ast.Call) and isinstance(tgt.func, ast.Attribute) and tgt.func.attr == "as_view":
                    ent.append((pat, "class", _dotted(tgt.func.value).split(".")[-1]))
                elif isinstance(tgt, (ast.Name, ast.Attribute)):
                    ent.append((pat, "view", _dotted(tgt).split(".")[-1]))
            for n in ast.walk(tree):  # `urlpatterns += router.urls` / `[...] + router.urls`
                if isinstance(n, ast.Attribute) and n.attr == "urls" and isinstance(n.value, ast.Name) and n.value.id in regs \
                        and not any(k == "router" and t == n.value.id for _, k, t in ent):
                    ent.append(("", "router", n.value.id))
            entries[fpath] = ent
            routers[fpath] = regs
        included = {module_file(t) for ent in entries.values() for _, k, t in ent if k == "module"}
        roots = [f for f in entries if f not in included] or list(entries)

        def record(name: str, path: str, detail: str = "") -> None:
            self.django_paths.setdefault(name, path)
            if detail:
                self.django_detail.setdefault(name, detail)

        def walk(fpath: str, prefix: str, depth: int) -> None:
            if depth > 6:
                return
            for pat, kind, target in entries.get(fpath, []):
                path = _join_path(prefix, "/" + pat.lstrip("/")) if pat else _join_path(prefix)
                if kind in ("view", "class"):
                    record(target, path or "/")
                elif kind == "module":
                    sub = module_file(target)
                    if sub is not None and sub != fpath:
                        walk(sub, path, depth + 1)
                elif kind == "router":
                    for rpat, cls in routers.get(fpath, {}).get(target, []):
                        base = _join_path(path, "/" + rpat)
                        record(cls, base, _join_path(base, "/{pk}"))

        for root in roots:
            walk(root, "", 0)

    # ---- endpoint extraction
    def routes(self) -> list[_Route]:
        out: list[_Route] = []
        for sf in self.files:
            tree = self.trees.get(sf.path)
            if tree is None:
                continue
            lines = sf.text.splitlines()
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    out.extend(self._func_routes(sf, node, lines))
                elif isinstance(node, ast.ClassDef):
                    out.extend(self._class_routes(sf, node, lines))
        return out

    def _func_routes(self, sf: SourceFile, fn: ast.FunctionDef | ast.AsyncFunctionDef, lines: list[str]) -> list[_Route]:
        routes: list[_Route] = []
        decos = fn.decorator_list
        route_decos: list[tuple[str, str, ast.Call | None, str]] = []  # (framework, path, call, owner_var)
        for dec in decos:
            call = dec if isinstance(dec, ast.Call) else None
            d = _dotted(dec)
            attr = d.rsplit(".", 1)[-1]
            owner = d.rsplit(".", 1)[0] if "." in d else ""
            if attr in HTTP_METHODS or attr in ("route", "api_route"):
                path = ""
                if call and call.args and isinstance(call.args[0], ast.Constant):
                    path = str(call.args[0].value)
                for kw in (call.keywords if call else []):
                    if kw.arg == "path" and isinstance(kw.value, ast.Constant):
                        path = str(kw.value.value)
                methods = [attr.upper()] if attr in HTTP_METHODS else []
                if attr in ("route", "api_route") and call:
                    for kw in call.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                            methods = [str(getattr(e, "value", "")).upper() for e in kw.value.elts]
                    methods = methods or ["GET"]
                fw = "fastapi" if (attr in HTTP_METHODS or attr == "api_route") and "fastapi" in sf.text.lower() else (
                    "flask" if "flask" in sf.text.lower() else "fastapi" if "fastapi" in sf.text.lower() else "python-web")
                for m in methods:
                    route_decos.append((fw, path, call, owner + "|" + m))
            elif attr == "api_view":
                methods = []
                if call and call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
                    methods = [str(getattr(e, "value", "")).upper() for e in call.args[0].elts]
                for m in methods or ["GET"]:
                    route_decos.append(("django-rest", self.django_paths.get(fn.name, f"/{fn.name}"), call, "|" + m))
        if not route_decos and sf.path.endswith(("views.py", "views/__init__.py")) or (
                not route_decos and "/views/" in sf.path and fn.args.args and fn.args.args[0].arg == "request"):
            if fn.args.args and fn.args.args[0].arg == "request" and not fn.name.startswith("_"):
                route_decos.append(("django", self.django_paths.get(fn.name, f"/{fn.name}"), None, "|ANY"))
        for fw, path, call, ownermeth in route_decos:
            owner, _, method = ownermeth.partition("|")
            r = _Route(method, "", fw, sf.path, fn.lineno, fn.name)
            local = f"{sf.path}::{owner}"
            prefix = (self.router_prefix[local] if local in self.router_prefix else self.router_prefix.get(owner, "")) if owner else ""
            r.path = _join_path(prefix, path)
            r.params = [a.arg for a in [*fn.args.args, *fn.args.kwonlyargs] if a.arg not in ("self", "cls", "request", "response")]
            self._python_evidence(r, fn, call, owner, sf)
            routes.append(r)
        return routes

    def _class_routes(self, sf: SourceFile, cls: ast.ClassDef, lines: list[str]) -> list[_Route]:
        bases = " ".join(_dotted(b) for b in cls.bases)
        if not re.search(r"(?i)(APIView|ViewSet|View\b|ListAPIView|CreateAPIView|RetrieveAPIView|UpdateAPIView|DestroyAPIView|"
                         r"GenericAPIView|ModelViewSet|MethodView|Resource)", bases) and cls.name not in self.django_paths:
            return []
        cls_auth: list[str] = []
        cls_text = ast.unparse(cls)
        if re.search(r"LoginRequiredMixin|PermissionRequiredMixin|UserPassesTestMixin|ProtectedResourceView|ScopedProtectedResourceView", bases):
            cls_auth.append("base class " + (re.search(r"(\w*(?:Mixin|ProtectedResourceView))", bases) or re.search(r"(\w+)", bases)).group(1))  # type: ignore[union-attr]
        for st in cls.body:
            if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id in ("permission_classes", "decorators") for t in st.targets):
                txt = ast.unparse(st.value)
                if re.search(r"AllowAny", txt):
                    cls_auth.append("__public__")
                elif AUTH_NAME.search(txt) or "IsAdminUser" in txt:
                    cls_auth.append(f"permission_classes = {txt[:60]}")
        out: list[_Route] = []
        defined: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
            st.name: st for st in cls.body if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef))}
        verbs = {"list": "GET", "retrieve": "GET", "create": "POST", "update": "PUT", "partial_update": "PATCH", "destroy": "DELETE"}
        detail_actions = ("retrieve", "update", "partial_update", "destroy")
        # handlers DRF supplies for a generic view or a viewset: `list`, `create`, ... exist only in the framework, so the
        # route is joined to the hook the class overrides (`perform_create`, `get_queryset`), else left without a handler
        implied = self._drf_implied(bases)
        names = [n for n in ("get", "post", "put", "patch", "delete", *verbs) if n in defined]
        names += [n for n in implied if n not in defined]
        collection = self.django_paths.get(cls.name, f"/{cls.name}")
        for name in dict.fromkeys(names):
            fnode = defined.get(name)
            if name in implied and fnode is None:
                hook = next((h for h in (f"perform_{name}" if name in ("create", "update", "destroy") else "",
                                         "perform_update" if name == "partial_update" else "", "get_queryset")
                             if h and h in defined), None)
                fnode = defined.get(hook or "")
            meth = verbs.get(name, name.upper())
            path = collection
            if name in detail_actions and cls.name in self.django_detail:
                path = self.django_detail[cls.name]
            elif name in detail_actions and "ViewSet" in bases and cls.name in self.django_paths:
                path = _join_path(collection, "/{pk}")
            handler = f"{cls.name}.{fnode.name if fnode is not None else name}"
            r = _Route(meth, path, "django-rest" if "APIView" in bases or "ViewSet" in bases else "django", sf.path,
                       fnode.lineno if fnode is not None else cls.lineno, handler)
            r.params = [a.arg for a in (fnode.args.args if fnode is not None else []) if a.arg not in ("self", "request", "format")]
            r.params += [p for p in re.findall(r"\{(\w+)\}", path) if p not in r.params]
            if "__public__" in cls_auth:
                r.public_evidence = "permission_classes = AllowAny"
            else:
                r.auth_evidence.extend(cls_auth)
            if "get_queryset" in cls_text and re.search(r"filter\([^)]*(user|owner)", cls_text):
                r.owner_evidence = "get_queryset() filters by request user"
            if self.drf_default_auth and not r.public_evidence:
                r.auth_evidence.append("DRF DEFAULT_PERMISSION_CLASSES")
            if fnode is not None:
                self._python_evidence(r, fnode, None, "", sf)
            out.append(r)
        return out

    @staticmethod
    def _drf_implied(bases: str) -> list[str]:
        """Actions a DRF generic view or viewset provides without any `def` in the project."""
        acts: list[str] = []
        table = (("ModelViewSet", ("list", "create", "retrieve", "update", "partial_update", "destroy")),
                 ("ReadOnlyModelViewSet", ("list", "retrieve")),
                 ("ListCreateAPIView", ("list", "create")), ("ListAPIView", ("list",)), ("CreateAPIView", ("create",)),
                 ("RetrieveUpdateDestroyAPIView", ("retrieve", "update", "partial_update", "destroy")),
                 ("RetrieveUpdateAPIView", ("retrieve", "update", "partial_update")),
                 ("RetrieveDestroyAPIView", ("retrieve", "destroy")), ("RetrieveAPIView", ("retrieve",)),
                 ("UpdateAPIView", ("update", "partial_update")), ("DestroyAPIView", ("destroy",)),
                 ("ListModelMixin", ("list",)), ("CreateModelMixin", ("create",)), ("RetrieveModelMixin", ("retrieve",)),
                 ("UpdateModelMixin", ("update", "partial_update")), ("DestroyModelMixin", ("destroy",)))
        for base, actions in table:
            if re.search(rf"\b(?:\w+\.)*{base}\b", bases):
                acts.extend(a for a in actions if a not in acts)
        return acts

    def _python_evidence(self, r: _Route, fn: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call | None,
                         owner: str, sf: SourceFile) -> None:
        body = ast.unparse(fn)
        r.body = body
        # decorators
        for dec in fn.decorator_list:
            d = _dotted(dec)
            attr = d.rsplit(".", 1)[-1]
            if attr in HTTP_METHODS or attr in ("route", "api_route", "api_view"):
                continue
            if re.search(r"(?i)csrf_exempt|cache|wraps|limiter|ratelimit", attr):
                if re.search(r"(?i)limiter|ratelimit", attr):
                    r.notes.append("rate-limited")
                continue
            if re.search(r"(?i)public|allow_any|no_auth|skip_auth|exempt|AllowAny", d):
                r.public_evidence = f"@{d}"
            elif AUTH_NAME.search(d) or self._is_auth_fn(attr):
                r.auth_evidence.append(f"decorator @{d}")
            if ROLE_NAME.search(d):
                r.role_evidence = f"decorator @{d}"
            if isinstance(dec, ast.Call) and attr == "permission_classes" and dec.args:
                txt = ast.unparse(dec.args[0])
                (r.auth_evidence.append(f"permission_classes {txt[:50]}") if "AllowAny" not in txt
                 else setattr(r, "public_evidence", "permission_classes AllowAny"))
        # route-level and router-level dependencies
        if call is not None:
            r.auth_evidence.extend(self._deps_of(call))
        local_deps = self.router_deps.get(f"{sf.path}::{owner}")
        for d in (local_deps if local_deps is not None else self.router_deps.get(owner, [])):
            r.auth_evidence.append(f"router {owner} {d}")
        for ev in r.auth_evidence:
            if ROLE_NAME.search(ev) and not r.role_evidence:
                r.role_evidence = ev
        if owner in self.hooks:
            r.auth_evidence.append(f"{owner} {self.hooks[owner]}")
        # parameter defaults: user: User = Depends(get_current_user)
        a = fn.args
        pos = [*a.posonlyargs, *a.args]
        dflt: dict[str, ast.expr] = {}
        for arg, dv in zip(reversed(pos), reversed(a.defaults), strict=False):
            dflt[arg.arg] = dv
        for kwarg, kwdv in zip(a.kwonlyargs, a.kw_defaults, strict=True):
            if kwdv is not None:
                dflt[kwarg.arg] = kwdv
        for name, dv in dflt.items():
            if isinstance(dv, ast.Name) and (sf.path, dv.id) in self.dep_alias:
                dv = self.dep_alias[(sf.path, dv.id)]
            if isinstance(dv, ast.Call) and _dotted(dv.func).endswith(("Depends", "Security")) and dv.args:
                dep = _dotted(dv.args[0])
                if dep and (AUTH_NAME.search(dep) or ROLE_NAME.search(dep) or self._is_auth_fn(dep)):
                    r.auth_evidence.append(f"dependency {dep}")
                    if ROLE_NAME.search(dep):
                        r.role_evidence = f"dependency {dep}"
                    # a principal/session-context injected by an auth dependency and used to scope the call
                    # (ctx.tenant_id / ctx.user_id ...) is ownership evidence whatever the parameter is called
                    body_nodef = re.sub(r"def .*?:\n", "", body, count=1)
                    if (re.search(rf"\b{re.escape(name)}\.(tenant_id|user_id|org_id|organi[sz]ation_id|owner_id|project_ids?)\b",
                                  body_nodef)
                            or re.search(rf"[(,]\s*{re.escape(name)}\s*[,)]", body_nodef)):
                        r.owner_evidence = f"tenant/user scoping from injected principal '{name}' ({dep})"
                    if re.search(r"(?i)user|principal|identity", name + dep):
                        # the authenticated principal is injected; is it *used*?
                        if re.search(rf"\b{re.escape(name)}\b", re.sub(r"def .*?:\n", "", body, count=1)):
                            r.owner_evidence = f"authenticated principal '{name}' used in handler"
        if not r.auth_evidence and not r.public_evidence:
            ev_in_body = _py_session_enforced(fn)
            if ev_in_body:
                r.auth_evidence.append(ev_in_body)
        if not r.auth_evidence and not r.public_evidence:
            r.auth_evidence.extend(self.global_auth[:1] if self.global_auth else [])
        # role / ownership evidence inside the body
        m = re.search(ROLE_NAME, re.sub(r"def .*?:\n", "", body, count=1)) if not r.role_evidence else None
        if m:
            r.role_evidence = f"handler references '{m.group(0)}'"
        if not r.owner_evidence:
            for n in ast.walk(fn):
                txt = ""
                if isinstance(n, ast.Compare):
                    txt = ast.unparse(n)
                elif isinstance(n, ast.Call):
                    for kw in n.keywords:
                        if kw.arg and re.search(r"(?i)^(owner|user|user_id|owner_id|tenant|tenant_id|org_id|created_by)$", kw.arg):
                            txt = f"{_dotted(n.func)}({kw.arg}=...)"
                    nm = _dotted(n.func)
                    if re.search(r"(?i)(authorize|check_permission|can_access|assert_owner|check_object_permissions|enforce|has_access|require_owner)", nm):
                        txt = f"{nm}()"
                if txt and (re.search(r"(?i)(current_user|request\.user|g\.user|\buser\b|user_id|owner|tenant|principal)", txt)):
                    r.owner_evidence = f"ownership/permission check: {txt[:80]}"
                    break
        # rate limit / upload / outbound hints
        if re.search(r"(?i)\bUploadFile\b|request\.files|\.files\[|\.save\(", body):
            r.notes.append("file-upload")
        if re.search(r"requests\.\w+\(|httpx\.\w+\(|urlopen\(", body):
            r.notes.append("outbound-http")
        # id parameters reaching data access
        for p in r.params:
            if ID_PARAM.match(p) and re.search(rf"\b{re.escape(p)}\b", body):
                for n in ast.walk(fn):
                    if isinstance(n, ast.Call):
                        txt = ast.unparse(n)
                        if DATA_ACCESS.search(txt[:txt.find("(") + 1] if "(" in txt else "") and re.search(rf"\b{re.escape(p)}\b", txt):
                            r.param_use.append(p)
                            break
        if re.search(r"(?i)\(\s*\*\*\s*(request|data|payload|body|params|\w*\.dict\(\)|\w*\.model_dump\(\))", body) and not r.owner_evidence:
            r.notes.append("mass-assignment-pattern")


# ------------------------------------------------------------------------------ lexical routes

_EXPRESS_RT = re.compile(
    r"""\b(?P<obj>[A-Za-z_$][\w$]*)\.(?P<m>get|post|put|patch|delete|all)\(\s*(?P<q>['"`])(?P<path>[^'"`]+)(?P=q)\s*(?P<rest>,.*)?$""")
_NEST_VERB = re.compile(r"@(?P<m>Get|Post|Put|Patch|Delete|All)\(\s*(?:['\"`](?P<p>[^'\"`]*)['\"`])?\s*\)")
_SPRING_VERB = re.compile(r"@(?P<m>Get|Post|Put|Patch|Delete|Request)Mapping(?:\(\s*(?:value\s*=\s*|path\s*=\s*)?[{\[]?\s*\"(?P<p>[^\"]*)\")?")
_KTOR_BLOCK = re.compile(r"\b(?P<k>routing|route|authenticate|get|post|put|patch|delete|head|options|\w+)\s*"
                         r"(?:\((?P<a>(?:\"[^\"]*\"|[^{}\"])*?)\))?\s*\{")
_ASP_VERB = re.compile(r"\[Http(?P<m>Get|Post|Put|Patch|Delete)(?:\(\s*(?:\"(?P<p>[^\"]*)\")?[^)\]]*\))?\]")
_ASP_CLASS = re.compile(r"^\s*(?:(?:public|internal|abstract|sealed|partial|protected)\s+)*class\s+(\w+)\s*(?::\s*([^{]+?))?\s*(?:\{|$)")
_ASP_ACTION = re.compile(
    r"^\s*public\s+(?:virtual\s+|async\s+)*(?:Task<)?(?:IActionResult|ActionResult|ViewResult|JsonResult|ContentResult|"
    r"RedirectResult|RedirectToActionResult|FileResult|PartialViewResult)\b[^(]*\w+\s*\(")


def _asp_classes(lines: list[str]) -> list[tuple[int, str, str]]:
    """Controller classes in a C# file: (line index, name, base-type text)."""
    out = []
    for i, ln in enumerate(lines):
        m = _ASP_CLASS.match(ln)
        if m is None:
            continue
        base = (m.group(2) or "").strip()
        head = "\n".join(_attr_block(lines, i))
        if re.search(r"\bController(?:Base)?\b|Controller\b", base) or "[ApiController]" in head:
            out.append((i, m.group(1), base))
    return out


def _attr_block(lines: list[str], idx: int) -> list[str]:
    """Attribute/comment lines directly above line `idx`."""
    out: list[str] = []
    k = idx - 1
    while k >= 0 and len(out) < 10 and (not lines[k].strip() or lines[k].strip().startswith(("[", "//", "///"))):
        out.append(lines[k])
        k -= 1
    return out[::-1]


def _asp_path(class_route: str | None, template: str | None, controller: str, action: str) -> str:
    """Route of an action: attribute routing when the class or action has a template, else the conventional
    `{controller}/{action}` (`Home/Index` is `/`, an `Index` action is the controller's own path)."""
    def tokens(t: str) -> str:
        return t.replace("[controller]", controller.lower()).replace("[action]", action.lower()).replace("[area]", "").strip()

    if template is not None and template.startswith(("/", "~/")):
        return _join_path(tokens(template.lstrip("~")))
    if class_route is not None or template is not None:
        return _join_path(tokens(class_route or ""), tokens(template or ""))
    c, a = controller.lower(), action.lower()
    if c == "home" and a == "index":
        return "/"
    return _join_path(c, "" if a == "index" else a)
_MIN_API = re.compile(r"\.Map(?P<m>Get|Post|Put|Patch|Delete)\(\s*\"(?P<p>[^\"]*)\"")
_LARAVEL = re.compile(r"Route::(?P<m>get|post|put|patch|delete|any|resource|apiResource)\(\s*['\"](?P<p>[^'\"]*)['\"]")
_GO_ROUTE = re.compile(
    r"""(?P<v>\w+)\.(?P<m>GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Any|Handle|HandleFunc)\(\s*"(?P<p>[^"]*)"\s*(?P<rest>,.*)?\)""")
_GO_TABLE_CALL = re.compile(
    r"(\w+)\.(Handle|HandleFunc|Get|Post|Put|Patch|Delete|Any|GET|POST|PUT|PATCH|DELETE)\(\s*(\w+)\.(\w+)\s*,\s*(\w+)\.(\w+)\s*\)")
_GO_KEYED = re.compile(r'\b(\w+)\s*:\s*(?:"([^"]*)"|([A-Za-z_][\w.]*))')
_GO_AUTH = re.compile(r"(?i)auth|jwt|token|session|login|bearer|basicauth|apikey|oauth|requireuser|protected")
_GO_ROLE = re.compile(r"(?i)admin|role|permission|rbac|casbin|policy|scope")
_RAILS_AUTH = re.compile(
    r"(?i)authenticat|login_required|require_login|require_user|require_auth|authorize|current_user|verify_jwt|check_auth|ensure_auth|doorkeeper")
_RAILS_ROLE = re.compile(r"(?i)admin|role|permission|staff|superuser|moderator|policy|ability")
_VAPOR_ROUTE = re.compile(r"\b(?P<v>\w+)\.(?P<m>get|post|put|patch|delete|on)\(")
_VAPOR_AUTH = re.compile(r"(?i)auth|jwt|bearer|session|guardMiddleware|basic|token|apikey|login|protected")
_VAPOR_ROLE = re.compile(r"(?i)admin|role|permission|scope|policy")
_RUST_ATTR = re.compile(r"#\[\s*(?:\w+::)?(get|post|put|patch|delete|head)\s*\(\s*\"([^\"]*)\"")
_RUST_AUTH_TYPE = re.compile(
    r":\s*&?(?:\w+::)*(AuthUser|AuthenticatedUser|CurrentUser|LoggedInUser|User|Claims|Jwt\w*|Identity|Session\w*|BearerAuth|"
    r"ApiKey\w*|Auth\w*|Admin\w*|Staff\w*)\s*[,)]|Extension\s*<\s*(?:\w+::)*(Auth\w*|\w*User|Claims|Identity)\b")
_RUST_ROLE_TYPE = re.compile(r"(?i):\s*&?(?:\w+::)*(Admin\w*|Staff\w*|Moderator\w*|Role\w*|Superuser\w*)\s*[,)]")


def _rust_skip_str(text: str, i: int) -> int:
    """Index just past the string literal that opens at text[i]."""
    j = i + 1
    while j < len(text) and text[j] != '"':
        j += 2 if text[j] == "\\" else 1
    return j + 1


def _rust_chain_end(text: str, start: int) -> int:
    """End of a method-call chain: the `;` or unmatched closer that terminates the expression."""
    depth = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch == '"':
            i = _rust_skip_str(text, i)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return i
        elif ch == ";" and depth == 0:
            return i
        i += 1
    return len(text)


def _rust_calls(text: str) -> list[tuple[str, str, int]]:
    """Top-level `.name(args)` calls of a chain as (name, args, offset)."""
    out: list[tuple[str, str, int]] = []
    i, n, depth = 0, len(text), 0
    while i < n:
        ch = text[i]
        if ch == '"':
            i = _rust_skip_str(text, i)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "." and depth == 0:
            m = re.match(r"\.\s*(\w+)\s*(?:::<[^>]*>)?\s*\(", text[i:])
            if m:
                k = s = i + m.end()
                d = 1
                while k < n and d:
                    c = text[k]
                    if c == '"':
                        k = _rust_skip_str(text, k)
                        continue
                    if c in "([{":
                        d += 1
                    elif c in ")]}":
                        d -= 1
                    k += 1
                out.append((m.group(1), text[s:k - 1], i))
                i = k
                continue
        i += 1
    return out


def _rust_params(path: str) -> list[str]:
    return [a or b or c for a, b, c in re.findall(r"\{(\w+)\}|(?<![\w:]):(\w+)|<(\w+)(?:\.\.)?>", path)]


_SYMFONY = re.compile(r"(?:#\[|@)Route\(\s*['\"](?P<p>[^'\"]*)['\"](?P<rest>[^\]\)]*)")


def _signature_params(lines: list[str], idx: int) -> list[str]:
    sig = " ".join(lines[idx: idx + 6])
    m = re.search(r"\(([^)]*)\)", sig)
    if not m:
        return []
    names = []
    for part in m.group(1).split(","):
        toks = re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"@\w+(\([^)]*\))?|\[\w+(\([^)]*\))?\]", "", part))
        if toks:
            names.append(toks[-1])
    return names


_USE_NOT_AUTH = re.compile(r"(?i)cors|helmet|rate|morgan|bodyParser|static")
# Middleware whose name says it records or decodes identity rather than rejecting requests (`updateAuthenticatedUsers`).
_NON_ENFORCING = re.compile(r"(?i)^(update|track|log|set|load|parse|decode|populate|attach|init|refresh)[A-Z_]")


def _express_use(args: str) -> tuple[list[str], str]:
    """Split the arguments of `x.use(...)` into its mount paths (a string or an array of strings) and the middleware text."""
    s = args.lstrip()
    if s[:1] in "'\"`":
        m = re.match(r"(['\"`])([^'\"`]*)\1\s*,?", s)
        if m:
            return [m.group(2)], s[m.end():]
    if s.startswith("["):
        end = s.find("]")
        if end > 0:
            return re.findall(r"['\"`]([^'\"`]*)['\"`]", s[:end]), s[end + 1:].lstrip(" ,")
    return [], s


def _use_auth_names(mw: str) -> list[str]:
    """Names in middleware text that read as an authentication control: judged on the called name, not the receiver."""
    if _USE_NOT_AUTH.search(mw):
        return []
    mw = re.sub(r"(['\"`])[^'\"`]*\1", "", mw)
    out = []
    for tok in re.findall(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", mw):
        seg = tok.rsplit(".", 1)[-1]
        m = AUTH_NAME.search(seg)
        if not m or _NON_ENFORCING.search(seg) or (m.group(0).lower() == "security" and seg.lower() != "security"):
            continue
        out.append(tok)
    return out


_JS_IMPORT_BINDING = re.compile(r"\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*['\"]([^'\"]+)['\"]"
                                r"|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)")
_JS_EXTS = (".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx")


def _express_mount_prefixes(files: list[SourceFile]) -> dict[str, str]:
    """File path -> URL prefix for router modules mounted with `x.use('/prefix', importedRouter)`; nested mounts are chained
    (a router mounted by a file that is itself mounted through a router gets both prefixes)."""
    by_stem: dict[str, str] = {}
    for sf in files:
        for ext in _JS_EXTS:
            if sf.path.endswith(ext):
                base = sf.path[: -len(ext)]
                by_stem[base] = sf.path
                if base.endswith("/index"):
                    by_stem[base[:-6]] = sf.path
    mounts: dict[str, tuple[str, str, bool]] = {}  # target file -> (prefix, mounting file, mounted on the app object)
    for sf in files:
        if sf.language not in ("javascript", "typescript") or ".use(" not in sf.text:
            continue
        bindings = {(m.group(1) or m.group(3)): (m.group(2) or m.group(4)) for m in _JS_IMPORT_BINDING.finditer(sf.text)}
        folder = sf.path.rsplit("/", 1)[0] if "/" in sf.path else ""
        for m in re.finditer(r"\b([A-Za-z_$][\w$]*)\.use\(\s*['\"`]([^'\"`]+)['\"`]\s*,([^;]*?)\)\s*;?\s*$", sf.text, re.M):
            idents = re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$])(?!\s*[.(])", m.group(3))  # bare names, not calls or receivers
            target = next((bindings[i] for i in reversed(idents) if i in bindings and bindings[i].startswith(".")), None)
            if target is None:
                continue
            parts = [p for p in f"{folder}/{target}".split("/") if p and p != "."]
            norm: list[str] = []
            for p in parts:
                if p == "..":
                    if norm:
                        norm.pop()
                else:
                    norm.append(p)
            path = "/".join(norm)
            for ext in _JS_EXTS:
                if path.endswith(ext):
                    path = path[: -len(ext)]
            dest = by_stem.get(path)
            if dest and dest not in mounts:
                mounts[dest] = (m.group(2), sf.path, m.group(1) == "app")
    out: dict[str, str] = {}
    for dest in mounts:
        prefix, cur, seen = "", dest, set[str]()
        while cur in mounts and cur not in seen and len(seen) < 5:
            seen.add(cur)
            p, parent, on_app = mounts[cur]
            prefix = _join_path(p, prefix)
            if on_app:
                break
            cur = parent
        out[dest] = prefix
    return out


def _mount_covers(prefix: str, path: str) -> bool:
    """Express `app.use(prefix, ...)` applies to a route when prefix's segments lead its path; `:param` matches any segment."""
    a = [s for s in prefix.lower().split("/") if s]
    b = [s for s in path.lower().split("/") if s]
    return len(a) <= len(b) and all(x == y or x.startswith(":") or y.startswith(":") or x == "*" for x, y in zip(a, b, strict=False))


_CRED_SRC = re.compile(r"req\.(?:cookies|signedCookies|headers)\b|req\.(?:get|header)\(|\bauthorization\b", re.I)
_REJECT = re.compile(r"\b(?:401|403)\b|sendStatus|next\(\s*(?:new\s+\w*Error|err\w*)|\bthrow\b|\breturn\b|redirect\(|Unauthorized|Forbidden", re.I)


def _block_close(lines: list[str], start: int) -> tuple[int, int]:
    """(line, column) of the brace that closes the first `{` at or after line `start`; the last line if it never closes."""
    depth, seen = 0, False
    for k in range(start, len(lines)):
        for col, ch in enumerate(lines[k]):
            if ch == "{":
                depth, seen = depth + 1, True
            elif ch == "}":
                depth -= 1
                if seen and depth <= 0:
                    return k, col
    return len(lines) - 1, len(lines[-1])


def _session_enforced(body: str) -> str:
    """Evidence text when a handler reads a credential from the request (cookie, Authorization header), turns it into
    a session/user and REJECTS the request when that is missing. Reading a credential without branching on it, or
    branching without rejecting, is not evidence. Only `if (!x) reject`, `if (x == null) reject` and `if (x) {...} else
    reject` count."""
    lines = body.splitlines()
    names: set[str] = set()
    for _ in range(2):  # a second pass lets `user = verify(token)` follow `token = req.headers.authorization`
        for ln in lines:
            m = re.match(r"\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(.*)", ln)
            if not m:
                continue
            rhs = m.group(2)
            if _CRED_SRC.search(rhs) or (names and "(" in rhs and any(re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", rhs) for n in names)):
                names.add(m.group(1))
    guards = [rf"!\s*{re.escape(n)}\b|{re.escape(n)}\s*(?:===?|==)\s*(?:undefined|null)\b" for n in sorted(names)]
    guards.append(r"!\s*req\.(?:user|isAuthenticated\(\)|session\.user|auth)\b")
    for i, ln in enumerate(lines):
        for g in guards:
            if re.search(rf"\bif\s*\(\s*(?:{g})", ln) and _REJECT.search("\n".join(lines[i:i + 4])):
                return f"handler rejects the request when the session is missing (line {i + 1} of the handler)"
    for n in sorted(names):
        for i, ln in enumerate(lines):
            if re.search(rf"\bif\s*\(\s*{re.escape(n)}\s*\)\s*\{{", ln):
                end, col = _block_close(lines, i)
                following = lines[end][col + 1:] + chr(10) + chr(10).join(lines[end + 1:end + 7])
                if re.match(r"\s*else\b", following) and _REJECT.search(following):
                    return f"handler rejects the request when the session is missing (line {i + 1} of the handler)"
    return ""



_PHP_REQUEST = re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES)\b|(php://input)\b|\$_SERVER\[\s*['\"](?:QUERY_STRING|REQUEST_URI|PATH_INFO)['\"]")
_WP_HOOK = re.compile(r"""\badd_action\s*\(\s*(['"])(wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)([A-Za-z0-9_\-]+)\1\s*,""")
_PHP_ROUTER_CALL = re.compile(
    r"(?:\$(?:app|router|r|route|routes|klein|f3|collector|slim|group|api|dispatcher)\w*\s*->|\b(?:Flight|Klein)\s*::)\s*"
    r"(?P<m>get|post|put|patch|delete|options|any|map|match|add|addRoute|route|respond|with)\s*\(")
_PHP_DISPATCH_KEYS = frozenset({"page", "p", "pg", "action", "act", "do", "cmd", "command", "view", "module", "mod", "route", "r",
                               "task", "op", "func", "controller", "c", "m", "screen", "section", "tab", "step", "mode", "content"})
_PHP_AUTH_MIDDLEWARE = re.compile(r"(?i)auth|jwt|guard|login|session|bearer|apikey|api_key|protected")
_PHP_ROUTE_ENTRY = re.compile(
    r"""['"](?:(?P<v>GET|POST|PUT|PATCH|DELETE|ANY)\s+)?(?P<p>/[\w\-./{}:?*+]*)['"]\s*=>\s*(?P<h>['"][^'"]+['"]|\[[^\]]*\]|array\s*\([^)]*\))""")
_PHP_SWITCH = re.compile(
    r"\bswitch\s*\(\s*(?:\$_(?:GET|POST|REQUEST)\s*\[\s*['\"](?P<k>\w+)['\"]\s*\]|\$(?P<v>\w+))\s*\)")
_WP_REST = re.compile(r"\bregister_rest_route\s*\(")
_WP_DIRECT_GUARD = re.compile(
    r"defined\s*\(\s*['\"](?:ABSPATH|WPINC)['\"]\s*\)\s*(?:\|\||or\b)\s*(?:exit|die)|"
    r"!\s*defined\s*\(\s*['\"](?:ABSPATH|WPINC)['\"]\s*\)\s*\)?\s*\{?\s*(?:exit|die)\b")
_PHP_DEF_START = re.compile(
    r"(?:<\?php|\?>|namespace\b|use\b|declare\b|(?:abstract\s+|final\s+|readonly\s+)*(?:class|interface|trait|enum)\b|function\b|"
    r"(?:require|include)(?:_once)?\b|#\[|[{}]|\)|if\s*\(\s*!\s*defined\b|defined\s*\()", re.I)


def _php_definitions_only(text: str) -> bool:
    """A PHP file whose top level holds only class/function/interface definitions, imports and includes: requesting
    it directly runs nothing, so it is not a URL of its own. A top-level statement anywhere (even a wrapped signature
    line the scanner cannot tell from one) keeps the file a page."""
    clean = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    clean = re.sub(r"(?m)^\s*(?://|#(?!\[)).*$", "", clean)
    depth, defined = 0, False
    for line in clean.splitlines():
        stripped = line.strip()
        if depth <= 0 and stripped and not _PHP_DEF_START.match(stripped):
            return False
        if depth <= 0 and re.match(r"(?:(?:abstract|final|readonly)\s+)*(?:class|interface|trait|enum|function)\b", stripped, re.I):
            defined = True
        depth += stripped.count("{") - stripped.count("}")
    return defined


_HT_REWRITE = re.compile(r"^[ \t]*RewriteRule[ \t]+(?P<pat>\S+)[ \t]+(?P<target>\S+)(?:[ \t]+\[(?P<flags>[^\]\n]*)\])?", re.M | re.I)


_HT_BLOCK = re.compile(r"<(Files|FilesMatch|Limit|LimitExcept|Location|LocationMatch)\b[^>]*>.*?</\1>", re.S | re.I)


def _htaccess_access(text: str) -> str:
    """Access evidence a directory-level .htaccess gives every script below it, or ''. Only HTTP authentication counts: a
    network limit (`Deny from all`, `Require local`) is a deployment choice that says nothing about who may use the page."""
    body = "\n".join(ln for ln in _HT_BLOCK.sub("", text).splitlines() if not ln.lstrip().startswith("#"))
    if re.search(r"(?im)^\s*AuthType\s+(?:Basic|Digest)\b", body) and re.search(r"(?im)^\s*Require\s+(?:valid-user|user\s|group\s)", body):
        return "HTTP authentication required by .htaccess (AuthType + Require valid-user)"
    return ""


def _htaccess_url(pattern: str) -> str | None:
    """The URL a RewriteRule pattern matches, with each capture group as `{n}`; None for patterns that match everything
    or nothing in particular (`.*`, `^$`, a bare group)."""
    p = pattern.lstrip("!").removeprefix("^").removesuffix("$")
    n = 0

    def group(_m: re.Match[str]) -> str:
        nonlocal n
        n += 1
        return f"{{p{n}}}"

    p = re.sub(r"\((?:[^()\\]|\\.)*\)[*+?]?", group, p)
    p = re.sub(r"\\(.)", r"\1", p).replace("/?", "")
    if not re.search(r"[A-Za-z]", re.sub(r"\{p\d+\}", "", p)) or re.search(r"[\[\]*+?|^]", re.sub(r"\{p\d+\}", "", p)):
        return None
    return p


_PHP_PARAM = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['\"](\w+)['\"]\s*\]")
_PHP_INCLUDE = re.compile(r"\b(?:include|require)(?:_once)?\b\s*\(?\s*([^;]+?)\s*\)?\s*;")
_PHP_NOT_A_PAGE = re.compile(r"(?i)(?:^|/)(?:vendor|tests?|spec|migrations?|database|config|configs?|cache|storage|node_modules|"
                             r"lang|languages|locales?|\.git)/|(?:^|/)(?:composer|autoload|bootstrap|artisan)\.php$")
_PHP_AUTH_GUARD = re.compile(
    r"(?:isset|empty)\s*\(\s*\$_SESSION\s*\[[^\]]+\]\s*\)[^;]{0,200}?(?:header\s*\(\s*['\"]\s*location|die\s*\(|exit\b|wp_redirect)|"
    r"!\s*(?:isset\s*\(\s*)?\$_SESSION\s*\[[^\]]+\]\s*\)?\s*\)\s*\{?\s*(?:header|die|exit)|"
    r"\bdvwaPageStartup\s*\(\s*array\s*\(\s*['\"]authenticated|"
    r"\b(?:require_login|requireLogin|check_login|checkLogin|is_logged_in|isLoggedIn|"
    r"auth_check|authenticate|require_auth|ensure_logged_in|verify_session|session_check|protect_page|login_required|current_user_can|is_user_logged_in)\s*\(|"
    r"\$_SERVER\s*\[\s*['\"]PHP_AUTH_USER['\"]\s*\]|"
    r"\b(?:include|require)(?:_once)?\b[^;]*['\"][^'\"]*(?:auth|login_?check|check_?login|session|security|protect)[^'\"]*\.php['\"]")


def _php_include_regex(expr: str) -> re.Pattern[str] | None:
    """A path pattern for an `include`/`require` operand: literals stay, constants, variables and `{$x}` become `*`."""
    parts: list[str] = []
    for m in re.finditer(r"""(['"])((?:\\.|(?!\1).)*)\1|[^\s.'"()]+""", expr):
        if m.group(1):
            lit = re.sub(r"\{\$[^}]*\}|\$\w+", "*", m.group(2))
            parts.append(lit)
        else:
            parts.append("*")
    pat = "".join(parts)
    pat = re.sub(r"\*+", "*", pat)
    pat = re.sub(r"^(?:\*|\.{1,2}/|/)+", "", pat)
    literal = pat.replace("*", "")
    if len(literal) < 5 or not literal.strip("/."):
        return None
    return re.compile(r"(?:^|/)" + re.escape(pat).replace(r"\*", "[^/]*") + "$")


class _LexAnalyzer:
    def __init__(self, files: list[SourceFile]) -> None:
        self.files = files
        self.global_auth: dict[str, list[str]] = {}  # framework -> evidence
        self.protected_mounts: list[tuple[str, str]] = []  # (router identifier lower, evidence)
        self.protected_paths: list[tuple[str, str, str, int]] = []  # (mount path, evidence, file, line) from app.use(path, auth)
        self.permit_all: list[re.Pattern[str]] = []
        self.spring_any_authenticated = False
        self.asp_fallback = False
        self._rails_idx: tuple[dict[str, SourceFile], dict[str, str]] | None = None
        self.express_prefix = _express_mount_prefixes(files)
        self._js_funcs: dict[str, list[tuple[str, int]]] | None = None
        self._vapor_collections: dict[str, dict[str, Any]] = {}  # RouteCollection type -> prefix/auth of the group it is registered on
        self._scan_globals()

    def _scan_globals(self) -> None:
        for sf in self.files:
            t = sf.text
            if sf.language in ("javascript", "typescript"):
                for m in re.finditer(r"app\.use\(([^)]*)\)", t):
                    paths, mw = _express_use(m.group(1))
                    auth = _use_auth_names(mw)
                    if not auth:
                        continue
                    ev = f"app.use({m.group(0)[8:60]})"
                    idents = re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"(['\"`])[^'\"`]*\1", "", mw))
                    routers = [i for i in idents if not AUTH_NAME.search(i) and re.search(r"(?i)route", i)]
                    if routers:
                        for rt in routers:
                            self.protected_mounts.append((rt.lower(), ev))
                    elif paths:
                        line = t.count("\n", 0, m.start()) + 1
                        self.protected_paths.extend((p, ev, sf.path, line) for p in paths)
                    else:
                        self.global_auth.setdefault("express", []).append(ev)
                if re.search(r"useGlobalGuards\(|provide:\s*APP_GUARD", t):
                    self.global_auth.setdefault("nestjs", []).append("global guard (APP_GUARD/useGlobalGuards)")
            elif sf.language in ("java", "kotlin"):
                if re.search(r"anyRequest\(\)\s*\.\s*(authenticated|hasRole|hasAnyRole|fullyAuthenticated)", t) or (
                        sf.language == "kotlin"
                        and re.search(r"authorize\(\s*anyRequest\s*,\s*(authenticated|hasRole|hasAnyRole|fullyAuthenticated)", t)):
                    self.spring_any_authenticated = True
                    self.global_auth.setdefault("spring", []).append("SecurityFilterChain anyRequest().authenticated()")
                for m in re.finditer(r"(?:antMatchers|requestMatchers|mvcMatchers)\(([^)]*)\)\s*\.\s*permitAll\(\)", t):
                    for p in re.findall(r"\"([^\"]+)\"", m.group(1)):
                        self.permit_all.append(_ant_to_re(p))
                if sf.language == "kotlin":
                    for m in re.finditer(r"authorize\(\s*\"([^\"]+)\"\s*,\s*permitAll\b", t):
                        self.permit_all.append(_ant_to_re(m.group(1)))
                if re.search(r"@EnableGlobalMethodSecurity|@EnableMethodSecurity", t):
                    self.global_auth.setdefault("spring-method", []).append("method security enabled")
            elif sf.language == "csharp":
                if re.search(r"FallbackPolicy|RequireAuthenticatedUser\(\)|Filters\.Add\(\s*new\s+AuthorizeFilter|MapControllers\(\)\s*\.\s*RequireAuthorization", t):
                    self.asp_fallback = True
                    self.global_auth.setdefault("aspnetcore", []).append("global authorization fallback/filter")
            elif sf.language == "php":
                if re.search(r"Route::middleware\(\s*\[?['\"]auth", t):
                    pass

    def routes(self) -> list[_Route]:
        out: list[_Route] = []
        out.extend(self._servlets())
        for sf in self.files:
            if sf.language in ("javascript", "typescript"):
                out.extend(self._express(sf))
                out.extend(self._nest(sf))
            elif sf.language in ("java", "kotlin"):
                out.extend(self._spring(sf))
                if sf.language == "kotlin":
                    out.extend(self._ktor(sf))
            elif sf.language == "csharp":
                out.extend(self._aspnet(sf))
            elif sf.language == "php":
                out.extend(self._laravel(sf))
                out.extend(self._symfony(sf))
                out.extend(self._wordpress(sf))
                out.extend(self._php_router(sf))
            elif sf.language == "ruby" and sf.path.endswith("routes.rb"):
                out.extend(self._rails(sf))
            elif sf.language == "go":
                out.extend(self._go(sf))
            elif sf.language == "rust":
                out.extend(self._rust(sf))
            elif sf.language == "play-routes":
                out.extend(self._play(sf))
            elif sf.language == "swift":
                out.extend(self._vapor(sf))
            elif sf.language in ("c", "c++"):
                out.extend(self._cpp(sf))
            elif sf.language == "objective-c":
                out.extend(self._objc(sf))
        out.extend(self._php_scripts(framework_routes=any(r.framework in ("laravel", "symfony") for r in out)))
        out.extend(self._php_switch_pages())
        out.extend(self._php_include_pages())
        out.extend(self._htaccess_rewrites())
        self._apply_htaccess_access(out)
        self._apply_vapor_collections(out)
        return out

    def _objc(self, sf: SourceFile) -> list[_Route]:
        """GCDWebServer: `[server addHandlerForMethod:@"GET" path:@"/x" ...]` and `addGETHandlerForPath:`."""
        t = sf.text
        if "GCDWebServer" not in t:
            return []
        lines = t.splitlines()
        global_auth = ["GCDWebServer authentication configured"] if re.search(
            r"GCDWebServerOption_AuthenticationMethod|GCDWebServerOption_AuthenticationAccounts", t) else []
        out: list[_Route] = []
        for i, line in enumerate(lines):
            m = re.search(r"addHandlerForMethod:\s*@\"(\w+)\"\s*path:\s*@\"([^\"]*)\"", line) \
                or re.search(r"add(GET|POST|PUT|DELETE)HandlerForPath:\s*@\"([^\"]*)\"", line)
            if not m:
                continue
            r = _Route(m.group(1).upper(), m.group(2), "gcdwebserver", sf.path, i + 1, "block")
            r.params = ["capture"] if re.search(r"pathRegex|\(\.\*\)|\(\[", line) else []
            r.auth_evidence.extend(global_auth)
            body = _brace_region(lines, i)
            self._body_evidence(r, body)
            if re.search(r"headers\[@\"Authorization\"\]|valueForHTTPHeaderField:\s*@\"Authorization\"", body):
                r.auth_evidence.append("handler checks the Authorization header")
            out.append(r)
        return out

    # -- shared evidence on a handler body
    def _body_evidence(self, r: _Route, body: str) -> None:
        r.body = body
        if ROLE_NAME.search(body):
            r.role_evidence = r.role_evidence or f"handler references '{ROLE_NAME.search(body).group(0)}'"  # type: ignore[union-attr]
        mo = OWNER_NAME.search(body)
        if mo and not r.owner_evidence:
            r.owner_evidence = f"handler references '{mo.group(0)}'"
        if re.search(r"(?i)multer|upload|multipart|IFormFile|MultipartFile|move_uploaded_file|\$_FILES|req\.files", body):
            r.notes.append("file-upload")
        if re.search(r"(?i)axios\.|fetch\(|http\.get\(|HttpClient|RestTemplate|curl_init|Guzzle", body):
            r.notes.append("outbound-http")
        if re.search(r"(?i)Object\.assign\([^)]*req\.body|\.(create|update)\(\s*req\.body\s*\)|@RequestBody\s+\w*(Entity|Model)\b|"
                     r"->fill\(\s*\$request->all\(\)|\$request->all\(\)", body):
            r.notes.append("mass-assignment-pattern")
        for p in r.params:
            if ID_PARAM.match(p) and re.search(rf"(?<![\w$.]){re.escape(p)}(?![\w$])", body):
                for line in body.splitlines():
                    if DATA_ACCESS.search(line) and re.search(rf"(?<![\w$.]){re.escape(p)}(?![\w$])", line):
                        r.param_use.append(p)
                        break

    def _handler_defs(self, name: str, prefer: str) -> str:
        """Body of the JS/TS function `name` (a handler or a handler factory); the one in `prefer` first, otherwise only
        when exactly one file defines it."""
        if self._js_funcs is None:
            self._js_funcs = {}
            rx = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|"
                            r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)")
            for sf in self.files:
                if sf.language not in ("javascript", "typescript"):
                    continue
                for ln_no, ln in enumerate(sf.text.splitlines()):
                    dm = rx.match(ln)
                    if dm:
                        self._js_funcs.setdefault(dm.group(1) or dm.group(2), []).append((sf.path, ln_no))
        defs = self._js_funcs.get(name, [])
        pick = [d for d in defs if d[0] == prefer] or (defs if len(defs) == 1 else [])
        if len(pick) != 1:
            return ""
        path, ln_no = pick[0]
        sf = next(f for f in self.files if f.path == path)
        return _brace_region(sf.text.splitlines(), ln_no, 300)

    def _express(self, sf: SourceFile) -> list[_Route]:
        out: list[_Route] = []
        lines = sf.text.splitlines()
        base = sf.path.rsplit("/", 1)[-1].split(".")[0].lower()
        client_only = re.search(r"from\s+['\"](?:axios|react)['\"]|require\(\s*['\"]axios['\"]|\bfetch\(|axios\.create\(", sf.text) is not None \
            and re.search(r"\bexpress\b|\bRouter\(\)|fastify|\bkoa\b|@hapi|\bres\.(?:send|json|status)\b|\breply\.", sf.text) is None
        for i, line in enumerate(lines):
            m = None if line.lstrip().startswith(("//", "/*", "*")) else _EXPRESS_RT.search(line)
            if not m or m.group("obj") in ("axios", "http", "https", "got", "request", "superagent", "map", "cache", "headers", "params", "query"):
                continue
            if not re.search(r"\b(app|router|route|api|server|\w*[Rr]outer)\b", m.group("obj")):
                continue
            if client_only and re.fullmatch(r"(?i)api|http|client|\w*client|\w*api|server", m.group("obj")):
                continue  # `api.post('/banking/accounts/', payload)` in a browser bundle is an HTTP call, not a route
            prefix = self.express_prefix.get(sf.path, "") if m.group("obj") != "app" else ""
            r = _Route(m.group("m").upper(), _join_path(prefix, m.group("path")) if prefix else m.group("path"), "express", sf.path, i + 1,
                       f"{m.group('obj')}.{m.group('m')}('{m.group('path')}')")
            rest = m.group("rest") or ""
            # middleware between path and handler
            mids = re.findall(r"[A-Za-z_$][\w$.]*(?:\([^)]*\))?", rest.split("=>")[0].split("function")[0])
            for mid in mids:
                if AUTH_NAME.search(mid) and not re.search(r"(?i)^(req|res|next|err)$", mid):
                    r.auth_evidence.append(f"route middleware {mid[:40]}")
                if ROLE_NAME.search(mid):
                    r.role_evidence = f"route middleware {mid[:40]}"
                if re.search(r"(?i)limiter|rateLimit|throttle", mid):
                    r.notes.append("rate-limited")
            for pm in re.finditer(r":([A-Za-z_]\w*)", m.group("path")):
                r.params.append(pm.group(1))
            body = _brace_region(lines, i)
            if not r.auth_evidence:
                for rt, ev in self.protected_mounts:
                    if base and (base in rt or rt.replace("router", "").replace("routes", "").strip("_") and rt.replace("router", "").replace("routes", "") in base):
                        r.auth_evidence.append(f"mounted behind auth: {ev}")
                        break
            # `app.use('/prefix', auth)` covering this route's path (registered earlier when in the same file)
            if not r.auth_evidence:
                for prefix, ev, pfile, pline in self.protected_paths:
                    if _mount_covers(prefix, r.path) and (pfile != sf.path or pline < i + 1):
                        r.auth_evidence.append(f"path-scoped auth: {ev}")
                        break
            # router-level `router.use(auth)` or `router.use('/prefix', auth)` earlier in the same file
            if not r.auth_evidence:
                for j in range(i):
                    um = re.search(rf"\b{re.escape(m.group('obj'))}\.use\(([^)]*)\)", lines[j])
                    if not um:
                        continue
                    paths, mw = _express_use(um.group(1))
                    if _use_auth_names(mw) and (not paths or any(_mount_covers(p, r.path) for p in paths)):
                        r.auth_evidence.append(f"{m.group('obj')}.use({um.group(1)[:30]})")
                        break
            if not r.auth_evidence and "express" in self.global_auth:
                r.auth_evidence.append(self.global_auth["express"][0])
            if not r.auth_evidence:
                # the inline handler, or every function named in the registration (a handler factory such as
                # `wrap(handler())`, or a custom middleware): any of them rejecting a missing session is auth
                ev = _session_enforced(body)
                if not ev and "=>" not in rest and "function" not in rest:
                    plain = re.sub(r"(['\"`])[^'\"`]*\1", "", rest)
                    seen_names: set[str] = set()
                    for nm in reversed(re.findall(r"[A-Za-z_$][\w$]*(?=\s*[(,)])", plain)[:12]):
                        if nm in seen_names or nm in ("req", "res", "next", "err"):
                            continue
                        seen_names.add(nm)
                        ev = _session_enforced(self._handler_defs(nm, sf.path))
                        if ev:
                            break
                if ev:
                    r.auth_evidence.append(ev)
            if re.search(r"(?i)req\.(user|session\.user|auth)|res\.locals\.user", body) and not r.auth_evidence:
                r.notes.append("handler reads req.user without visible auth middleware")
            self._body_evidence(r, body)
            out.append(r)
        return out

    def _nest(self, sf: SourceFile) -> list[_Route]:
        if "@nestjs" not in sf.text:
            return []
        out: list[_Route] = []
        lines = sf.text.splitlines()
        cm = re.search(r"@Controller\(\s*(?:['\"`]([^'\"`]*)['\"`])?\s*\)", sf.text)
        if not cm:
            return []
        prefix = cm.group(1) or ""
        cls_idx = sf.text[:cm.start()].count("\n")
        cn = re.search(r"\bclass\s+(\w+)", sf.text[cm.end():])
        cls_name = cn.group(1) if cn else ""
        header = "\n".join(lines[max(0, cls_idx - 6): cls_idx + 2])
        cls_auth = ["class @UseGuards"] if re.search(r"@UseGuards\(", header) else []
        cls_public = bool(re.search(r"@Public\(", header))
        cls_role = "class @Roles/@RequirePermissions" if re.search(r"@(Roles|RequirePermissions|Permissions)\(", header) else ""
        for i, line in enumerate(lines):
            m = _NEST_VERB.search(line)
            if not m:
                continue
            ann = _nest_decorators(lines, i, cls_idx)
            r = _Route(m.group("m").upper().replace("ALL", "ANY"), _join_path(prefix, m.group("p") or ""), "nestjs", sf.path, i + 1,
                       f"{prefix or 'controller'}.{m.group('m')}")
            if re.search(r"@UseGuards\(", ann):
                r.auth_evidence.append("method @UseGuards")
            r.auth_evidence.extend(cls_auth)
            if cls_public or re.search(r"@Public\(|@SkipAuth\(|@AllowAnonymous\(", ann):
                r.public_evidence = "@Public()"
            if re.search(r"@(Roles|RequirePermissions|Permissions)\(", ann):
                r.role_evidence = "method @Roles/@RequirePermissions"
            r.role_evidence = r.role_evidence or cls_role
            if re.search(r"@Throttle\(|ThrottlerGuard", ann + header):
                r.notes.append("rate-limited")
            if not r.auth_evidence and "nestjs" in self.global_auth:
                r.auth_evidence.append(self.global_auth["nestjs"][0])
            sig_idx = i + 1
            while sig_idx < len(lines) and not re.search(r"\w+\s*\(", lines[sig_idx]):
                sig_idx += 1
            sig_lines = "\n".join(lines[sig_idx: sig_idx + 6])
            if cls_name:
                for k in range(i + 1, min(len(lines), i + 60)):  # past stacked decorators (`@ApiOkResponse({...})`) to the method
                    mname = re.match(r"\s*(?:(?:public|private|protected|async|static)\s+)*(\w+)\s*[(<]", lines[k])
                    if mname and mname.group(1) not in ("if", "for", "while", "switch", "return", "catch"):
                        r.handler = f"{cls_name}.{mname.group(1)}"
                        break
            r.params = [n for n in re.findall(r"@Param\(\s*['\"](\w+)['\"]\s*\)\s*(\w+)", sig_lines) for n in [n[1]]] + \
                [n for n in re.findall(r"@Query\(\s*['\"](\w+)['\"]\s*\)\s*(\w+)", sig_lines) for n in [n[1]]]
            body = _brace_region(lines, sig_idx)
            self._body_evidence(r, body)
            if re.search(r"@(Req|Request)\(\)", sig_lines) or re.search(r"@(User|CurrentUser|AuthUser)\(", sig_lines):
                r.owner_evidence = r.owner_evidence or "authenticated principal injected (@User/@Req)"
            out.append(r)
        return out

    def _servlets(self) -> list[_Route]:
        """`HttpServlet` subclasses: one route per `doGet`/`doPost`/... method at each path the class is mapped to by
        `@WebServlet("/x")` or by a registration anywhere in the project (`servlet(new AccountServlet(svc), "/accounts")`,
        `new ServletRegistrationBean(new X(), "/x")`)."""
        servlets: dict[str, tuple[SourceFile, list[str]]] = {}
        for sf in self.files:
            if sf.language != "java" or "Servlet" not in sf.text:
                continue
            for cm in re.finditer(r"\bclass\s+(\w+)[^{;]*?\bextends\s+(?:\w+\.)*(?:HttpServlet|GenericServlet)\b", sf.text):
                head = sf.text[max(0, cm.start() - 400):cm.start()]
                paths = re.findall(r'"(/[^"]*)"', head[head.rfind("@WebServlet"):]) if "@WebServlet" in head else []
                servlets[cm.group(1)] = (sf, paths)
        if not servlets:
            return []
        for sf in self.files:
            if sf.language != "java":
                continue
            for name, (_, paths) in servlets.items():
                for rm in re.finditer(rf'\bnew\s+{re.escape(name)}\s*\((?:[^()]|\([^()]*\))*\)\s*,\s*"(/[^"]*)"', sf.text):
                    if rm.group(1) not in paths:
                        paths.append(rm.group(1))
        out: list[_Route] = []
        for name, (sf, paths) in sorted(servlets.items()):
            lines = sf.text.splitlines()
            for path in paths:
                for k, ln in enumerate(lines):
                    dm = re.search(r"\bvoid\s+do(Get|Post|Put|Delete|Head|Options)\s*\(", ln)
                    if dm is None:
                        continue
                    body = _brace_region(lines, k)
                    rt = _Route(dm.group(1).upper(), path, "servlet", sf.path, k + 1, f"{name}.do{dm.group(1)}")
                    rt.params = sorted(set(re.findall(r'getParameter\(\s*"(\w+)"', body)))
                    self._body_evidence(rt, body)
                    out.append(rt)
        return out

    def _spring(self, sf: SourceFile) -> list[_Route]:
        if not re.search(r"@(RestController|Controller)\b", sf.text):
            return []
        out: list[_Route] = []
        lines = sf.text.splitlines()
        prefix = ""
        cls_idx = 0
        for i, line in enumerate(lines):
            if re.search(r"\bclass\s+\w+", line):
                cls_idx = i
                head = "\n".join(lines[max(0, i - 6): i + 1])
                pm = re.search(r"@RequestMapping\(\s*(?:value\s*=\s*|path\s*=\s*)?[{\[]?\s*\"([^\"]*)\"", head)
                prefix = pm.group(1) if pm else ""
                cls_head = head
                break
        else:
            return []
        cls_auth = bool(re.search(r"@(PreAuthorize|Secured|RolesAllowed)\(", cls_head))
        cls_role = bool(re.search(r"@(PreAuthorize\([^)]*(hasRole|hasAuthority|hasAnyRole)|Secured|RolesAllowed)", cls_head))
        for i, line in enumerate(lines):
            m = _SPRING_VERB.search(line)
            if not m or i <= cls_idx:
                continue
            meth = m.group("m").upper()
            if meth == "REQUEST":
                mm = re.search(r"RequestMethod\.(\w+)", line)
                meth = mm.group(1) if mm else "ANY"
            path = _join_path(prefix, m.group("p") or "")
            ann = "\n".join(lines[max(cls_idx + 1, i - 5): i + 1])
            r = _Route(meth, path, "spring", sf.path, i + 1, f"{path}")
            if re.search(r"@(PreAuthorize|Secured|RolesAllowed)\(", ann) or cls_auth:
                r.auth_evidence.append("method/class security annotation")
            if re.search(r"@PreAuthorize\([^)]*(hasRole|hasAuthority|hasAnyRole|hasAnyAuthority)|@Secured|@RolesAllowed", ann) or cls_role:
                r.role_evidence = "annotation-based role check"
            if re.search(r"@PreAuthorize\([^)]*(principal|authentication|#)", ann):
                r.owner_evidence = "@PreAuthorize references principal/argument (ownership expression)"
            if any(p.search(path) for p in self.permit_all):
                r.public_evidence = "permitAll() matcher in SecurityFilterChain"
            elif self.spring_any_authenticated and not r.auth_evidence:
                r.auth_evidence.append("SecurityFilterChain anyRequest().authenticated()")
            kotlin = sf.language == "kotlin"
            sig_end = (r"\)\s*(?::\s*[\w<>?.,\s]+?)?\s*[{=]" if kotlin else r"\)\s*(throws[^{]*)?\{")
            sig_idx = i
            while sig_idx < len(lines) and not re.search(sig_end, lines[sig_idx]):
                sig_idx += 1
            sig = "\n".join(lines[i: sig_idx + 1])
            if kotlin:
                r.params = re.findall(r"@(?:PathVariable|RequestParam)(?:\([^)]*\))?\s+(?:val\s+|var\s+)?(\w+)\s*:", sig)
                if re.search(r"@AuthenticationPrincipal|:\s*(?:Principal|Authentication)\b", sig):
                    r.owner_evidence = r.owner_evidence or "authenticated principal injected"
            else:
                r.params = re.findall(r"@(?:PathVariable|RequestParam)(?:\([^)]*\))?\s+[\w<>\[\],.?]+\s+(\w+)", sig)
                if re.search(r"@AuthenticationPrincipal|Principal\s+\w+|Authentication\s+\w+", sig):
                    r.owner_evidence = r.owner_evidence or "authenticated principal injected"
            if kotlin and "{" not in lines[min(sig_idx, len(lines) - 1)].split("=", 1)[-1] and "=" in lines[min(sig_idx, len(lines) - 1)]:
                body = "\n".join(lines[sig_idx: sig_idx + 4])  # expression-bodied function
            else:
                body = _brace_region(lines, sig_idx)
            self._body_evidence(r, body)
            out.append(r)
        return out

    def _aspnet(self, sf: SourceFile) -> list[_Route]:
        out: list[_Route] = []
        lines = sf.text.splitlines()
        for cls_idx, cname, base in _asp_classes(lines):
            body_end = min(len(lines), cls_idx + 1 + len(_brace_region(lines, cls_idx, 4000).splitlines()))
            head = "\n".join(_attr_block(lines, cls_idx))
            rm = re.search(r"\[Route\(\s*\"([^\"]*)\"", head)
            api = "[ApiController]" in head or "ControllerBase" in base
            ctl = cname[:-len("Controller")] if cname.endswith("Controller") else cname
            cls_auth = bool(re.search(r"\[Authorize", head))
            cls_anon = bool(re.search(r"\[AllowAnonymous\]", head))
            cls_role = bool(re.search(r"\[Authorize\([^)]*(Roles|Policy)", head))
            seen_actions: set[int] = set()
            for i in range(cls_idx + 1, body_end):
                m = _ASP_VERB.search(lines[i])
                action_line = i
                implicit = False
                if not m:
                    # an MVC `Controller` action without a verb attribute answers every verb on the conventional route
                    am = _ASP_ACTION.match(lines[i]) if not api else None
                    if am is None or "[NonAction]" in "\n".join(_attr_block(lines, i)):
                        continue
                    if any(_ASP_VERB.search(a) for a in _attr_block(lines, i)):
                        continue
                    implicit = True
                ann_lines = _attr_block(lines, action_line)
                ann = "\n".join([*ann_lines, *lines[i:i + 3]] if m else ann_lines)
                template = (m.group("p") if m else None)
                if m is None or template is None:
                    rt = re.search(r"\[Route\(\s*\"([^\"]*)\"", ann)
                    template = rt.group(1) if rt else None
                sig_idx = i
                while sig_idx < len(lines) and not re.search(r"\w+\s*\(", re.sub(r"\[[^\]]*\]", "", lines[sig_idx])):
                    sig_idx += 1
                if sig_idx in seen_actions and implicit:
                    continue
                seen_actions.add(sig_idx)
                sig_line = re.sub(r"\[[^\]]*\]", "", lines[sig_idx]) if sig_idx < len(lines) else ""
                nm = re.findall(r"(\w+)\s*(?:<[^>]*>)?\s*\(", sig_line)
                action = nm[0] if nm else ""
                path = _asp_path(rm.group(1) if rm else None, template, ctl, action)
                method = (m.group("m").upper() if m else "ANY")
                r = _Route(method, path, "aspnetcore", sf.path, i + 1, "action")
                if re.search(r"\[Authorize", ann) or cls_auth:
                    r.auth_evidence.append("[Authorize]")
                if re.search(r"\[AllowAnonymous\]", ann) or cls_anon:
                    r.public_evidence = "[AllowAnonymous]"
                    r.auth_evidence = [] if cls_anon and not re.search(r"\[Authorize", ann) else r.auth_evidence
                if re.search(r"\[Authorize\([^)]*(Roles|Policy)", ann) or cls_role:
                    r.role_evidence = "[Authorize(Roles/Policy)]"
                if self.asp_fallback and not r.auth_evidence and not r.public_evidence:
                    r.auth_evidence.append("global authorization fallback/filter")
                r.params = _signature_params(lines, sig_idx)
                body = _brace_region(lines, sig_idx)
                self._body_evidence(r, body)
                if re.search(r"\bUser\.(Identity|Claims|FindFirst|IsInRole)|GetUserId\(\)|CurrentUser", body):
                    r.owner_evidence = r.owner_evidence or "reads authenticated User principal"
                out.append(r)
        for m in _MIN_API.finditer(sf.text):
            ln = sf.text[:m.start()].count("\n")
            stmt = " ".join(lines[ln: ln + 4])
            r = _Route(m.group("m").upper(), m.group("p"), "aspnetcore-minimal", sf.path, ln + 1, "minimal api")
            if re.search(r"RequireAuthorization\(", stmt):
                r.auth_evidence.append(".RequireAuthorization()")
            if re.search(r"AllowAnonymous\(\)", stmt):
                r.public_evidence = ".AllowAnonymous()"
            if self.asp_fallback and not r.auth_evidence:
                r.auth_evidence.append("global authorization fallback")
            r.params = re.findall(r"\{(\w+)\}", m.group("p"))
            self._body_evidence(r, stmt)
            out.append(r)
        return out

    def _laravel_controller(self, name: str) -> SourceFile | None:
        short = name.split("\\")[-1]
        return next((f for f in self.files if f.path.endswith(f"{short}.php")), None)

    def _laravel_bind(self, r: _Route, stmt: str, cname: str, method: str) -> str:
        """Join a route to its controller method: auth evidence from the constructor, the handler name, the parameters and
        the method body (returned for the evidence checks)."""
        r.handler = f"{cname.split(chr(92))[-1]}@{method}"
        cf = self._laravel_controller(cname)
        if cf is None:
            return stmt
        cl = cf.text.splitlines()
        mi = next((k for k, ln in enumerate(cl) if re.search(rf"function\s+{re.escape(method)}\s*\(", ln)), None)
        if mi is None:
            return stmt
        if re.search(r"\$this->middleware\(\s*['\"]auth", cf.text):
            r.auth_evidence.append("controller constructor middleware('auth')")
        r.params = r.params or _signature_params(cl, mi)
        return _brace_region(cl, mi)

    def _laravel(self, sf: SourceFile) -> list[_Route]:
        if "Route::" not in sf.text:
            return []
        out: list[_Route] = []
        lines = sf.text.splitlines()
        group_stack: list[tuple[int, bool, bool, bool, str]] = []  # (open-brace depth, auth, public, role, prefix)
        depth = 0
        std = {"index": ("GET", ""), "create": ("GET", "/create"), "store": ("POST", ""), "show": ("GET", "/{id}"),
               "edit": ("GET", "/{id}/edit"), "update": ("PUT", "/{id}"), "destroy": ("DELETE", "/{id}")}
        for i, line in enumerate(lines):
            gm = re.search(r"(Route::middleware\(([^)]*)\)|Route::prefix\(([^)]*)\)|Route::group\(\s*\[([^\]]*)\])", line)
            if gm and ("group(" in line or "->group" in line):
                mw = " ".join(g for g in (gm.group(2), gm.group(4)) if g)
                pm = re.search(r"prefix\(\s*['\"]([^'\"]*)['\"]|['\"]prefix['\"]\s*=>\s*['\"]([^'\"]*)['\"]", line)
                prefix = (pm.group(1) or pm.group(2) or "") if pm else ""
                group_stack.append((depth, bool(re.search(r"auth|sanctum|jwt|passport", mw)), False,
                                    bool(re.search(r"role|can:|admin|permission", mw)), prefix))
            depth += line.count("{") - line.count("}")
            while group_stack and depth <= group_stack[-1][0] and "});" in line:
                group_stack.pop()
            m = _LARAVEL.search(line)
            if not m:
                continue
            stmt = " ".join(lines[i: i + 4]).split(";")[0]
            gprefix = "/".join(g[4].strip("/") for g in group_stack if g[4])
            verb = m.group("m").lower()
            base = _join_path(gprefix, m.group("p"))

            def finish(r: _Route, stmt: str = stmt) -> None:
                if re.search(r"->middleware\(\s*\[?[^)]*(auth|sanctum|jwt|passport)", stmt):
                    r.auth_evidence.append("->middleware(auth)")
                if re.search(r"->middleware\(\s*\[?[^)]*(can:|role|admin|permission)", stmt):
                    r.role_evidence = "->middleware(can:/role)"
                if any(g[1] for g in group_stack):
                    r.auth_evidence.append("route group middleware auth")
                if any(g[3] for g in group_stack):
                    r.role_evidence = r.role_evidence or "route group role/can middleware"
                if "withoutMiddleware" in stmt:
                    r.public_evidence = "withoutMiddleware"

            if verb in ("resource", "apiresource"):
                rc = re.search(r",\s*([\w\\]+)::class", stmt)
                if rc is None:
                    r = _Route("ANY", base, "laravel", sf.path, i + 1, m.group("p"))
                    finish(r)
                    self._body_evidence(r, stmt)
                    out.append(r)
                    continue
                acts = [a for a in std if not (verb == "apiresource" and a in ("create", "edit"))]
                only = re.search(r"->only\(\s*\[([^\]]*)\]", stmt)
                exc = re.search(r"->except\(\s*\[([^\]]*)\]", stmt)
                if only:
                    acts = [a for a in acts if a in re.findall(r"['\"](\w+)['\"]", only.group(1))]
                if exc:
                    acts = [a for a in acts if a not in re.findall(r"['\"](\w+)['\"]", exc.group(1))]
                cf = self._laravel_controller(rc.group(1))
                single = re.sub(r"s$", "", m.group("p").strip("/").split("/")[-1])
                for a in acts:
                    if cf is not None and not re.search(rf"function\s+{a}\s*\(", cf.text):
                        continue  # only the methods the controller defines are routed
                    meth, tail = std[a]
                    r = _Route(meth, base + tail.replace("{id}", "{" + single + "}"), "laravel", sf.path, i + 1, m.group("p"))
                    r.params = re.findall(r"\{(\w+)\??\}", r.path)
                    finish(r)
                    self._body_evidence(r, self._laravel_bind(r, stmt, rc.group(1), a))
                    out.append(r)
                continue
            rm = verb.upper()
            r = _Route("ANY" if rm in ("ANY",) else rm, base, "laravel", sf.path, i + 1, m.group("p"))
            finish(r)
            r.params = re.findall(r"\{(\w+)\??\}", m.group("p"))
            body = stmt
            # `[Ctrl::class, 'method']`, `'Ctrl@method'` (Laravel 7 and older), or an invokable `Ctrl::class`
            tgt = re.search(r"\[\s*([\w\\]+)::class\s*,\s*['\"](\w+)['\"]", stmt) or \
                re.search(r"['\"]([\w\\]+)@(\w+)['\"]", stmt)
            if tgt:
                body = self._laravel_bind(r, stmt, tgt.group(1), tgt.group(2))
            else:
                inv = re.search(r",\s*([\w\\]+)::class\s*\)", stmt)
                if inv:
                    body = self._laravel_bind(r, stmt, inv.group(1), "__invoke")
            self._body_evidence(r, body)
            out.append(r)
        return out

    # -- Ruby on Rails: config/routes.rb joined to the controller's callbacks and action body
    def _rails_index(self) -> tuple[dict[str, SourceFile], dict[str, str]]:
        if self._rails_idx is None:
            classes: dict[str, SourceFile] = {}
            parents: dict[str, str] = {}
            for f in self.files:
                if f.language != "ruby":
                    continue
                for m in re.finditer(r"^\s*class\s+([A-Z][\w:]*)\s*<\s*([A-Z][\w:]*)", f.text, re.M):
                    classes[m.group(1)] = f
                    parents[m.group(1)] = m.group(2)
            self._rails_idx = (classes, parents)
        return self._rails_idx

    @staticmethod
    def _rails_callbacks(text: str) -> list[tuple[bool, list[str], set[str] | None, set[str] | None, bool]]:
        """(is_skip, names, only, except, conditional) for each before_action/skip_before_action."""
        out = []
        for m in re.finditer(r"^\s*(skip_)?before_(?:action|filter)\b([^\n]*)", text, re.M):
            rest = m.group(2)
            names = re.findall(r":([A-Za-z_]\w*[!?]?)", re.split(r"\b(?:only|except|if|unless|prepend)\s*:", rest)[0])

            def opt(key: str, rest: str = rest) -> set[str] | None:
                om = re.search(rf"\b{key}:\s*(?:\[([^\]]*)\]|(:\w+))", rest)
                if not om:
                    return None
                return set(re.findall(r":(\w+)", om.group(1) or om.group(2)))

            out.append((bool(m.group(1)), names, opt("only"), opt("except"), bool(re.search(r"\b(if|unless):", rest))))
        return out

    def _rails_action_info(self, cls: str, action: str) -> tuple[list[str], str, str]:
        """Auth evidence, role evidence and skip evidence for `action` along the controller's class chain."""
        classes, parents = self._rails_index()
        chain: list[str] = []
        cur = cls
        while cur and cur in classes and cur not in chain and len(chain) < 6:
            chain.append(cur)
            cur = parents.get(cur, "")
        auth: list[str] = []
        role = ""
        skipped = ""
        for c in reversed(chain):  # base class first so a subclass skip wins
            for is_skip, names, only, exc, cond in self._rails_callbacks(classes[c].text):
                if (only is not None and action not in only) or (exc is not None and action in exc):
                    continue
                for n in names:
                    is_auth = bool(_RAILS_AUTH.search(n))
                    if is_skip and is_auth:
                        skipped = f"skip_before_action :{n}"
                        auth = []
                    elif is_auth and not is_skip:
                        auth.append(f"before_action :{n}" + (" (conditional)" if cond else "") + f" in {c}")
                        skipped = ""
                    elif not is_skip and _RAILS_ROLE.search(n):
                        role = f"before_action :{n} in {c}"
        return auth, role, skipped

    def _rails_controller_file(self, ns: list[str], ctrl: str) -> tuple[SourceFile | None, str]:
        classes, _ = self._rails_index()
        parts = [p for p in ns if p] + ctrl.split("/")
        cname = "::".join("".join(w.capitalize() for w in p.split("_")) for p in parts) + "Controller"
        if cname in classes:
            return classes[cname], cname
        short = cname.split("::")[-1]
        for k, f in classes.items():
            if k.split("::")[-1] == short and f.path.endswith(f"{parts[-1]}_controller.rb"):
                return f, k
        return None, cname

    def _rails(self, sf: SourceFile) -> list[_Route]:
        out: list[_Route] = []
        lines = sf.text.splitlines()
        frames: list[dict[str, Any]] = []  # block stack: prefix, module, auth, role
        std = {"index": ("GET", ""), "create": ("POST", ""), "show": ("GET", "/:id"), "update": ("PATCH", "/:id"),
               "destroy": ("DELETE", "/:id"), "new": ("GET", "/new"), "edit": ("GET", "/:id/edit")}

        def add(method: str, path: str, ctrl: str, action: str, line_no: int, absolute: bool = False, generated: bool = False) -> None:
            prefix = "".join(f["prefix"] for f in frames)
            ns = [f["module"] for f in frames if f["module"]]
            auth_block = any(f["auth"] for f in frames)
            role_block = any(f["role"] for f in frames)
            full = "/" + "/".join(x for x in (path if absolute else prefix + "/" + path.lstrip("/")).split("/") if x)
            r = _Route(method, full, "rails", sf.path, line_no, f"{ctrl}#{action}")
            r.params = re.findall(r":(\w+)", full)
            if auth_block:
                r.auth_evidence.append("routes.rb authenticate/authenticated block")
            if role_block:
                r.role_evidence = "routes.rb constraints block (admin/role)"
            cf, cname = self._rails_controller_file(ns, ctrl)
            body = ""
            if generated and cf is not None and not re.search(rf"^\s*def\s+{re.escape(action)}\b", cf.text, re.M) \
                    and not re.search(r"^\s*include\b|method_missing|define_method", cf.text, re.M):
                return  # `resources` lists seven actions, but only the ones the controller defines are routed
            if cf is not None:
                a, ro, skipped = self._rails_action_info(cname, action)
                r.auth_evidence.extend(a)
                if ro:
                    r.role_evidence = r.role_evidence or ro
                if skipped and not auth_block:
                    r.public_evidence = skipped
                cl = cf.text.splitlines()
                di = next((k for k, ln in enumerate(cl) if re.match(rf"^\s*def\s+{re.escape(action)}\b", ln)), None)
                if di is not None:
                    ind = len(cl[di]) - len(cl[di].lstrip())
                    end = di + 1
                    while end < len(cl) and not (re.match(r"^\s*end\b", cl[end]) and len(cl[end]) - len(cl[end].lstrip()) <= ind):
                        end += 1
                    body = "\n".join(cl[di: min(end + 1, di + 150)])
                    r.handler = f"{cname}#{action}"
            else:
                r.notes.append("controller file not found in the uploaded source")
            self._body_evidence(r, body)
            if re.search(r"params\.permit!|\.(create|update|new|update_attributes)!?\(\s*params\b(?!\s*\.\s*require)", body):
                r.notes.append("mass-assignment-pattern")
            if re.search(r"\bsend_file\b|send_data\b|\.attach\(", body):
                r.notes.append("file-upload")
            out.append(r)

        for i, line in enumerate(lines):
            st = re.sub(r"(^|\s)#(\s.*)?$", "", line).strip()
            if not st:
                continue
            if st == "end":
                if frames:
                    frames.pop()
                continue
            opens = bool(re.search(r"\bdo(\s*\|[^|]*\|)?$", st)) or bool(re.match(r"(if|unless|case|begin)\b", st))
            frame: dict[str, Any] = {"prefix": "", "module": "", "auth": False, "role": False}
            m = re.match(r"namespace\s+[:'\"](\w+)", st)
            if m:
                frame["prefix"], frame["module"] = "/" + m.group(1), m.group(1)
            m = re.match(r"scope\b(.*)", st)
            if m and opens:
                pm = re.search(r"(?:path:\s*|\(\s*|^\s*)['\"]/?([\w/:-]+)['\"]", m.group(1))
                mod = re.search(r"module:\s*['\":](\w+)", m.group(1))
                if pm:
                    frame["prefix"] = "/" + pm.group(1)
                if mod:
                    frame["module"] = mod.group(1)
            if re.match(r"(authenticate|authenticated)\b", st):
                frame["auth"] = True
            if re.match(r"constraints\b", st) and re.search(r"(?i)admin|role|staff|super", st):
                frame["role"] = True
            rm = re.match(r"(resources|resource)\s+:(\w+)(.*)", st)
            if rm:
                kind, name, rest = rm.groups()
                plural = kind == "resources"
                only = re.search(r"only:\s*(?:\[([^\]]*)\]|(:\w+))", rest)
                exc = re.search(r"except:\s*(?:\[([^\]]*)\]|(:\w+))", rest)
                acts = list(std) if plural else ["show", "create", "update", "destroy", "new", "edit"]
                if only:
                    acts = [a for a in acts if a in re.findall(r":(\w+)", only.group(1) or only.group(2))]
                if exc:
                    acts = [a for a in acts if a not in re.findall(r":(\w+)", exc.group(1) or exc.group(2))]
                pm = re.search(r"path:\s*['\"]([^'\"]+)['\"]", rest)
                seg = pm.group(1) if pm else name
                cm = re.search(r"controller:\s*['\"]([\w/]+)['\"]", rest)
                ctrl = cm.group(1) if cm else name
                for a in acts:
                    meth, tail = std[a]
                    if not plural:
                        tail = tail.replace("/:id", "")
                    add(meth, f"{seg}{tail}", ctrl, a, i + 1, generated=True)
                if opens:
                    frame["prefix"] = f"/{seg}/:{name.rstrip('s')}_id" if plural else f"/{seg}"
                    frame.update(kind="resource", seg=seg, ctrl=ctrl, plural=plural,
                                 anc="".join(f["prefix"] for f in frames))
                    frames.append(frame)
                continue
            bm = re.match(r"(collection|member)\s+do\b", st)
            if bm and frames and frames[-1].get("kind") == "resource":
                frame.update(kind=bm.group(1))
                frames.append(frame)
                continue
            rtm = re.match(r"root\s+(?:to:\s*)?['\"](\w[\w/]*)#(\w+)['\"]", st)
            if rtm:
                add("GET", "/", rtm.group(1), rtm.group(2), i + 1, absolute=True)
                continue
            vm = re.match(r"(get|post|put|patch|delete|match)\s+['\":]?([^'\",\s]+)['\"]?\s*(?:,\s*(.*)|=>\s*(.*))?$", st)
            if vm and not opens:
                meth = vm.group(1).upper() if vm.group(1) != "match" else "ANY"
                tm = re.search(r"['\"](\w[\w/]*)#(\w+)['\"]", st)
                res = frames[-2] if len(frames) > 1 and frames[-1].get("kind") in ("collection", "member") else (frames[-1] if frames else {})
                if tm:
                    add(meth, vm.group(2), tm.group(1), tm.group(2), i + 1)
                elif res.get("kind") == "resource" and re.fullmatch(r"\w+", vm.group(2)):
                    # `get "account_settings"` inside `resources :users do`: an action of that controller, nested,
                    # or on the collection / member when the block says so
                    top = frames[-1].get("kind")
                    base = (f"{res['anc']}/{res['seg']}" if top == "collection"
                            else f"{res['anc']}/{res['seg']}/:id" if top == "member"
                            else res["anc"] + res["prefix"])
                    add(meth, f"{base}/{vm.group(2)}", res["ctrl"], vm.group(2), i + 1, absolute=True)
                else:
                    r = _Route(meth, "/" + vm.group(2).lstrip("/"), "rails", sf.path, i + 1, "route")
                    r.notes.append("route target not resolved (lambda, mounted engine or dynamic)")
                    out.append(r)
                continue
            if opens:
                frames.append(frame)
        return out

    # -- Go: gin / echo / fiber / chi / gorilla-mux / net/http route registrations
    def _go(self, sf: SourceFile) -> list[_Route]:
        if not re.search(r"\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Handle|HandleFunc|Group|Route|Any)\(", sf.text):
            return []
        out: list[_Route] = []
        lines = sf.text.splitlines()
        groups: dict[str, dict[str, Any]] = {}  # router variable -> {prefix, auth, role}

        def info(var: str) -> dict[str, Any]:
            return groups.setdefault(var, {"prefix": "", "auth": [], "role": ""})

        table_calls = self._go_table_routes(lines)
        stmts = [(i, st) for i, line in enumerate(lines) for st in table_calls.get(i, [re.sub(r"\s//.*$", "", line).strip()])]
        for i, st in stmts:
            gm = re.match(r"(\w+)\s*:?=\s*(\w+)\.(?:Group|PathPrefix|Subrouter)\(\s*\"([^\"]*)\"\s*(?:,(.*))?\)", st)
            if gm:
                new, parent, prefix, rest = gm.groups()
                p = info(parent)
                g = info(new)
                g["prefix"] = p["prefix"] + prefix
                g["auth"] = list(p["auth"])
                g["role"] = p["role"]
                for mw in re.findall(r"[A-Za-z_][\w.]*(?:\([^)]*\))?", rest or ""):
                    if _GO_AUTH.search(mw):
                        g["auth"].append(f"group middleware {mw[:40]}")
                    elif _GO_ROLE.search(mw):
                        g["role"] = f"group middleware {mw[:40]}"
                continue
            um = re.match(r"(\w+)\.(?:Use|With)\((.*)\)", st)
            if um:
                g = info(um.group(1))
                for mw in re.findall(r"[A-Za-z_][\w.]*(?:\([^)]*\))?", um.group(2)):
                    if _GO_AUTH.search(mw):
                        g["auth"].append(f"{um.group(1)}.Use({mw[:40]})")
                    elif _GO_ROLE.search(mw):
                        g["role"] = f"{um.group(1)}.Use({mw[:40]})"
                continue
            rm = _GO_ROUTE.search(st)
            if not rm:
                continue
            var, verb, path, rest = rm.group("v"), rm.group("m"), rm.group("p"), rm.group("rest") or ""
            if not rest.strip(", ") or not re.match(r"(?:(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?/", path):
                continue  # not a route registration (HTTP client call, cache lookup, ...)
            method = verb.upper()
            if verb in ("Handle", "HandleFunc", "Any", "Match"):
                method = "ANY"
                mm = re.match(r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/.*)", path)
                if mm:
                    method, path = mm.group(1), mm.group(2)
                ml = re.search(r"\.Methods\(\s*\"(\w+)\"", st)
                if ml:
                    method = ml.group(1).upper()
            g = info(var)
            full = "/" + "/".join(x for x in (g["prefix"] + "/" + path.lstrip("/")).split("/") if x)
            args = [a.strip() for a in re.findall(r"[A-Za-z_][\w.]*(?:\([^)]*\))?", rest)]
            handler_name = args[-1] if args else ""
            r = _Route(method, full, "go", sf.path, i + 1, handler_name or "handler")
            r.params = re.findall(r"[:*{](\w+)\}?", path)
            r.auth_evidence.extend(g["auth"])
            r.role_evidence = g["role"]
            for mw in args[:-1]:
                if _GO_AUTH.search(mw):
                    r.auth_evidence.append(f"route middleware {mw[:40]}")
                elif _GO_ROLE.search(mw):
                    r.role_evidence = f"route middleware {mw[:40]}"
            if re.search(r"(?i)ratelimit|limiter|throttle", rest):
                r.notes.append("rate-limited")
            body = ""
            short = handler_name.split("(")[0].split(".")[-1]
            found = self._go_handler(short) if short else None
            if found is not None:
                body, r.handler = found
            if not body:
                inline = re.search(r"func\s*\(", rest)
                if inline:
                    body = _brace_region(lines, i)
                else:
                    r.notes.append("handler function not found in the uploaded source")
            self._body_evidence(r, body)
            if re.search(r"\bUser(ID|Id)\b|ctx\.Value\(|c\.Get\(\"(user|claims)|claims\b", body) and not r.owner_evidence:
                r.owner_evidence = "handler reads the authenticated user/claims"
            if re.search(r"(?i)FormFile|MultipartForm|SaveUploadedFile", body):
                r.notes.append("file-upload")
            if re.search(r"http\.(Get|Post|NewRequest)\(|http\.DefaultClient", body):
                r.notes.append("outbound-http")
            if re.search(r"ShouldBind\w*\(\s*&?\w*(?:model|entity|user)\b|BodyParser\(&?\w*(?:model|entity|user)\b", body):
                r.notes.append("mass-assignment-pattern")
            out.append(r)
        return out

    def _go_table_routes(self, lines: list[str]) -> dict[int, list[str]]:
        """Route tables: `for _, e := range routes { r.HandleFunc(e.Path, e.Handler) }` over a slice literal whose entries
        hold the path, optionally the verb, and the handler (`{"/run", runHandler}` or `{Path: "/run", Handler: runHandler}`).
        Returns, for the line of the registering call, one synthetic registration statement per table entry."""
        out: dict[int, list[str]] = {}
        for i, line in enumerate(lines):
            cm = _GO_TABLE_CALL.search(line)
            if cm is None or cm.group(3) != cm.group(5):
                continue
            var, loopvar, path_field, handler_field = cm.group(1), cm.group(3), cm.group(4), cm.group(6)
            table = ""
            for k in range(i - 1, max(i - 12, -1), -1):
                lm = re.search(rf"\bfor\s+(?:\w+\s*,\s*)?{re.escape(loopvar)}\s*:?=\s*range\s+([\w.]+)", lines[k])
                if lm:
                    table = lm.group(1).split(".")[-1]
                    break
            if not table:
                continue
            for entry in self._go_table_entries(table):
                path, verb, handler = entry.get(path_field) or entry.get("#path"), entry.get("Method") or entry.get("#method"), \
                    entry.get(handler_field) or entry.get("#handler")
                if not (path and handler):
                    continue
                call = verb.title() if verb and verb.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE") else "HandleFunc"
                out.setdefault(i, []).append(f'{var}.{call}("{path}", {handler})')
        return out

    def _go_table_entries(self, table: str) -> list[dict[str, str]]:
        for f in self.files:
            if f.language != "go":
                continue
            fl = f.text.splitlines()
            start = next((k for k, ln in enumerate(fl) if re.match(rf"\s*(?:var\s+)?{re.escape(table)}\s*(?::=|=)\s*\[\][^{{]*\{{\s*$", ln)), None)
            if start is None:
                continue
            entries: list[dict[str, str]] = []
            for ln in _brace_region(fl, start).splitlines()[1:]:
                em = re.match(r"\s*(?:\w+\s*)?\{(.*)\}\s*,?\s*$", ln)
                if em is None:
                    continue
                body = em.group(1)
                entry = {m.group(1): (m.group(2) or m.group(3) or "").strip('"') for m in _GO_KEYED.finditer(body)}
                if not entry:
                    strings = re.findall(r'"([^"]*)"', body)
                    rest = re.sub(r'"[^"]*"', "", body)
                    idents = [x for x in re.findall(r"[A-Za-z_][\w.]*", rest) if x not in ("nil", "true", "false")]
                    entry["#path"] = next((s for s in strings if s.startswith("/")), "")
                    entry["#method"] = next((s for s in strings if s.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE")), "")
                    entry["#handler"] = idents[-1] if idents else ""
                entries.append(entry)
            return entries
        return []

    def _go_handler(self, name: str, depth: int = 0) -> tuple[str, str] | None:
        """(body, label) of the Go function a route registers under `name`: a function or method of that name, or, when
        `name` is a struct field that holds a function (`Handlers{Run: runHandler}`, `h.Run = runHandler`,
        `Admin: func(w, r) {...}`), the function or closure the field is given."""
        go_files = [f for f in self.files if f.language == "go"]
        for f in go_files:
            fl = f.text.splitlines()
            di = next((k for k, ln in enumerate(fl) if re.match(rf"func\s+(?:\([^)]*\)\s*)?{re.escape(name)}\s*\(", ln)), None)
            if di is not None:
                return _brace_region(fl, di), f"{name} ({f.path}:{di + 1})"
        if depth:
            return None
        field_rx = re.compile(rf"(?:^|[\s,{{(])(?:\w+\.)?{re.escape(name)}\s*(?::|=(?!=))\s*(func\s*\(|[A-Za-z_][\w.]*)")
        for f in go_files:
            fl = f.text.splitlines()
            for k, ln in enumerate(fl):
                m = field_rx.search(ln)
                if m is None or ln.lstrip().startswith("//"):
                    continue
                if m.group(1).startswith("func"):
                    return _brace_region(fl, k), f"{name} (closure at {f.path}:{k + 1})"
                target = m.group(1).split(".")[-1]
                if target != name and target not in ("nil", "true", "false"):
                    return self._go_handler(target, depth + 1)
        return None

    def _rust_handler(self, r: _Route, name: str) -> None:
        """Attach the handler body and extractor/guard evidence from the function `name`."""
        for f in self.files:
            if f.language != "rust":
                continue
            fl = f.text.splitlines()
            di = next((k for k, ln in enumerate(fl) if re.search(rf"\bfn\s+{re.escape(name)}\s*[<(]", ln)), None)
            if di is None:
                continue
            end = di
            while end < len(fl) - 1 and "{" not in fl[end] and end - di < 12:
                end += 1
            sig = " ".join(fl[di: end + 1])
            r.handler = f"{name} ({f.path}:{di + 1})"
            gm = _RUST_AUTH_TYPE.search(sig)
            if gm:
                r.auth_evidence.append(f"handler requires '{gm.group(1) or gm.group(2)}' extractor/request guard")
            rm = _RUST_ROLE_TYPE.search(sig)
            if rm:
                r.role_evidence = r.role_evidence or f"handler requires '{rm.group(1)}' guard"
            body = _brace_region(fl, end)
            self._body_evidence(r, body)
            if re.search(r"\bclaims\b|\buser\.(id|user_id)\b|\.sub\b|current_user", body) and not r.owner_evidence:
                r.owner_evidence = "handler reads the authenticated user/claims"
            if re.search(r"(?i)Multipart|TempFile|TempFile", sig + body):
                r.notes.append("file-upload")
            if re.search(r"reqwest::|ureq::|\bclient\.(get|post)\(", body):
                r.notes.append("outbound-http")
            return
        r.notes.append("handler function not found in the uploaded source")

    def _rust(self, sf: SourceFile) -> list[_Route]:
        out: list[_Route] = []
        if _RUST_ATTR.search(sf.text):
            out.extend(self._rust_attr(sf))
        if "Router" in sf.text and re.search(r"\.(route|nest|merge)\(", sf.text):
            out.extend(self._rust_axum(sf))
        return out

    def _rust_attr(self, sf: SourceFile) -> list[_Route]:
        """actix-web / Rocket attribute routes (`#[get("/x")] async fn h(...)`) with scope/mount prefixes."""
        t = sf.text
        lines = t.splitlines()
        fw = "rocket" if "rocket" in t else ("actix-web" if "actix" in t else "rust-web")
        mounts: dict[str, tuple[str, list[str]]] = {}
        for m in re.finditer(r"\.mount\(\s*\"([^\"]*)\"\s*,\s*routes!\[([^\]]*)\]", t):
            for nm in re.findall(r"(?:\w+::)*(\w+)", m.group(2)):
                mounts[nm] = (m.group(1), [])
        scopes = []
        for m in re.finditer(r"scope\(\s*\"([^\"]*)\"\s*\)", t):
            scopes.append((m.start(), _rust_chain_end(t, m.end()), m.group(1)))
        for s_start, s_end, _prefix in scopes:
            region = t[s_start:s_end]
            for sm in re.finditer(r"\.service\(\s*(?:\w+::)*(\w+)\s*\)", region):
                pos = s_start + sm.start()
                encl = sorted(sc for sc in scopes if sc[0] <= pos < sc[1])
                pre = "".join(sc[2] for sc in encl)
                ev: list[str] = []
                for sc in encl:
                    ev.extend(f"scope wrap {w[:40]}" for w in re.findall(r"\.wrap\(([^;]*?)\)\s*(?:\.|$)", t[sc[0]:sc[1]])
                              if _GO_AUTH.search(w))
                mounts.setdefault(sm.group(1), (pre, ev))
        out: list[_Route] = []
        for i, line in enumerate(lines):
            am = _RUST_ATTR.search(line)
            if not am:
                continue
            fj = next((j for j in range(i, min(len(lines), i + 8)) if re.search(r"\bfn\s+\w+", lines[j])), None)
            if fj is None:
                continue
            name = re.search(r"\bfn\s+(\w+)", lines[fj]).group(1)  # type: ignore[union-attr]
            prefix, ev = mounts.get(name, ("", []))
            path = _join_path(prefix, am.group(2))
            r = _Route(am.group(1).upper(), path, fw, sf.path, i + 1, name)
            r.params = _rust_params(am.group(2))
            r.auth_evidence.extend(ev)
            self._rust_handler(r, name)
            out.append(r)
        return out

    def _rust_axum(self, sf: SourceFile) -> list[_Route]:
        t = sf.text
        out: list[_Route] = []
        covered = 0
        nested: set[str] = set()  # routers/functions mounted by .nest()/.merge(): reported with their prefix instead
        for f in self.files:
            if f.language == "rust":
                for nm in re.finditer(r"\.(?:nest|merge)\(\s*(?:\"[^\"]*\"\s*,\s*)?(?:\w+::)*(\w+)\s*(?:\(\s*\))?\s*\)", f.text):
                    nested.add(nm.group(1))
        for m in re.finditer(r"Router(?:::<[^>]*>)?::new\(\)", t):
            if m.start() < covered:
                continue
            owner = re.search(r"\blet\s+(?:mut\s+)?(\w+)[^=;]*=\s*$", t[max(0, m.start() - 80):m.start()])
            fns = re.findall(r"\bfn\s+(\w+)", t[:m.start()])
            if (owner and owner.group(1) in nested) or (not owner and fns and fns[-1] in nested):
                continue
            end = _rust_chain_end(t, m.end())
            covered = end
            out.extend(self._axum_chain(sf, t, m.end(), end, "", 0))
        return out

    def _axum_chain(self, sf: SourceFile, text: str, start: int, end: int, prefix: str, depth: int) -> list[_Route]:
        routes: list[_Route] = []
        for name, args, off in _rust_calls(text[start:end]):
            line = text.count("\n", 0, start + off) + 1
            if name == "route":
                pm = re.match(r"\s*\"([^\"]*)\"\s*,(.*)$", args, re.S)
                if not pm:
                    continue
                path = _join_path(prefix, pm.group(1))
                for vm in re.finditer(r"\b(get|post|put|patch|delete|head|options|any)\s*\(\s*((?:\w+::)*\w+)", pm.group(2)):
                    r = _Route("ANY" if vm.group(1) == "any" else vm.group(1).upper(), path, "axum", sf.path, line,
                               vm.group(2).split("::")[-1])
                    r.params = _rust_params(pm.group(1))
                    self._rust_handler(r, r.handler)
                    routes.append(r)
            elif name in ("nest", "merge") and depth < 4:
                args_at = text.find(args, start + off)
                if name == "nest":
                    nm = re.match(r"\s*\"([^\"]*)\"\s*,(.*)$", args, re.S)
                    if not nm:
                        continue
                    sub_prefix, expr, expr_at = _join_path(prefix, nm.group(1)), nm.group(2), nm.start(2)
                else:
                    sub_prefix, expr, expr_at = prefix, args, 0
                inline = re.search(r"Router(?:::<[^>]*>)?::new\(\)", expr)
                if inline:
                    routes.extend(self._axum_chain(sf, text, args_at + expr_at + inline.end(), args_at + len(args),
                                                   sub_prefix, depth + 1))
                    continue
                fm = re.fullmatch(r"\s*(?:\w+::)*(\w+)\s*\(\s*\)\s*", expr)
                vm2 = re.fullmatch(r"\s*(\w+)\s*", expr)
                if fm:
                    routes.extend(self._axum_fn_routes(fm.group(1), sub_prefix, depth + 1))
                elif vm2:
                    lm = re.search(rf"\blet\s+(?:mut\s+)?{re.escape(vm2.group(1))}\b[^=;]*=\s*Router(?:::<[^>]*>)?::new\(\)", text)
                    if lm:
                        routes.extend(self._axum_chain(sf, text, lm.end(), _rust_chain_end(text, lm.end()),
                                                       sub_prefix, depth + 1))
            elif name in ("layer", "route_layer"):
                for r in routes:
                    if _GO_AUTH.search(args):
                        r.auth_evidence.append(f".{name}({args.strip()[:40]})")
                    elif _GO_ROLE.search(args):
                        r.role_evidence = r.role_evidence or f".{name}({args.strip()[:40]})"
        return routes

    def _axum_fn_routes(self, fn_name: str, prefix: str, depth: int) -> list[_Route]:
        for f in self.files:
            if f.language != "rust":
                continue
            fm = re.search(rf"\bfn\s+{re.escape(fn_name)}\s*[<(][^{{]*\{{", f.text)
            if not fm:
                continue
            rm = re.compile(r"Router(?:::<[^>]*>)?::new\(\)").search(f.text, fm.end())
            if not rm:
                return []
            return self._axum_chain(f, f.text, rm.end(), _rust_chain_end(f.text, rm.end()), prefix, depth)
        return []

    def _play(self, sf: SourceFile) -> list[_Route]:
        """Play `conf/routes`: `GET /users/:id controllers.Users.show(id: Long)`, joined to the controller action."""
        out: list[_Route] = []
        for i, line in enumerate(sf.text.splitlines()):
            m = re.match(r"\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+(?:\w+\.)*(\w+)\.(\w+)\s*(?:\(([^)]*)\))?\s*$", line.split(" #")[0])
            if not m:
                continue
            method, path, ctrl, action = m.group(1), m.group(2), m.group(3), m.group(4)
            if not path.startswith("/"):
                continue
            r = _Route(method, path, "play", sf.path, i + 1, f"{ctrl}.{action}")
            r.params = [a or b for a, b in re.findall(r"[:*](\w+)|\$(\w+)<", path)]
            found = False
            for f in self.files:
                if f.language not in ("scala", "java"):
                    continue
                fl = f.text.splitlines()
                if not any(re.search(rf"\bclass\s+{re.escape(ctrl)}\b", ln) for ln in fl):
                    continue
                di = next((k for k, ln in enumerate(fl) if re.search(rf"\bdef\s+{re.escape(action)}\s*[(\[=:]", ln)), None)
                if di is None and f.language == "java":
                    di = next((k for k, ln in enumerate(fl) if re.search(rf"\b{re.escape(action)}\s*\(", ln)), None)
                if di is None:
                    continue
                found = True
                head = " ".join(fl[di: di + 2])
                r.handler = f"{ctrl}.{action} ({f.path}:{di + 1})"
                if _GO_AUTH.search(head) and re.search(r"(?i)auth|secured|login|jwt", head):
                    r.auth_evidence.append("action composition " + re.sub(r"\s+", " ", head)[:60])
                if _GO_ROLE.search(head):
                    r.role_evidence = "action composition " + re.sub(r"\s+", " ", head)[:60]
                self._body_evidence(r, _brace_region(fl, di))
                break
            if not found:
                r.notes.append("handler function not found in the uploaded source")
            out.append(r)
        return out

    def _apply_vapor_collections(self, routes: list[_Route]) -> None:
        """`try api.register(collection: UsersController())` in one file, `struct UsersController: RouteCollection` in
        another: the collection's routes sit under the group's prefix and behind its middleware."""
        done: set[int] = set()
        for cname, g in self._vapor_collections.items():
            files = {f.path for f in self.files if f.language == "swift"
                     and re.search(rf"\b(?:struct|class|final\s+class)\s+{re.escape(cname)}\s*:[^{{]*\bRouteCollection\b", f.text)}
            for r in routes:
                if r.framework == "vapor" and r.file in files and id(r) not in done:
                    r.path = _join_path(g["prefix"], r.path)
                    r.auth_evidence.extend(g["auth"])
                    r.role_evidence = r.role_evidence or g["role"]
                    done.add(id(r))

    def _vapor(self, sf: SourceFile) -> list[_Route]:
        """Vapor routes: `app.get("users", ":id") { ... }`, `use: handler`, `grouped(...)` / `group(...) { x in }`."""
        if "Vapor" not in sf.text and "RoutesBuilder" not in sf.text:
            return []
        out: list[_Route] = []
        lines = sf.text.splitlines()
        groups: dict[str, dict[str, Any]] = {}
        # variables that really are route builders: `app: Application` / `routes: RoutesBuilder` parameters
        builders = set(re.findall(r"\b(\w+)\s*:\s*(?:Application|RoutesBuilder|Routes)\b", sf.text))

        def info(var: str) -> dict[str, Any]:
            return groups.setdefault(var, {"prefix": "", "auth": [], "role": ""})

        def absorb(g: dict[str, Any], args: str, label: str) -> None:
            g["prefix"] = _join_path(g["prefix"], *re.findall(r'"([^"]*)"', re.sub(r"\w+:\s*\"[^\"]*\"", "", args)))
            for mw in re.findall(r"[A-Za-z_][\w.]*(?:\([^)]*\))?", re.sub(r'"[^"]*"', "", args)):
                if _VAPOR_AUTH.search(mw):
                    g["auth"].append(f"{label} middleware {mw[:40]}")
                elif _VAPOR_ROLE.search(mw):
                    g["role"] = f"{label} middleware {mw[:40]}"

        for i, raw in enumerate(lines):
            st = re.sub(r"\s//.*$", "", raw).strip()
            rc = re.search(r"\b(\w+)\.register\(\s*collection:\s*(\w+)\s*\(", st)
            if rc and (rc.group(1) in builders or rc.group(1) in groups):
                self._vapor_collections[rc.group(2)] = {k: (list(v) if isinstance(v, list) else v) for k, v in info(rc.group(1)).items()}
                continue
            gm = re.match(r"(?:let|var)\s+(\w+)\s*=\s*(\w+)\.grouped\((.*)\)\s*$", st)
            if gm:
                new, parent, args = gm.groups()
                g, p = info(new), info(parent)
                g.update(prefix=p["prefix"], auth=list(p["auth"]), role=p["role"])
                absorb(g, args, "group")
                continue
            cm = re.match(r"(\w+)\.group\((.*)\)\s*\{\s*(\w+)\s+in\b", st)
            if cm:
                parent, args, new = cm.groups()
                g, p = info(new), info(parent)
                g.update(prefix=p["prefix"], auth=list(p["auth"]), role=p["role"])
                absorb(g, args, "group")
                continue
            rm = _VAPOR_ROUTE.search(st)
            if not rm:
                continue
            var, verb = rm.group("v"), rm.group("m")
            if var not in builders and var not in groups:
                continue  # `cache.get("x")` and the like are not route registrations
            open_at = st.index("(", rm.start("m"))
            depth, end = 0, len(st)
            for k in range(open_at, len(st)):
                depth += (st[k] == "(") - (st[k] == ")")
                if depth == 0:
                    end = k
                    break
            args, rest = st[open_at + 1:end], st[end + 1:]
            method = verb.upper()
            if verb == "on":
                om = re.match(r"\s*\.(\w+)", args)
                method = om.group(1).upper() if om else "ANY"
            use = re.search(r"\buse:\s*(?:self\.)?(\w+)", args)
            comps = re.findall(r'"([^"]*)"', re.sub(r"\buse:.*$", "", args))
            if not comps and not use and "{" not in rest:
                continue  # not a route registration (dictionary/cache `get`, ...)
            g = info(var)
            path = _join_path(g["prefix"], *comps)
            handler = use.group(1) if use else "closure"
            r = _Route(method, path, "vapor", sf.path, i + 1, handler)
            r.params = [c[1:] for c in comps if c.startswith(":")]
            r.auth_evidence.extend(g["auth"])
            r.role_evidence = g["role"]
            if use:
                fm = None
                for f in self.files:
                    if f.language == "swift":
                        fl = f.text.splitlines()
                        di = next((k for k, ln in enumerate(fl) if re.search(rf"\bfunc\s+{re.escape(handler)}\s*\(", ln)), None)
                        if di is not None:
                            fm = (f, fl, di)
                            break
                if fm:
                    r.handler = f"{handler} ({fm[0].path}:{fm[2] + 1})"
                    body = _brace_region(fm[1], fm[2])
                else:
                    body = ""
                    r.notes.append("handler function not found in the uploaded source")
            else:
                body = _brace_region(lines, i)
            self._body_evidence(r, body)
            if re.search(r"req\.auth\.(require|get)\b|\brequireAuth\b", body):
                r.auth_evidence.append("handler requires an authenticated user (req.auth.require)")
            if re.search(r"req\.auth\.(require|get)\([^)]*\)\.(id|userID)|\buser\.id\b", body) and not r.owner_evidence:
                r.owner_evidence = "handler reads the authenticated user"
            out.append(r)
        return out

    def _php_scripts(self, framework_routes: bool) -> list[_Route]:
        """Script-per-URL PHP (DVWA, legacy sites, WordPress-style plugins): every PHP file that reads the request is its own
        URL. A file that other scripts `include` is part of the page that includes it, so the route is that page, with the
        parameters and the authentication evidence of everything it pulls in (to three levels)."""
        php = [f for f in self.files if f.language == "php" and not f.path.endswith(".blade.php")
               and not _PHP_NOT_A_PAGE.search(f.path)]
        if not php:
            return []
        by_path = {f.path: f for f in php}
        reads = {f.path: _PHP_REQUEST.findall(f.text) for f in php}
        includes: dict[str, set[str]] = {f.path: set() for f in php}
        included_by: dict[str, set[str]] = {f.path: set() for f in php}
        for f in php:
            for m in _PHP_INCLUDE.finditer(f.text):
                rx = _php_include_regex(m.group(1))
                if rx is None:
                    continue
                for other in php:
                    if other.path != f.path and rx.search(other.path):
                        includes[f.path].add(other.path)
                        included_by[other.path].add(f.path)

        def pulled(path: str, depth: int = 3, seen: frozenset[str] = frozenset()) -> list[str]:
            out_: list[str] = []
            for inc in sorted(includes.get(path, ())):
                if inc not in seen:
                    out_.append(inc)
                    if depth > 1:
                        out_.extend(pulled(inc, depth - 1, seen | {path, inc}))
            return out_

        routes: list[_Route] = []
        for f in php:
            parts = [f.path, *pulled(f.path)]
            read_any = any(reads.get(p_) for p_ in parts)
            if not read_any:
                continue
            if _php_definitions_only(f.text):
                continue  # only classes and functions: requesting the file runs nothing
            if _WP_DIRECT_GUARD.search(f.text[:3000]):
                continue  # `defined('ABSPATH') || exit;`: WordPress refuses a direct request, its hooks are the entry points
            if included_by[f.path] and reads.get(f.path):
                continue  # part of a page that includes it: the includer is the URL
            if framework_routes and (re.match(r"(?:app|routes|database|bootstrap|config|storage|resources|tests?)/", f.path)
                                     or f.path in ("server.php", "public/index.php")):
                continue  # framework internals and the front controller: the framework's own routes are the URLs
            body = "\n".join(by_path[p_].text[:60_000] for p_ in parts)
            params = sorted({m for p_ in parts for m in _PHP_PARAM.findall(by_path[p_].text)})
            methods = {"GET" if k in ("GET",) else "POST" if k in ("POST", "FILES", "input") else "ANY" for p_ in parts for k in reads.get(p_, [])}
            method = methods.pop() if len(methods) == 1 else "ANY"
            r = _Route(method, "/" + f.path, "php-script", f.path, 1, f.path, params=list(params))
            self._body_evidence(r, body)
            r.includes = [p_ for p_ in parts if p_ != f.path]
            head = "\n".join(by_path[p_].text for p_ in parts)
            guard = _PHP_AUTH_GUARD.search(head)
            if guard:
                r.auth_evidence.append(f"script guards itself: {guard.group(0).strip()[:60]}")
            routes.append(r)
        return routes

    def _php_function_body(self, name: str, prefer: str) -> str:
        """Text of the PHP function or method `name` (the one in `prefer` first, else the only definition)."""
        rx = re.compile(rf"function\s+&?{re.escape(name)}\s*\(")
        hits = [(f, i) for f in self.files if f.language == "php" for i, ln in enumerate(f.text.splitlines()) if rx.search(ln)]
        pick = [h for h in hits if h[0].path == prefer] or (hits if len(hits) == 1 else [])
        if len(pick) != 1:
            return ""
        f, i = pick[0]
        return _brace_region(f.text.splitlines(), i)

    @staticmethod
    def _php_args(text: str, open_idx: int) -> list[str]:
        """Top-level arguments of the call whose `(` sits at `open_idx` (strings and nested brackets respected)."""
        depth, quote, cur, out = 0, "", [], []
        for ch in text[open_idx:]:
            if quote:
                cur.append(ch)
                if ch == quote and (len(cur) < 2 or cur[-2] != "\\"):
                    quote = ""
                continue
            if ch in "'\"":
                quote = ch
            elif ch in "([{":
                depth += 1
                if depth == 1:
                    continue
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    out.append("".join(cur).strip())
                    return out
            elif ch == "," and depth == 1:
                out.append("".join(cur).strip())
                cur = []
                continue
            cur.append(ch)
        return out

    def _php_callback(self, text: str, pos: int, cb: str) -> tuple[str, str]:
        """(handler spelling for the join, function name) of a PHP callable: 'fn', [$this, 'm'], array('Cls', 'm'),
        'Cls::m', [Cls::class, 'm']."""
        if re.match(r"\s*(?:static\s+)?(?:function\b|fn\s*\()", cb):
            return "", ""  # a closure: its body is not a name
        sm = re.match(r"""\s*['"]([\w\\]+)\s*(?:@|->|:(?!:)|\#)\s*(\w+)['"]\s*$""", cb)
        if sm:  # 'Ctrl@method', 'Ctrl:method', 'Ctrl->method', 'Ctrl#method'
            return f"{sm.group(1).split(chr(92))[-1]}@{sm.group(2)}", sm.group(2)
        names = re.findall(r"""['"]([\w\\]+(?:::\w+)?)['"]""", cb)
        cls_before = re.findall(r"(?m)^\s*(?:abstract\s+|final\s+)*class\s+(\w+)", text[:pos])
        if "::" in (names[0] if names else ""):
            c, m = names[0].rsplit("::", 1)
            return f"{c.split(chr(92))[-1]}@{m}", m
        if re.match(r"\s*(?:\[|array\s*\()", cb) and names:
            m = names[-1]
            cm = re.match(r"\s*(?:\[|array\s*\()\s*(?:(\$this|__CLASS__|self::class|static::class)|([\w\\]+)::class|['\"]([\w\\]+)['\"])\s*,", cb)
            c = cls_before[-1] if cm and cm.group(1) and cls_before else (cm.group(2) or cm.group(3) or "") if cm else ""
            return (f"{c.split(chr(92))[-1]}@{m}" if c and c != m else m), m
        return (names[0], names[0]) if names else ("", "")

    def _wordpress(self, sf: SourceFile) -> list[_Route]:
        """WordPress plugin entry points that are hooks, not files: `add_action('wp_ajax_x' | 'wp_ajax_nopriv_x' |
        'admin_post_x' | 'admin_post_nopriv_x', callback)` and `register_rest_route(ns, route, [methods, callback,
        permission_callback])`. The `nopriv` variants and a REST route without a real permission callback are reachable
        without logging in."""
        t = sf.text
        if "add_action" not in t and "register_rest_route" not in t:
            return []
        out: list[_Route] = []
        groups: dict[tuple[str, str], list[tuple[str, int, str, str, str]]] = {}
        for m in _WP_HOOK.finditer(t):
            kind, name = m.group(2), m.group(3)
            args = self._php_args(t, t.index("(", m.start()))
            if len(args) < 2:
                continue
            base = ("ajax" if kind.startswith("wp_ajax") else "post", name)
            hnd, fn_name = self._php_callback(t, m.start(), args[1])
            closure = args[1] if re.match(r"\s*(?:static\s+)?(?:function\b|fn\s*\()", args[1]) else ""
            groups.setdefault(base, []).append((kind, t.count("\n", 0, m.start()) + 1, hnd, fn_name, closure))
        for (family, name), regs in groups.items():
            public = any("nopriv" in k for k, *_ in regs)
            kind, line, handler, fname, closure = regs[0]
            path = f"/wp-admin/admin-ajax.php?action={name}" if family == "ajax" else f"/wp-admin/admin-post.php?action={name}"
            body = self._php_function_body(fname, sf.path) if fname else closure
            r = _Route("ANY", path, "wordpress", sf.path, line, handler or f"{family}_{name}")
            r.params = sorted(set(_PHP_PARAM.findall(body)))
            self._body_evidence(r, body)
            if public:
                r.public_evidence = f"{'wp_ajax_nopriv_' if family == 'ajax' else 'admin_post_nopriv_'}{name}: reachable without logging in"
            else:
                r.auth_evidence.append(f"{'wp_ajax_' if family == 'ajax' else 'admin_post_'}{name}: logged-in users only")
            if re.search(r"\bcurrent_user_can\s*\(", body):
                r.role_evidence = r.role_evidence or "handler checks current_user_can()"
                r.auth_evidence.append("handler checks current_user_can()")
            if re.search(r"\b(?:check_ajax_referer|wp_verify_nonce|check_admin_referer)\s*\(", body):
                r.notes.append("nonce-checked")
            out.append(r)
        for m in _WP_REST.finditer(t):
            args = self._php_args(t, m.end() - 1)
            if len(args) < 3:
                continue
            ns = re.sub(r"^['\"]|['\"]$", "", args[0]).strip("/")
            route = re.sub(r"^['\"]|['\"]$", "", args[1])
            if not re.match(r"^[\w/\-.()?<>\\+*\[\]^$|:{}]*$", route):
                continue
            params = re.findall(r"\(\?P<(\w+)>", route)
            tmpl = re.sub(r"\(\?P<(\w+)>[^)]*\)", r"{\1}", route)
            tmpl = "/" + "/".join(x for x in (ns, tmpl.strip("/")) if x)
            line = t.count("\n", 0, m.start()) + 1
            specs = [args[2]]
            if re.match(r"\s*(?:\[|array\s*\()\s*(?:\[|array\s*\()", args[2]):
                inner = self._php_args(args[2], args[2].index("[") if args[2].lstrip().startswith("[") else args[2].index("("))
                specs = inner or specs
            for spec in specs:
                meth = re.search(r"""['"]methods['"]\s*=>\s*([^,\]]+(?:,\s*[^'\"\]=]+)?)""", spec)
                verbs: list[str] = []
                if meth:
                    mt = meth.group(1)
                    for pat, v in (("READABLE", "GET"), ("CREATABLE", "POST"), ("EDITABLE", "PUT"), ("DELETABLE", "DELETE")):
                        if pat in mt:
                            verbs.append(v)
                    verbs += [v for v in ("GET", "POST", "PUT", "PATCH", "DELETE") if re.search(rf"['\"]{v}['\"]", mt) and v not in verbs]
                    if "ALLMETHODS" in mt:
                        verbs = ["ANY"]
                cbm = re.search(r"""['"]callback['"]\s*=>\s*((?:\[|array\s*\()[^\]\)]*[\]\)]|['"][\w\\:]+['"]|function\b[^{]*\{)""", spec)
                handler, fname = self._php_callback(t, m.start(), cbm.group(1)) if cbm and not cbm.group(1).startswith("function") else ("", "")
                body = self._php_function_body(fname, sf.path) if fname else (spec[cbm.start(1):] if cbm and cbm.group(1).startswith("function") else "")
                pm = re.search(r"""['"]permission_callback['"]\s*=>\s*((?:\[|array\s*\()[^\]\)]*[\]\)]|['"][\w\\:]+['"]|function\b[^{]*\{[^}]*\})""", spec)
                perm_body = ""
                if pm:
                    pcb = pm.group(1)
                    if pcb.startswith("function"):
                        perm_body = pcb
                    else:
                        pn = self._php_callback(t, m.start(), pcb)[1]
                        perm_body = "" if pn == "__return_true" else self._php_function_body(pn, sf.path)
                for verb in verbs or ["ANY"]:
                    r = _Route(verb, f"/wp-json{tmpl}", "wordpress", sf.path, line, handler or f"rest_{ns}_{route}".replace("/", "_"))
                    r.params = sorted(set(params) | set(_PHP_PARAM.findall(body)))
                    self._body_evidence(r, body)
                    guard = f"{perm_body}\n{body}"
                    if re.search(r"\bcurrent_user_can\s*\(", guard):
                        r.role_evidence = r.role_evidence or "permission check calls current_user_can()"
                        r.auth_evidence.append("permission check calls current_user_can()")
                    elif re.search(r"\bis_user_logged_in\s*\(|\bwp_get_current_user\s*\(|\bget_current_user_id\s*\(", guard):
                        r.auth_evidence.append("permission check requires a logged-in user")
                    elif pm is None:
                        r.public_evidence = "no permission_callback (WordPress treats the route as public)"
                    elif re.search(r"__return_true|return\s+true\s*;", spec + perm_body):
                        r.public_evidence = "permission_callback always returns true"
                    out.append(r)
        return out

    @staticmethod
    def _php_span_end(text: str, open_idx: int) -> int:
        """Index just past the `)` that closes the `(` at `open_idx` (strings respected); the end of text if unbalanced."""
        depth, quote = 0, ""
        for i in range(open_idx, len(text)):
            ch = text[i]
            if quote:
                if ch == quote and text[i - 1] != "\\":
                    quote = ""
            elif ch in "'\"":
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i + 1
        return len(text)

    def _php_router(self, sf: SourceFile) -> list[_Route]:
        """Router libraries and hand-made route tables: `$app->get('/x', 'Ctrl:m')` (Slim, Bramus, Klein, FastRoute,
        AltoRouter `map`, `addRoute`), `Flight::route('GET /x', ...)`, `$f3->route('GET /x', 'Ctrl->m')`, `->group('/api',
        function () {...})` prefixes with `->add(AuthMiddleware)`, and arrays such as `$routes = ['/x' => 'Ctrl@m']` or
        `'GET /x' => [Ctrl::class, 'm']`."""
        t = sf.text
        if not (_PHP_ROUTER_CALL.search(t) or _PHP_ROUTE_ENTRY.search(t)):
            return []
        groups: list[tuple[int, int, str, bool]] = []
        for gm in re.finditer(r"->\s*group\s*\(", t):
            op = gm.end() - 1
            end = self._php_span_end(t, op)
            ga = self._php_args(t, op)
            prefix = re.sub(r"^['\"]|['\"]$", "", ga[0]) if ga and re.match(r"""['"]/""", ga[0]) else ""
            tail = t[end:end + 200]
            chain = re.match(r"(?:\s*->\s*\w+\s*\([^;]*?\))+", tail)
            guarded = bool(chain and _PHP_AUTH_MIDDLEWARE.search(chain.group(0)))
            groups.append((gm.start(), end, prefix, guarded))
        out: list[_Route] = []

        def add(pos: int, verbs: list[str], path: str, handler_cb: str, chain: str) -> None:
            if not path.startswith("/"):
                path = "/" + path
            pre = "".join(g[2] for g in groups if g[0] < pos < g[1])
            guarded = any(g[3] for g in groups if g[0] < pos < g[1]) or bool(_PHP_AUTH_MIDDLEWARE.search(chain))
            handler, fname = self._php_callback(t, pos, handler_cb) if handler_cb else ("", "")
            body = self._php_function_body(fname, sf.path) if fname else (
                handler_cb if re.match(r"\s*(?:static\s+)?(?:function\b|fn\s*\()", handler_cb) else "")
            full = re.sub(r"\{(\w+)(?::[^}]*)?\}|:(\w+)", lambda m: "{" + (m.group(1) or m.group(2)) + "}", (pre + path).replace("//", "/"))
            line = t.count("\n", 0, pos) + 1
            for verb in verbs or ["ANY"]:
                r = _Route(verb, full, "php-router", sf.path, line, handler or f"route_{verb}_{full}")
                r.params = sorted(set(re.findall(r"\{(\w+)\}", full)) | set(_PHP_PARAM.findall(body)))
                self._body_evidence(r, body)
                if guarded:
                    r.auth_evidence.append("route group or route is behind an authentication middleware")
                out.append(r)

        for m in _PHP_ROUTER_CALL.finditer(t):
            name = m.group("m").lower()
            op = m.end() - 1
            args = self._php_args(t, op)
            strs = [re.sub(r"^['\"]|['\"]$", "", a) for a in args]
            verbs: list[str] = []
            path = ""
            hi = -1
            for i, a in enumerate(args):
                lit = strs[i]
                if re.match(r"""^['"]\s*(?:(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|ANY)(?:\|(?:GET|POST|PUT|PATCH|DELETE))*\s+)?/""", a):
                    vm = re.match(r"\s*((?:GET|POST|PUT|PATCH|DELETE|OPTIONS|ANY)(?:\|(?:GET|POST|PUT|PATCH|DELETE))*)\s+(/.*)$", lit)
                    if vm:
                        verbs = [v for v in vm.group(1).split("|") if v != "ANY"]
                        path = vm.group(2)
                    else:
                        path = lit
                    hi = i + 1
                    break
                if re.match(r"^(?:\[|array\s*\()?\s*['\"](?:GET|POST|PUT|PATCH|DELETE|OPTIONS)['\"]", a) or re.match(r"""^['"](?:GET|POST|PUT|PATCH|DELETE)(?:\|\w+)*['"]$""", a):
                    verbs = re.findall(r"""['"]((?:GET|POST|PUT|PATCH|DELETE|OPTIONS))['"]""", a) or lit.split("|")
            if not path or hi < 0:
                continue
            if name in ("get", "post", "put", "patch", "delete", "options"):
                verbs = [name.upper()]
            cb = args[hi] if hi < len(args) else ""
            end = self._php_span_end(t, op)
            chain_m = re.match(r"(?:\s*->\s*\w+\s*\([^;]*?\))+", t[end:end + 300])
            add(m.start(), verbs, path, cb, chain_m.group(0) if chain_m else "")
        for em in _PHP_ROUTE_ENTRY.finditer(t):
            verb, path, hcb = em.group("v"), em.group("p"), em.group("h")
            if not re.search(r"@|::|->|#|\w:\w|::class", hcb):
                continue
            add(em.start(), [verb] if verb and verb != "ANY" else [], path, hcb, "")
        return out

    def _php_include_pages(self) -> list[_Route]:
        """`$page = $_GET['page']; include_once("{$page}.php");` (or `include $_GET['p'] . '.php'`): the request parameter
        picks a file, so every file the pattern can name in that directory is a page, `/index.php?page=login`, with the
        parameters and guards of the file it includes. A bare `include $page` with no literal text names no pattern."""
        out: list[_Route] = []
        php = [f for f in self.files if f.language == "php" and not f.path.endswith(".blade.php")]
        for f in php:
            t = f.text
            if "include" not in t and "require" not in t:
                continue
            seen: set[str] = set()
            for im in _PHP_INCLUDE.finditer(t):
                expr = im.group(1)
                key = ""
                km = re.search(r"\$_(?:GET|POST|REQUEST)\s*\[\s*['\"](\w+)['\"]\s*\]", expr)
                if km:
                    key = km.group(1)
                else:
                    vm = re.search(r"\$(\w+)", expr)
                    am = re.search(rf"\${re.escape(vm.group(1))}\s*=\s*(?:isset\s*\([^)]*\)\s*\?\s*)?\$_(?:GET|POST|REQUEST)\s*\[\s*['\"](\w+)['\"]\s*\]",
                                   t[:im.start()]) if vm else None
                    key = am.group(1) if am else ""
                if not key or key in seen:
                    continue
                rx = _php_include_regex(expr)
                quoted = [re.sub(r"\{\$[^}]*\}|\$\w+", "\0", q[1]) for q in re.findall(r"""(['"])((?:\\.|(?!\1).)*)\1""", expr)]
                if not quoted:
                    continue
                last = quoted[-1]
                ext = last.rsplit("\0", 1)[-1] if "\0" in last or len(quoted) > 1 else ""
                if rx is not None or len(ext) < 3 or not ext.startswith("."):
                    continue  # a pattern with enough literal text is already read as an include; no suffix names no file
                seen.add(key)
                base = f.path.rsplit("/", 1)[0] + "/" if "/" in f.path else ""
                first = quoted[0]
                pre = first.split("\0", 1)[0] if "\0" in first else (first if len(quoted) > 1 and expr.lstrip().startswith(("'", '"')) else "")
                folder = base + pre.lstrip("./")
                for c in php:
                    if c.path == f.path or not c.path.startswith(folder) or "/" in c.path[len(folder):] or not c.path.endswith(ext):
                        continue
                    if _php_definitions_only(c.text) or not (_PHP_REQUEST.search(c.text) or "$_SESSION" in c.text):
                        continue  # header, footer and connection helpers read nothing from the request
                    name = c.path[len(folder):-len(ext)] if ext else c.path[len(folder):]
                    r = _Route("ANY", f"/{f.path}?{key}={name}", "php-script", f.path, t.count("\n", 0, im.start()) + 1, f.path,
                               params=sorted({key, *_PHP_PARAM.findall(c.text)}))
                    self._body_evidence(r, c.text)
                    r.includes = [c.path]
                    guard = _PHP_AUTH_GUARD.search(c.text) or _PHP_AUTH_GUARD.search(t[:im.start()][-1500:])
                    if guard:
                        r.auth_evidence.append(f"page guards itself: {guard.group(0).strip()[:60]}")
                    out.append(r)
        return out

    def _apply_htaccess_access(self, routes: list[_Route]) -> None:
        """Directory-wide access rules in `.htaccess` count as access evidence for the PHP scripts below it: HTTP
        authentication (`AuthType Basic` or `Digest` with `Require valid-user`). Network limits are not authentication and are
        ignored. Rules inside `<Files>`, `<FilesMatch>` and `<Limit>` blocks only
        cover some files or methods and are ignored."""
        rules: dict[str, str] = {}
        for ht in (f for f in self.files if f.language == "htaccess"):
            ev = _htaccess_access(ht.text)
            if ev:
                rules[ht.path.rsplit("/", 1)[0] + "/" if "/" in ht.path else ""] = ev
        if not rules:
            return
        for r in routes:
            if r.framework != "php-script":
                continue
            target = r.includes[0] if r.file.endswith(".htaccess") and r.includes else r.file
            for d in sorted((d for d in rules if target.startswith(d)), key=len, reverse=True)[:1]:
                if rules[d] not in r.auth_evidence:
                    r.auth_evidence.append(rules[d])

    def _htaccess_rewrites(self) -> list[_Route]:
        """`RewriteRule ^user/([0-9]+)$ user.php?id=$1 [L]`: the pretty URL is a route to the script it rewrites to, with the
        script's parameters and guards. Redirects, forbidden rules, `-` and rules that send everything to one file (a front
        controller, `^(.*)$ $1.php`) add nothing the script inventory does not already have."""
        out: list[_Route] = []
        php = {f.path: f for f in self.files if f.language == "php"}
        for ht in (f for f in self.files if f.language == "htaccess"):
            base = ht.path.rsplit("/", 1)[0] + "/" if "/" in ht.path else ""
            for lm in _HT_REWRITE.finditer(ht.text):
                pattern, target, flags = lm.group("pat"), lm.group("target"), (lm.group("flags") or "").lower()
                if re.search(r"\b(?:r|f|g)\b|\br=|\bf=|\bg=", flags) or target == "-" or "://" in target:
                    continue
                script, _, query = target.partition("?")
                if not script.endswith(".php") or "$" in script or "%" in script:
                    continue
                cand = (base + script.lstrip("/"), script.lstrip("/"))
                path = next((c for c in cand if c in php), "")
                url = _htaccess_url(pattern)
                if not path or url is None:
                    continue
                f = php[path]
                names = re.findall(r"([\w\[\]-]+)=[^&]*", query)
                r = _Route("ANY", "/" + base + url, "php-script", ht.path, ht.text.count("\n", 0, lm.start()) + 1, path,
                           params=sorted({*names, *_PHP_PARAM.findall(f.text)}))
                self._body_evidence(r, f.text)
                r.includes = [path]
                guard = _PHP_AUTH_GUARD.search(f.text)
                if guard:
                    r.auth_evidence.append(f"script guards itself: {guard.group(0).strip()[:60]}")
                r.notes.append(f"rewritten to {path} by {ht.path}")
                out.append(r)
        return out

    def _php_switch_pages(self) -> list[_Route]:
        """`switch ($_GET['page']) { case 'login': include 'login.php'; ... }` (or a variable assigned from the request
        parameter): every case is a page of its own, `index.php?page=login`, with the file it includes."""
        out: list[_Route] = []
        for f in self.files:
            if f.language != "php" or "switch" not in f.text:
                continue
            t = f.text
            for sm in _PHP_SWITCH.finditer(t):
                key, var = sm.group("k"), sm.group("v")
                if var:
                    am = re.search(rf"\${re.escape(var)}\s*=\s*(?:isset\s*\([^)]*\)\s*\?\s*)?\$_(?:GET|POST|REQUEST)\s*\[\s*['\"](\w+)['\"]\s*\]", t[:sm.start()])
                    if am is None:
                        continue
                    key = am.group(1)
                brace = t.find("{", sm.end())
                if brace < 0:
                    continue
                depth, end = 0, len(t)
                for i in range(brace, len(t)):
                    depth += (t[i] == "{") - (t[i] == "}")
                    if depth == 0:
                        end = i
                        break
                body = t[brace + 1:end]
                cases = [c for c in (re.finditer(r"""\bcase\s+['"]([\w\-./]+)['"]\s*:""", body)) if body[:c.start()].count("{") == body[:c.start()].count("}")]
                for k, cm in enumerate(cases):
                    seg = body[cm.end():cases[k + 1].start() if k + 1 < len(cases) else len(body)]
                    inc = re.search(r"""\b(?:include|require)(?:_once)?\s*\(?\s*['"]([^'"$]+)['"]""", seg)
                    incl = ""
                    if inc:
                        base = f.path.rsplit("/", 1)[0] + "/" if "/" in f.path else ""
                        cand = (base + inc.group(1).lstrip("./")).replace("//", "/")
                        incl = next((x.path for x in self.files if x.path == cand), "")
                    if not incl and key.lower() not in _PHP_DISPATCH_KEYS:
                        continue  # `switch ($_GET['security'])` picks a setting, not a page
                    text = seg + ("\n" + next(x.text for x in self.files if x.path == incl) if incl else "")
                    r = _Route("ANY", f"/{f.path}?{key}={cm.group(1)}", "php-script", f.path,
                               t.count("\n", 0, brace + 1 + cm.start()) + 1, f.path, params=sorted({key, *_PHP_PARAM.findall(text)}))
                    self._body_evidence(r, text)
                    if incl:
                        r.includes = [incl]
                    guard = _PHP_AUTH_GUARD.search(text) or _PHP_AUTH_GUARD.search(t[:sm.start()][-1500:])
                    if guard:
                        r.auth_evidence.append(f"page guards itself: {guard.group(0).strip()[:60]}")
                    out.append(r)
        return out

    def _cpp_dispatch(self, sf: SourceFile) -> list[_Route]:
        """A hand-written server: `if (strcmp(req.clean_path, "/status") == 0) handlers::status(...)` chains and
        route tables (`{"/admin/upload_file", handlers::upload_file}`), with the auth call that guards the block."""
        t = sf.text
        lines = t.splitlines()
        cmp_rx = re.compile(r"""\bstrn?cmp\(\s*[\w.>\[\]-]*(?:path|uri|url)\w*\s*,\s*"(/[^"]*)"(?:\s*,\s*\d+)?\s*\)\s*==\s*0|"""
                            r"""\b[\w.>-]*(?:path|uri|url)\w*\s*==\s*"(/[^"]*)\"""")
        table_rx = re.compile(r"""\{\s*"(/[\w\-./{}:*]*)"\s*,\s*(?:&?\w+::)*&?(\w+)\s*\}""")
        has_ptr_table = bool(re.search(r"\(\s*\*\s*\w+\s*\)\s*\(", t)) and bool(table_rx.search(t))
        if not (cmp_rx.search(t) or has_ptr_table):
            return []
        gated: list[tuple[str, bool]] = []  # (path or prefix, is prefix) guarded by an authentication call
        for i, line in enumerate(lines):
            if line.lstrip().startswith("if") and cmp_rx.search(line):
                region = _brace_region(lines, i)
                if AUTH_NAME.search(region):
                    for m in re.finditer(r"""strn?cmp\([^,]+,\s*"(/[^"]*)"(?:\s*,\s*(\d+))?\)""", line):
                        gated.append((m.group(1), bool(m.group(2)) or m.group(1).endswith("/")))
        out: list[_Route] = []

        def add(i: int, path: str, handler: str, body: str) -> None:
            r = _Route("ANY", path, "cpp-dispatch", sf.path, i + 1, handler)
            r.params = []
            if any(path.startswith(g) if is_prefix else path == g for g, is_prefix in gated):
                r.auth_evidence.append("dispatch block calls an authentication check")
            self._body_evidence(r, body)
            out.append(r)

        for i, line in enumerate(lines):
            cm = cmp_rx.search(line)
            if cm and line.lstrip().startswith("if") and not re.search(r"strn?cmp\([^)]*\)\s*==\s*0\s*\|\|", line):
                region = _brace_region(lines, i)
                hm = re.search(r"\b((?:\w+::)*\w+)\s*\(", region.split("{", 1)[-1])
                add(i, cm.group(1) or cm.group(2), hm.group(1) if hm else "handler", region)
            for tm in table_rx.finditer(line) if has_ptr_table else ():
                add(i, tm.group(1), tm.group(2), "")
        return out

    def _cpp(self, sf: SourceFile) -> list[_Route]:
        """cpp-httplib (`svr.Get("/x", ...)`), Crow (`CROW_ROUTE(app, "/x")`) and Drogon (`ADD_METHOD_TO`)."""
        t = sf.text
        if not re.search(r"httplib|CROW_ROUTE|ADD_METHOD_TO|Routes::|ENDPOINT\(", t):
            return self._cpp_dispatch(sf)
        is_httplib, is_crow, is_drogon = "httplib" in t, "CROW_ROUTE" in t, "ADD_METHOD_TO" in t
        is_pistache, is_oatpp = "Routes::" in t, "ENDPOINT(" in t
        if not (is_httplib or is_crow or is_drogon or is_pistache or is_oatpp):
            return []
        out: list[_Route] = []
        lines = t.splitlines()
        # a global gate declared in the same file: Crow auth middleware, httplib pre-routing handler
        global_auth: list[str] = []
        gm = re.search(r"crow::App\s*<([^>]*)>", t)
        if gm and _GO_AUTH.search(gm.group(1)):
            global_auth.append(f"crow::App<{gm.group(1).strip()[:40]}> middleware")
        pm = re.search(r"set_pre_routing_handler\s*\(([^;]*)", t)
        if pm and re.search(r"(?i)authoriz|api.?key|token|bearer|auth", pm.group(1)):
            global_auth.append("httplib pre-routing handler checks credentials")
        for i, line in enumerate(lines):
            r: _Route | None = None
            hm = re.search(r"\b\w+\s*(?:\.|->)\s*(Get|Post|Put|Patch|Delete)\(\s*(?:R\"\(([^)]*)\)\"|\"([^\"]*)\")\s*,", line) \
                if is_httplib else None
            cm = re.search(r"CROW_ROUTE\(\s*\w+\s*,\s*\"([^\"]*)\"\s*\)([^;]*)", line) if is_crow else None
            dm = re.search(r"ADD_METHOD_TO\(\s*(?:\w+::)*(\w+)::(\w+)\s*,\s*\"([^\"]*)\"\s*,([^)]*)\)", line) if is_drogon else None
            if hm:
                path = hm.group(2) or hm.group(3)
                r = _Route(hm.group(1).upper(), path, "cpp-httplib", sf.path, i + 1, "lambda/handler")
                r.params = ["capture"] if "(" in path else []
                body = _brace_region(lines, i)
            elif cm:
                path = cm.group(1)
                meths = re.findall(r"\"(\w+)\"_method", cm.group(2)) or re.findall(r"HTTPMethod::(\w+)", cm.group(2)) or ["GET"]
                r = _Route("/".join(m.upper() for m in meths), re.sub(r"<(?:int|uint|double|string|path)>", ":param", path),
                           "crow", sf.path, i + 1, "lambda/handler")
                r.params = ["param"] if "<" in path else []
                body = _brace_region(lines, i)
            elif dm:
                ctrl, fn, path, rest = dm.groups()
                methods = re.findall(r"\b(Get|Post|Put|Patch|Delete)\b", rest) or ["GET"]
                r = _Route("/".join(m.upper() for m in methods), re.sub(r"\{\d+\}", ":param", path), "drogon",
                           sf.path, i + 1, f"{ctrl}::{fn}")
                r.params = ["param"] if "{" in path else []
                for fl in re.findall(r"\"([^\"]+)\"", rest):
                    if _GO_AUTH.search(fl):
                        r.auth_evidence.append(f"Drogon filter {fl[:40]}")
                    elif _GO_ROLE.search(fl):
                        r.role_evidence = f"Drogon filter {fl[:40]}"
                body = ""
                for f in self.files:
                    if f.language not in ("c", "c++"):
                        continue
                    fl_lines = f.text.splitlines()
                    di = next((k for k, ln in enumerate(fl_lines)
                               if re.search(rf"\b{re.escape(ctrl)}::{re.escape(fn)}\s*\(", ln) and not ln.rstrip().endswith(";")), None)
                    if di is not None:
                        body = _brace_region(fl_lines, di)
                        r.handler = f"{ctrl}::{fn} ({f.path}:{di + 1})"
                        break
                else:
                    r.notes.append("handler function not found in the uploaded source")
            pim = re.search(r"Routes::(Get|Post|Put|Patch|Delete)\(\s*\w+\s*,\s*\"([^\"]*)\"\s*,\s*"
                            r"Routes::bind\(\s*&\s*(?:\w+::)*(\w+)::(\w+)", line) if is_pistache and r is None else None
            om = re.search(r"\bENDPOINT\(\s*\"(\w+)\"\s*,\s*\"([^\"]*)\"\s*,\s*(\w+)([^{]*)", line) \
                if is_oatpp and r is None else None
            if pim:
                verb, path, ctrl, fn = pim.groups()
                r = _Route(verb.upper(), path, "pistache", sf.path, i + 1, f"{ctrl}::{fn}")
                r.params = re.findall(r":(\w+)", path)
                body = ""
                for f in self.files:
                    if f.language not in ("c", "c++"):
                        continue
                    fl_lines = f.text.splitlines()
                    di = next((k for k, ln in enumerate(fl_lines)
                               if re.search(rf"\b{re.escape(ctrl)}::{re.escape(fn)}\s*\(", ln) and not ln.rstrip().endswith(";")), None)
                    if di is not None:
                        body = _brace_region(fl_lines, di)
                        r.handler = f"{ctrl}::{fn} ({f.path}:{di + 1})"
                        break
                else:
                    r.notes.append("handler function not found in the uploaded source")
            elif om:
                path = re.sub(r"\{(\w+)\}", r":\1", om.group(2))
                r = _Route(om.group(1).upper(), path, "oatpp", sf.path, i + 1, om.group(3))
                r.params = re.findall(r"\{(\w+)\}", om.group(2))
                body = _brace_region(lines, i)
                if re.search(r"\bAUTHORIZATION\(|\bBEARER_AUTH|\bBASIC_AUTH", line + body):
                    r.auth_evidence.append("Oat++ AUTHORIZATION parameter on the endpoint")
            if r is None:
                continue
            r.auth_evidence.extend(global_auth)
            self._body_evidence(r, body)
            if re.search(r"(?i)get_header_value\(\s*\"(authorization|x-api-key)|has_header\(\s*\"(authorization|x-api-key)|"
                         r"get_header\(\s*\"(authorization|x-api-key)|req\.get_header_value\(\"Cookie", body):
                r.auth_evidence.append("handler checks the Authorization/API-key header")
            if re.search(r"(?i)multipart|has_file|get_file_value|\bfiles\b", body):
                r.notes.append("file-upload")
            out.append(r)
        return out

    def _ktor(self, sf: SourceFile) -> list[_Route]:
        if "io.ktor" not in sf.text:
            return []
        out: list[_Route] = []
        lines = sf.text.splitlines()
        depth = 0
        stack: list[dict[str, Any]] = []  # open blocks: depth, kind, prefix, auth, role
        verbs = {"get", "post", "put", "patch", "delete", "head", "options"}
        for i, line in enumerate(lines):
            st = re.sub(r"\s//.*$", "", line)
            for bm in _KTOR_BLOCK.finditer(st):
                kind, args = bm.group("k"), (bm.group("a") or "").strip()
                if re.search(r"\bfun\s+(?:[\w<>?.]+\.)?$", st[:bm.start()]):
                    continue  # a function definition, not a routing block
                in_routing = any(b["kind"] in ("routing", "route") for b in stack)
                pm = re.match(r"\"([^\"]*)\"", args)
                if kind in verbs:
                    if not (pm and pm.group(1).startswith("/")) and not (in_routing and not args):
                        continue
                    sub = pm.group(1) if pm else ""
                    prefix = "".join(b["prefix"] for b in stack)
                    path = _join_path(prefix, sub)
                    r = _Route(kind.upper(), path, "ktor", sf.path, i + 1, f"{kind} {path}")
                    r.params = re.findall(r"\{(\w+)[?*]?\}", path)
                    for b in stack:
                        r.auth_evidence.extend(b["auth"])
                        r.role_evidence = r.role_evidence or b["role"]
                    body = _brace_region(lines, i)
                    self._body_evidence(r, body)
                    if re.search(r"call\.principal\b|\bprincipal<|JWTPrincipal|\.principal\(", body) and not r.owner_evidence:
                        r.owner_evidence = "handler reads the authenticated principal"
                    if "receiveMultipart" in body:
                        r.notes.append("file-upload")
                    out.append(r)
                    continue
                entry: dict[str, Any] = {"depth": depth, "kind": kind, "prefix": "", "auth": [], "role": ""}
                if kind == "route" and pm:
                    entry["prefix"] = pm.group(1)
                elif kind == "authenticate" and not re.search(r"optional\s*=\s*true", args):
                    entry["auth"].append(f"authenticate({args[:40]}) block")
                elif kind not in ("routing", "route") and (
                        re.search(r"(?i)role|admin|authoriz|permission|rbac", kind) and "authenticate" != kind):
                    entry["role"] = f"{kind}({args[:40]}) block"
                else:
                    continue
                stack.append(entry)
            depth += st.count("{") - st.count("}")
            while stack and stack[-1]["depth"] >= depth:
                stack.pop()
        return out

    def _symfony(self, sf: SourceFile) -> list[_Route]:
        if "Symfony" not in sf.text:
            return []
        out: list[_Route] = []
        lines = sf.text.splitlines()
        cls_idx = next((i for i, ln in enumerate(lines) if re.search(r"\bclass\s+\w+", ln)), 0)
        cls_head = "\n".join(lines[max(0, cls_idx - 6): cls_idx + 1])
        cls_granted = bool(re.search(r"IsGranted\(|@Security\(", cls_head))
        for i, line in enumerate(lines):
            m = _SYMFONY.search(line)
            if not m or i < cls_idx:
                continue
            ann = "\n".join(lines[max(cls_idx + 1, i - 4): i + 4])
            meth = re.search(r"methods\s*[:=]\s*[\[{]\s*['\"](\w+)", m.group("rest") or "")
            r = _Route((meth.group(1).upper() if meth else "ANY"), m.group("p"), "symfony", sf.path, i + 1, "controller action")
            if re.search(r"IsGranted\(|@Security\(", ann) or cls_granted:
                r.auth_evidence.append("#[IsGranted]")
                r.role_evidence = "#[IsGranted]"
            sig_idx = i
            while sig_idx < len(lines) and "function" not in lines[sig_idx]:
                sig_idx += 1
            r.params = _signature_params(lines, sig_idx)
            self._body_evidence(r, _brace_region(lines, sig_idx))
            if re.search(r"denyAccessUnlessGranted|isGranted\(|getUser\(\)", r.body):
                r.auth_evidence.append("denyAccessUnlessGranted/getUser()")
            out.append(r)
        return out


def _ant_to_re(p: str) -> re.Pattern[str]:
    rx = re.escape(p).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return re.compile("^" + rx + "$")


# ------------------------------------------------------------------------------- orchestration

# Example, sample, demo and benchmark servers (a directory at the top of the repository or one level down, so the `samples`
# package of `org.springframework.samples.petclinic` is not one): routes are inventoried (they are reachable code) but missing authentication or
# ownership checks there are not reported, since a sample is written to show one feature, not to be exposed.
_DEMO_CODE = re.compile(r"(?i)^(?:[^/]+/)?(?:[\w.]+[_-])?(?:examples?|samples?|demos?|sample[_-]apps?|tutorials?|playgrounds?|benchmarks?|"
                        r"quickstarts?|getting[_-]started)(?:[_-][\w.-]+)?/")

# Test sources register routes of their own (a Ktor `testApplication { routing { ... } }`); they are not deployed endpoints.
_TEST_ROUTES = re.compile(r"(?:^|/)(?:src/test|src/androidTest|tests?|__tests__|spec)/|\.(?:spec|test)\.[jt]sx?$|[a-z]Tests?\.(?:kt|java|cs|scala|swift)$")


def analyze(files: list[SourceFile], checkpoint: Callable[[], None] = lambda: None) -> tuple[list[Endpoint], list[EngineFinding]]:
    files = [f for f in files if not _TEST_ROUTES.search(f.path)]
    py = [f for f in files if f.language == "python"]
    other = [f for f in files if f.language != "python"]
    checkpoint()
    routes: list[_Route] = []
    if py:
        routes.extend(_PyAnalyzer(py).routes())
    checkpoint()
    if other:
        routes.extend(_LexAnalyzer(other).routes())
    repo_has_rate_limit = any(RATE_LIMIT.search(f.text) for f in files)
    endpoints: list[Endpoint] = []
    findings: list[EngineFinding] = []
    seen: set[tuple[str, str, str, str]] = set()
    for r in routes:
        key = (r.file, r.method, r.path, r.handler)
        if key in seen:
            continue
        seen.add(key)
        auth_ev = list(dict.fromkeys(r.auth_evidence))
        public_by_name = bool(PUBLIC_PATH.search(r.path))
        if r.public_evidence:
            auth, evidence = "public", r.public_evidence
        elif auth_ev:
            auth, evidence = "required", "; ".join(auth_ev[:3])
        elif public_by_name:
            auth, evidence = "public", "path looks intentionally public (login/health/docs/...)"
        else:
            auth, evidence = "none-detected", "no authentication decorator, dependency, guard, middleware or global policy found"
        authz = "ownership-check" if r.owner_evidence else ("role-check" if r.role_evidence else "none-detected")
        notes = list(dict.fromkeys(r.notes))
        if not repo_has_rate_limit:
            notes.append("no rate limiting in repository")
        if AUTH_ENDPOINT.search(r.path) and "rate-limited" not in notes:
            notes.append("auth endpoint: verify brute-force protection")
        endpoints.append(Endpoint(r.method, r.path, r.framework, r.file, r.line, r.handler, auth, evidence, authz,
                                  tuple(r.params), tuple(notes), tuple(r.includes)))
        if _DEMO_CODE.search(r.file):
            continue  # a missing guard in a sample server is the sample's point, not the project's exposure
        findings.extend(_endpoint_findings(r, auth, evidence, authz))
    return endpoints, findings


def _trace(r: _Route, desc: str, kind: str = "note") -> list[TraceStep]:
    return [TraceStep(r.file, r.line, "source" if kind == "note" else kind, desc, f"{r.method} {r.path}")]


def _endpoint_findings(r: _Route, auth: str, evidence: str, authz: str) -> list[EngineFinding]:
    out: list[EngineFinding] = []
    mut = r.method in MUTATING or r.method == "ANY"
    sens = bool(SENSITIVE_PATH.search(r.path)) or mut
    admin = bool(ADMIN_PATH.search(r.path)) or r.handler.lower().startswith("admin")
    base: dict[str, Any] = dict(path=r.file, line=r.line, code=f"{r.method} {r.path}  ->  {r.handler}"[:200])

    if auth == "none-detected" and sens:
        sev = "high" if (mut and (admin or re.search(r"(?i)delete|payment|password|role|admin|secret|key", r.path))) else "medium"
        out.append(EngineFinding(
            rule_id="CG-AUTHN-001", engine="authentication", title="Sensitive endpoint without detectable authentication",
            message=f"{r.method} {r.path} ({r.framework}) has no authentication control that this analysis could resolve.",
            severity=sev, confidence="potential", cwe=[306, 862], owasp=["A01:2021-Broken Access Control", "API2:2023-Broken Authentication"],
            category="authentication",
            explanation=("Checked route decorators, dependencies, router/blueprint hooks, middleware, guards and global policy; none "
                         "enforces authentication for this route, and the path does not look intentionally public. A control "
                         "implemented outside the repository (API gateway, reverse proxy) would not be visible here."),
            remediation="Require authentication on the route (dependency/guard/decorator) or make the public intent explicit and document it.",
            secure_example="@app.get('/orders/{id}')\ndef get_order(id: int, user: User = Depends(get_current_user)): ...",
            impact="Unauthenticated callers may read or change data this route handles.",
            trace=_trace(r, f"route {r.method} {r.path} registered in {r.framework}"),
            extra={"method": r.method, "route": r.path, "framework": r.framework, "handler": r.handler},
            anchor=f"authn|{r.method}|{r.path}|{r.handler}", **base))
    if admin and authz != "role-check" and auth != "public":
        out.append(EngineFinding(
            rule_id="CG-AUTHZ-001", engine="authorization", title="Administrative route without a role/permission check (BFLA)",
            message=f"{r.method} {r.path} looks administrative but no role or permission check was found "
                    f"({'authenticated' if auth == 'required' else 'unauthenticated'} access).",
            severity="high" if auth != "required" else "medium", confidence="potential", cwe=[285, 862, 269],
            owasp=["A01:2021-Broken Access Control", "API5:2023-Broken Function Level Authorization"], category="authorization",
            explanation="Any authenticated principal can reach this function-level operation unless a role check lives in a layer not analysed here.",
            remediation="Enforce a role/permission requirement for administrative operations on the server side.",
            secure_example="@router.get('/admin/users', dependencies=[Depends(require_role('admin'))])",
            impact="A normal user may perform administrative operations (vertical privilege escalation).",
            trace=_trace(r, f"admin-like route; authentication={auth} ({evidence}); role check not found"),
            extra={"method": r.method, "route": r.path, "framework": r.framework, "handler": r.handler},
            anchor=f"bfla|{r.method}|{r.path}|{r.handler}", **base))
    if r.param_use and authz != "ownership-check" and auth != "public" and not (admin and authz == "role-check"):
        pn = ", ".join(sorted(set(r.param_use)))
        out.append(EngineFinding(
            rule_id="CG-AUTHZ-002", engine="authorization", title="Object accessed by client-supplied id without ownership check (IDOR/BOLA)",
            message=f"{r.method} {r.path}: parameter '{pn}' selects a record but no ownership, tenant or permission check was found in the handler.",
            severity="high" if mut else "medium", confidence="potential", cwe=[639, 284, 862],
            owasp=["A01:2021-Broken Access Control", "API1:2023-Broken Object Level Authorization"], category="authorization",
            explanation=("The id parameter flows into a data-access call and the handler never relates the record to the caller "
                         "(no owner/tenant filter, comparison, policy or authorize() call). Row-level checks in a service/ORM layer "
                         "not reachable by name-based analysis would not be seen; verify manually."),
            remediation="Scope the query to the caller (filter by owner/tenant) or authorise the loaded object before use.",
            secure_example="order = db.query(Order).filter_by(id=order_id, owner_id=user.id).first_or_404()",
            impact="Any authenticated user may read or modify other users' records by changing the id.",
            trace=[TraceStep(r.file, r.line, "source", f"client controls '{pn}' ({r.method} {r.path})", f"{r.method} {r.path}"),
                   TraceStep(r.file, r.line, "sink", f"'{pn}' used in a data-access call; no ownership evidence in handler")],
            extra={"method": r.method, "route": r.path, "framework": r.framework, "handler": r.handler, "param": pn},
            anchor=f"idor|{r.method}|{r.path}|{r.handler}|{pn}", **base))
    if "mass-assignment-pattern" in r.notes and authz != "ownership-check" and auth != "public":
        out.append(EngineFinding(
            rule_id="CG-AUTHZ-003", engine="authorization", title="Mass-assignment pattern in request handler",
            message=f"{r.method} {r.path} appears to bind the whole request payload to a model/update call.",
            severity="medium", confidence="potential", cwe=[915], owasp=["API3:2023-Broken Object Property Level Authorization"],
            category="authorization", explanation="Whole-payload binding lets clients set fields they should not control (role, owner, is_admin).",
            remediation="Bind an explicit allow-list of fields via a DTO/serializer.", secure_example="user.name = payload.name",
            impact="Privilege escalation or tampering with protected attributes.", trace=_trace(r, "payload bound wholesale"),
            extra={"route": r.path, "handler": r.handler}, anchor=f"massassign|{r.method}|{r.path}|{r.handler}", **base))
    return out
