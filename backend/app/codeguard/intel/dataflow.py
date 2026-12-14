"""Sensitive-data flow analysis.

Finds identifiers that the classification policy marks as sensitive (passwords, tokens, payment-card data,
identity numbers, financial and personal data, private keys), follows them through assignments and string
operations inside a function, and records where they end up: a log call, an API response, a database write,
a file, an outbound HTTP call. A flow that ends somewhere risky and shows no protection (mask / hash /
encrypt / truncate) becomes a finding; every other flow is kept as movement evidence (``risk: none``).

Python uses the AST. Other languages use the lexical statement scanner with per-language sink patterns.
Only identifier *names*, categories and locations are recorded. Values are never read into findings; hard-coded
values (a card number or PAN literal) are reported by category with a masked fingerprint only.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.codeguard import taint_lexical as tl
from app.codeguard.intel.policy import Category, Policy
from app.codeguard.model import Endpoint, EngineFinding, SourceFile, TraceStep
from app.codeguard.pyparse import parse_python

RULES: dict[str, dict[str, Any]] = {
    "CG-DATA-001": {"title": "Sensitive data written to logs", "cwe": [532], "owasp": ["A09:2021-Security Logging and Monitoring Failures"],
                    "remediation": "Do not log the value. Log an identifier or a masked form (last 4 characters), or drop the field.",
                    "impact": "Anyone with log access (operators, log aggregators, support tooling) can read the data; logs are usually retained and widely copied."},
    "CG-DATA-002": {"title": "Sensitive field returned in an API response", "cwe": [200, 213], "owasp": ["A01:2021-Broken Access Control"],
                    "remediation": "Return an explicit response schema that omits the field, or return it only to the owner after re-authentication.",
                    "impact": "The value is disclosed to every caller of the endpoint."},
    "CG-DATA-003": {"title": "Whole data model returned without a response schema (excessive exposure)", "cwe": [213, 359], "owasp": ["API3:2023-Broken Object Property Level Authorization"],
                    "remediation": "Serialise through an explicit schema/DTO (response_model, serializer fields, select columns) so new sensitive columns cannot leak.",
                    "impact": "Every column of the model, including the sensitive ones it declares, is exposed to the caller."},
    "CG-DATA-004": {"title": "Credential stored without hashing", "cwe": [256, 916], "owasp": ["A02:2021-Cryptographic Failures"],
                    "remediation": "Hash passwords with a slow adaptive hash (argon2id, bcrypt, scrypt, PBKDF2) before persisting; never store them reversibly.",
                    "impact": "A database leak or SQL read discloses every user's password."},
    "CG-DATA-005": {"title": "Sensitive data written to a file or browser storage in clear text", "cwe": [312, 922], "owasp": ["A02:2021-Cryptographic Failures"],
                    "remediation": "Encrypt the data at rest with a managed key, or do not persist it; keep tokens in HttpOnly cookies rather than script-readable storage.",
                    "impact": "Anyone who can read the file, device storage or (for browsers) run script in the page can read the value."},
    "CG-DATA-006": {"title": "Sensitive data placed in a URL query string", "cwe": [598], "owasp": ["A04:2021-Insecure Design"],
                    "remediation": "Send the value in a request body or an Authorization header over TLS; URLs are logged by proxies, servers and browsers.",
                    "impact": "The value is recorded in access logs, proxy logs, browser history and Referer headers."},
    "CG-DATA-007": {"title": "Sensitive data sent over cleartext HTTP or with TLS verification disabled", "cwe": [319, 295], "owasp": ["A02:2021-Cryptographic Failures"],
                    "remediation": "Use https:// endpoints and keep certificate verification on.",
                    "impact": "A network attacker can read or alter the data in transit."},
    "CG-DATA-008": {"title": "Payment-card or identity data handled without masking", "cwe": [359, 311], "owasp": ["A02:2021-Cryptographic Failures"],
                    "remediation": "Mask to the last 4 characters (or tokenise) before the value leaves the trust boundary; do not echo full PAN/identity numbers.",
                    "impact": "Full card or identity numbers are exposed, a regulated-data incident (PCI DSS, privacy law)."},
    "CG-DATA-009": {"title": "Hard-coded payment-card or identity number", "cwe": [798, 359], "owasp": ["A02:2021-Cryptographic Failures"],
                    "remediation": "Remove the literal; use clearly synthetic test values and load real data from a protected store.",
                    "impact": "A real person's regulated data may be committed to source control."},
}

_PAN_IN = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")  # Indian Permanent Account Number shape
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
TEST_CARDS = frozenset({"4111111111111111", "4242424242424242", "5555555555554444", "378282246310005", "6011111111111117",
                        "4012888888881881", "5105105105105100", "3530111333300000", "30569309025904", "0000000000000000"})
MASKERS = re.compile(r"(?:^|\.)(?:mask\w*|redact\w*|obfuscat\w*|anonymi[sz]e\w*|tokeni[sz]e\w*|hash\w*|bcrypt\w*|argon2\w*|scrypt\w*|pbkdf2\w*|"
                     r"sha\d*|md5|blake2\w*|hmac\w*|digest|encrypt\w*|sign|len|bool|isinstance|check_password\w*|verify\w*|compare\w*|"
                     r"validate\w*|is_\w+|has_\w+|last4|last_four|truncate\w*|generate_password_hash|make_password|set_password|"
                     r"hashpw|checkpw|encode_password|pwd_context|crypt\w*)$", re.I)
PASSTHROUGH = frozenset({"str", "repr", "format", "json.dumps", "dumps", "dict", "list", "tuple", "f", "join", "strip", "lower", "upper",
                         "encode", "decode", "get", "copy", "deepcopy", "bytes", "bytearray", "String", "toString", "to_s", "to_string",
                         "trim", "toLowerCase", "toUpperCase", "stringify", "JSON.stringify", "Sprintf", "sprintf"})
LOG_CALL = re.compile(r"^(?:print|pprint|(?:\w+\.)*(?:log|logger|logging|_log|_logger|LOG|LOGGER|current_app\.logger|app\.logger)\."
                      r"(?:debug|info|warning|warn|error|exception|critical|fatal|log|trace))$")
RESPONSE_CALL = re.compile(r"^(?:jsonify|JSONResponse|Response|HttpResponse|make_response|JsonResponse|render_template|render|"
                           r"web\.json_response|ORJSONResponse|HTMLResponse|PlainTextResponse)$")
DB_WRITE = re.compile(r"(?:^|\.)(?:insert\w*|create\w*|save|add|add_all|update\w*|upsert\w*|set|put\w*|merge|bulk_create|execute\w*|"
                      r"commit|write\w*|store|persist)$")
HTTP_CALL = re.compile(r"^(?:requests|httpx|urllib3?|aiohttp|http|session|client|self\.session|self\.client|self\.http)\.(?:get|post|put|patch|"
                       r"delete|request|head|options|urlopen)$|^(?:urlopen|urlretrieve)$|(?:^|\.)(?:session|client)\.(?:get|post|put|patch|delete|request)$")
FILE_WRITE = re.compile(r"(?:^|\.)(?:write|writelines|dump|write_text|write_bytes)$")
AUTH_ROUTE = re.compile(r"[/_-](?:login|signin|sign-in|token|oauth|auth|authenticate|refresh|session|register|signup|reset|password|otp|verify|mfa)\b", re.I)
_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|spec|specs|__tests__|__mocks__|fixtures?|e2e|cypress)(?:/|$)|(?:^|/)test_\w+\.py$|"
                       r"\.(?:spec|test|stories)\.\w+$|_test\.(?:go|py)$|Tests?\.(?:java|cs|kt)$")
SENS_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEV_BY_SENS = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}


@dataclass
class Flow:
    category: str
    label: str
    sensitivity: str
    name: str  # identifier name only (never a value)
    function: str
    path: str
    source_line: int
    sink_kind: str  # log | response | database | file | http | browser_storage
    sink_line: int
    sink_target: str = ""
    risk: str = "none"  # none | finding
    protections: tuple[str, ...] = ()
    rule_id: str = ""
    fingerprint: str = ""
    host: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"category": self.category, "label": self.label, "sensitivity": self.sensitivity, "identifier": self.name,
                "function": self.function, "path": self.path, "source_line": self.source_line, "sink": self.sink_kind,
                "sink_line": self.sink_line, "sink_target": self.sink_target, "risk": self.risk,
                "protections": list(self.protections), "rule_id": self.rule_id, "finding": self.fingerprint, "host": self.host}


@dataclass
class DataResult:
    findings: list[EngineFinding] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    models: dict[str, dict[str, str]] = field(default_factory=dict)  # class -> sensitive field -> category
    warnings: list[str] = field(default_factory=list)
    files_analyzed: int = 0


def _mk(rule: str, cat: Category, name: str, path: str, line: int, code: str, fn: str, *, message: str, confidence: str,
        severity: str | None = None, trace: list[TraceStep] | None = None, extra: dict[str, str] | None = None,
        sink: str = "") -> EngineFinding:
    r = RULES[rule]
    sev = severity or SEV_BY_SENS[cat.sensitivity]
    ex = {"category": cat.key, "data_class": cat.label, "identifier": name[:80], "function": fn, "sensitivity": cat.sensitivity,
          "sink_kind": sink}
    ex.update(extra or {})
    return EngineFinding(
        rule_id=rule, engine="sensitive_data", title=f"{r['title']}: {cat.label.lower()} ({name[:40]})", message=message,
        severity=sev, confidence=confidence, path=path, line=line, cwe=list(r["cwe"]), owasp=list(r["owasp"]),
        category="sensitive_data", code=code.strip()[:200], trace=trace or [], remediation=r["remediation"], impact=r["impact"],
        explanation=("Identifier names are classified with the data classification policy; the value itself is never read or stored. "
                     "Whether the value is real production data cannot be known statically."), extra=ex,
        anchor=f"{rule}|{cat.key}|{fn}|{name}|{code.strip()[:80]}")


def _short(s: str) -> str:
    return s if len(s) <= 120 else s[:117] + "..."


# =================================================================================== Python (AST)

def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


class _PyFlow:
    def __init__(self, sf: SourceFile, policy: Policy, models: dict[str, dict[str, str]], handlers: dict[str, Endpoint],
                 out: DataResult) -> None:
        self.sf, self.policy, self.models, self.handlers, self.out = sf, policy, models, handlers, out
        self.fn = ""
        self.env: dict[str, tuple[Category, str, int]] = {}  # variable -> (category, origin identifier, line)
        self.model_vars: dict[str, str] = {}  # variable -> model class it holds
        self.protections: dict[str, str] = {}
        self.deco_has_schema = False
        self.seen: set[tuple[str, str, int]] = set()
        self.hashers: frozenset[str] = frozenset()  # project functions that hash a password argument before storing it

    # ---- expression sensitivity -------------------------------------------------------------
    def sens(self, node: ast.AST | None, masked_ok: bool = False) -> tuple[Category, str, int, bool] | None:
        """(category, identifier, source line, via_propagation) for the first sensitive piece of `node`."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            if node.id in self.env:
                c, origin, ln = self.env[node.id]
                return c, origin, ln, node.id != origin
            c2 = self.policy.classify(node.id)
            return (c2, node.id, node.lineno, False) if c2 else None
        if isinstance(node, ast.Attribute):
            c2 = self.policy.classify(node.attr)
            if c2:
                return c2, node.attr, node.lineno, False
            return self.sens(node.value) if isinstance(node.value, (ast.Attribute, ast.Subscript)) else None
        if isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Slice):  # truncation such as card[-4:] counts as masking
                return None
            key = node.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                c2 = self.policy.classify(key.value)
                if c2:
                    return c2, key.value, node.lineno, False
            return self.sens(node.value)
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    r = self.sens(v.value)
                    if r:
                        return r[0], r[1], r[2], True
            return None
        if isinstance(node, ast.BinOp):
            return self.sens(node.left) or self.sens(node.right)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            for e in node.elts:
                r = self.sens(e)
                if r:
                    return r
            return None
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=False):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    c2 = self.policy.classify(k.value)
                    if c2 and not self._masked(v):
                        return c2, k.value, getattr(k, "lineno", 0), False
                r = self.sens(v)
                if r:
                    return r
            return None
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if MASKERS.search(name):
                return None
            last = name.split(".")[-1]
            if last in PASSTHROUGH or name in PASSTHROUGH:
                for a in [*node.args, *[k.value for k in node.keywords]]:
                    r = self.sens(a)
                    if r:
                        return r[0], r[1], r[2], True
                if isinstance(node.func, ast.Attribute):
                    return self.sens(node.func.value)
            return None
        if isinstance(node, (ast.IfExp,)):
            return self.sens(node.body) or self.sens(node.orelse)
        if isinstance(node, ast.Starred):
            return self.sens(node.value)
        return None

    def _masked(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call) and MASKERS.search(_dotted(node.func)):
            return True
        return isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice)

    # ---- helpers ----------------------------------------------------------------------------
    def code(self, line: int) -> str:
        lines = self.sf.text.splitlines()
        return lines[line - 1] if 0 < line <= len(lines) else ""

    def trace(self, name: str, src_line: int, sink_line: int, sink_desc: str, via: bool) -> list[TraceStep]:
        t = [TraceStep(self.sf.path, src_line, "source", f"sensitive identifier '{name}'", _short(self.code(src_line).strip()))]
        if via and sink_line != src_line:
            t.append(TraceStep(self.sf.path, sink_line, "propagation", "value carried by assignment / string operation"))
        t.append(TraceStep(self.sf.path, sink_line, "sink", sink_desc, _short(self.code(sink_line).strip())))
        return t

    def emit(self, rule: str, hit: tuple[Category, str, int, bool], sink_kind: str, line: int, target: str, desc: str,
             *, severity: str | None = None, extra: dict[str, str] | None = None, host: str = "") -> None:
        cat, name, src_line, via = hit
        key = (rule, name, line)
        if key in self.seen:
            return
        self.seen.add(key)
        f = _mk(rule, cat, name, self.sf.path, line, self.code(line), self.fn, severity=severity,
                message=f"{cat.label} ('{name}') {desc} in {self.fn or 'module code'}.",
                confidence="potential" if via else "probable", trace=self.trace(name, src_line, line, desc, via), extra=extra,
                sink=sink_kind)
        self.out.findings.append(f)
        self.out.flows.append(Flow(cat.key, cat.label, cat.sensitivity, name, self.fn, self.sf.path, src_line, sink_kind, line, target,
                                   "finding", (), rule, f.fingerprint, host))

    def benign(self, hit: tuple[Category, str, int, bool], sink_kind: str, line: int, target: str, prot: tuple[str, ...], host: str = "") -> None:
        cat, name, src_line, _ = hit
        self.out.flows.append(Flow(cat.key, cat.label, cat.sensitivity, name, self.fn, self.sf.path, src_line, sink_kind, line, target,
                                   "none", prot, "", "", host))

    # ---- function walk ----------------------------------------------------------------------
    def run_function(self, fn: ast.FunctionDef | ast.AsyncFunctionDef, qual: str) -> None:
        self.fn, self.env, self.model_vars = qual, {}, {}
        ep = self.handlers.get(f"{self.sf.path}::{fn.name}")
        self.deco_has_schema = any("response_model" in ast.unparse(d) for d in fn.decorator_list)
        args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
        for a in args:
            cat = self.policy.classify(a.arg)
            if cat:
                self.env[a.arg] = (cat, a.arg, fn.lineno)
        for node in ast.walk(fn):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not fn:
                continue
        self._block(fn.body, ep)

    def _block(self, stmts: list[ast.stmt], ep: Endpoint | None) -> None:
        for st in stmts:
            self._stmt(st, ep)

    def _stmt(self, st: ast.stmt, ep: Endpoint | None) -> None:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(st, ast.Assign):
            self._calls(st.value, ep)
            hit = self.sens(st.value)
            for t in st.targets:
                self._bind(t, st.value, hit)
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self._calls(st.value, ep)
            self._bind(st.target, st.value, self.sens(st.value))
        elif isinstance(st, ast.AugAssign):
            self._calls(st.value, ep)
            hit = self.sens(st.value)
            if hit and isinstance(st.target, ast.Name):
                self.env[st.target.id] = (hit[0], hit[1], hit[2])
        elif isinstance(st, ast.Return):
            if st.value is not None:
                self._calls(st.value, ep)
                self._return(st, ep)
        elif isinstance(st, ast.Expr):
            self._calls(st.value, ep)
        elif isinstance(st, (ast.If, ast.While)):
            self._calls(st.test, ep)
            self._block(st.body, ep)
            self._block(st.orelse, ep)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self._calls(st.iter, ep)
            self._block(st.body, ep)
            self._block(st.orelse, ep)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for it in st.items:
                self._calls(it.context_expr, ep)
            self._block(st.body, ep)
        elif isinstance(st, ast.Try):
            self._block(st.body, ep)
            for h in st.handlers:
                self._block(h.body, ep)
            self._block(st.orelse, ep)
            self._block(st.finalbody, ep)
        else:
            for child in ast.iter_child_nodes(st):
                if isinstance(child, ast.expr):
                    self._calls(child, ep)

    def _bind(self, target: ast.AST, value: ast.AST, hit: tuple[Category, str, int, bool] | None) -> None:
        if isinstance(target, ast.Name):
            cat = self.policy.classify(target.id)
            if hit:
                self.env[target.id] = (hit[0], hit[1], hit[2])
            elif cat and not self._masked(value) and not isinstance(value, ast.Constant):
                self.env[target.id] = (cat, target.id, target.lineno)
            else:
                self.env.pop(target.id, None)
            self.model_vars.pop(target.id, None)
            model = self._model_of(value)
            if model:
                self.model_vars[target.id] = model
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                self._literal(target, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self._bind(e, value, hit)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and hit and hit[0].key == "password":
                cls = self.model_vars.get(target.value.id, "")
                if cls and self.models.get(cls, {}).get(target.attr) == "password":
                    self.emit("CG-DATA-004", hit, "database", target.lineno, f"{cls}.{target.attr}", f"is assigned to {cls}.{target.attr} without hashing")
            name = target.attr if isinstance(target, ast.Attribute) else (
                target.slice.value if isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str) else "")
            cat = self.policy.classify(name) if name else None
            if isinstance(value, ast.Constant) and cat and isinstance(value.value, str):
                self._literal(target, value, cat)

    def _literal(self, target: ast.AST, value: ast.Constant, cat: Category | None = None) -> None:
        text = str(value.value)
        if len(text) > 400:
            return
        kind = ""
        if _PAN_IN.fullmatch(text.strip()):
            kind = "identity"
        else:
            digits = re.sub(r"[ -]", "", text.strip())
            if digits.isdigit() and 13 <= len(digits) <= 19 and _luhn(digits) and digits not in TEST_CARDS:
                kind = "payment_card"
        if not kind or kind not in self.policy.categories:
            return
        c = self.policy.categories[kind]
        masked = "*" * max(0, len(text) - 2) + text[-2:]
        name = target.id if isinstance(target, ast.Name) else "literal"
        f = _mk("CG-DATA-009", c, name, self.sf.path, value.lineno, f'{name} = "{masked}"', self.fn, confidence="probable", severity="high",
                message=f"A string literal assigned to '{name}' has the shape of a {c.label.lower()} (value masked: {masked}).",
                extra={"value_fingerprint": hashlib.sha256(text.encode()).hexdigest()[:12]})
        self.out.findings.append(f)

    def _model_of(self, node: ast.AST) -> str:
        """Class name when `node` is a query/lookup that yields a declared data model."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in self.models:
            return node.func.id
        text = ast.unparse(node)[:300]
        for cls in self.models:
            if re.search(rf"\b{re.escape(cls)}\b", text) and re.search(
                    r"query|objects|filter|get|first|all|find|select|session|one|scalar|fetch|load", text, re.I):
                return cls
        return ""

    # ---- calls & sinks ----------------------------------------------------------------------
    def _calls(self, expr: ast.AST | None, ep: Endpoint | None) -> None:
        if expr is None:
            return
        for node in ast.walk(expr):
            if isinstance(node, ast.Call):
                self._call(node, ep)

    def _arg_hits(self, node: ast.Call) -> list[tuple[str, tuple[Category, str, int, bool]]]:
        hits: list[tuple[str, tuple[Category, str, int, bool]]] = []
        for i, a in enumerate(node.args):
            h = self.sens(a)
            if h:
                hits.append((f"arg{i}", h))
        for k in node.keywords:
            h = self.sens(k.value)
            if h:
                hits.append((k.arg or "**", h))
            elif k.arg and not self._masked(k.value) and isinstance(k.value, (ast.Name, ast.Attribute)):
                cat = self.policy.classify(k.arg)
                if cat and isinstance(k.value, ast.Name) and k.value.id in self.env:
                    hits.append((k.arg, (cat, k.arg, k.value.lineno, True)))
        return hits

    def _call(self, node: ast.Call, ep: Endpoint | None) -> None:
        name = _dotted(node.func)
        if not name:
            return
        line = node.lineno
        if LOG_CALL.match(name):
            for _, h in self._arg_hits(node):
                self._log_hit(h, line, name)
            return
        if HTTP_CALL.match(name):
            self._http(node, name, line)
            return
        if RESPONSE_CALL.match(name):
            self._response_call(node, name, line, ep)
            return
        if name in ("open", "io.open", "codecs.open") or FILE_WRITE.search(name):
            self._file(node, name, line)
            return
        if name.endswith("set_cookie"):
            return
        last = name.split(".")[-1]
        if last in self.models:  # model constructor: User(password=password)
            for k in node.keywords:
                kh = self.sens(k.value)
                if kh and k.arg and self.models[last].get(k.arg) == "password" and kh[0].key == "password":
                    self.emit("CG-DATA-004", kh, "database", line, name, f"is passed to the {last} model without hashing")
            return
        if DB_WRITE.search(name):
            self._db(node, name, line)

    def _log_hit(self, h: tuple[Category, str, int, bool], line: int, name: str) -> None:
        cat = h[0]
        if cat.key in ("payment_card", "identity"):
            self.emit("CG-DATA-008", h, "log", line, name, "is logged without masking")
        else:
            self.emit("CG-DATA-001", h, "log", line, name, "is written to a log call")

    def _db(self, node: ast.Call, name: str, line: int) -> None:
        for slot, h in self._arg_hits(node):
            cat = h[0]
            hashed = False
            if cat.key == "password" and name.split(".")[-1] in self.hashers:
                hashed = True  # the callee hashes it (see _hashing_functions)
            if cat.key == "password" and not hashed:
                hashed = any(MASKERS.search(_dotted(a.func)) for a in [*node.args, *[k.value for k in node.keywords]] if isinstance(a, ast.Call))
                if slot in ("arg0",) and name.endswith(("execute", "executemany")):
                    pass
                if not hashed and any(w in h[1].lower() for w in ("hash", "hashed")):
                    hashed = True
            if cat.key == "password" and not hashed and not name.endswith(("commit", "get", "set_password")):
                self.emit("CG-DATA-004", h, "database", line, name, "is persisted without hashing")
            else:
                self.benign(h, "database", line, name, ("hashed",) if hashed else ())

    def _file(self, node: ast.Call, name: str, line: int) -> None:
        for _, h in self._arg_hits(node):
            self.emit("CG-DATA-005", h, "file", line, name, "is written to a file in clear text")

    def _http(self, node: ast.Call, name: str, line: int) -> None:
        url = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "url"), None)
        if url is not None and name.split(".")[-1] in ("get", "post", "put", "patch", "delete", "request", "head", "options") and len(node.args) > 1 and \
                isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) and name.endswith(".request"):
            url = node.args[1]
        literal = url.value if isinstance(url, ast.Constant) and isinstance(url.value, str) else ""
        if isinstance(url, ast.JoinedStr):
            literal = "".join(v.value for v in url.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        elif isinstance(url, ast.BinOp):  # "http://host/x?c=" + value
            left: ast.expr = url
            while isinstance(left, ast.BinOp):
                left = left.left
            if isinstance(left, ast.Constant) and isinstance(left.value, str):
                literal = left.value
        host = re.sub(r"^https?://", "", literal).split("/")[0].split("?")[0] if literal.startswith(("http://", "https://")) else ""
        insecure_tls = any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords)
        url_hit = self.sens(url) if url is not None else None
        for k in node.keywords:
            if k.arg == "params":
                url_hit = url_hit or self.sens(k.value)
        if url_hit and ("?" in literal or "=" in literal or any(k.arg == "params" for k in node.keywords) or isinstance(url, (ast.JoinedStr, ast.BinOp))):
            self.emit("CG-DATA-006", url_hit, "http", line, name, "is placed in a URL query string", host=host)
        for slot, h in self._arg_hits(node):
            if slot == "arg0" and h is url_hit:
                continue
            if literal.startswith("http://") or insecure_tls:
                self.emit("CG-DATA-007", h, "http", line, name,
                          "is sent over cleartext HTTP" if literal.startswith("http://") else "is sent with TLS verification disabled", host=host)
            else:
                self.benign(h, "http", line, name, (), host)

    def _response_call(self, node: ast.Call, name: str, line: int, ep: Endpoint | None) -> None:
        if ep is None:
            return
        for _, h in self._arg_hits(node):
            self._response_hit(h, line, ep)
        for a in node.args:
            base = a
            if isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr in ("to_dict", "dict", "model_dump", "as_dict", "serialize"):
                base = a.func.value
            if isinstance(base, ast.Name) and base.id in self.model_vars:
                self._model_exposure(base.id, line, ep)

    def _response_hit(self, h: tuple[Category, str, int, bool], line: int, ep: Endpoint) -> None:
        cat = h[0]
        if cat.key == "auth_token" and AUTH_ROUTE.search(ep.path):
            self.benign(h, "response", line, f"{ep.method} {ep.path}", ("issued by an authentication endpoint",))
            return
        if cat.key in ("payment_card", "identity"):
            self.emit("CG-DATA-008", h, "response", line, f"{ep.method} {ep.path}", f"is returned by {ep.method} {ep.path} without masking",
                      extra={"endpoint": f"{ep.method} {ep.path}", "endpoint_auth": ep.auth})
        else:
            self.emit("CG-DATA-002", h, "response", line, f"{ep.method} {ep.path}", f"is returned by {ep.method} {ep.path}",
                      extra={"endpoint": f"{ep.method} {ep.path}", "endpoint_auth": ep.auth})

    def _model_exposure(self, var: str, line: int, ep: Endpoint) -> None:
        cls = self.model_vars.get(var, "")
        fields = self.models.get(cls, {})
        if not fields or self.deco_has_schema:
            return
        worst = max(fields.items(), key=lambda kv: SENS_ORDER[self.policy.categories[kv[1]].sensitivity] if kv[1] in self.policy.categories else 0)
        cat = self.policy.categories.get(worst[1])
        if cat is None:
            return
        key = ("CG-DATA-003", cls, line)
        if key in self.seen:
            return
        self.seen.add(key)
        fnames = ", ".join(sorted(fields)[:6])
        f = _mk("CG-DATA-003", cat, cls, self.sf.path, line, self.code(line), self.fn, confidence="potential", sink="response",
                message=(f"{ep.method} {ep.path} returns the whole '{cls}' record; the model declares sensitive field(s): {fnames}. "
                         "No response schema limits the output."),
                extra={"endpoint": f"{ep.method} {ep.path}", "endpoint_auth": ep.auth, "model": cls, "fields": fnames})
        self.out.findings.append(f)
        self.out.flows.append(Flow(cat.key, cat.label, cat.sensitivity, cls, self.fn, self.sf.path, line, "response", line,
                                   f"{ep.method} {ep.path}", "finding", (), "CG-DATA-003", f.fingerprint))

    def _return(self, st: ast.Return, ep: Endpoint | None) -> None:
        v = st.value
        if v is None or ep is None:
            return
        h = self.sens(v)
        if h:
            self._response_hit(h, st.lineno, ep)
        target = v
        if isinstance(v, ast.Call):  # return user.to_dict() / vars(user) / jsonify(user)
            fnn = _dotted(v.func)
            if fnn.endswith((".to_dict", ".dict", ".model_dump", ".as_dict", ".serialize")) and isinstance(v.func, ast.Attribute):
                target = v.func.value
            elif fnn in ("vars", "dict", "asdict") and v.args:
                target = v.args[0]
        if isinstance(target, ast.Name) and target.id in self.model_vars:
            self._model_exposure(target.id, st.lineno, ep)


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _py_models(tree: ast.Module, policy: Policy, models: dict[str, dict[str, str]]) -> None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        base_names = " ".join(ast.unparse(b) for b in node.bases)
        # only classes that look like persistent models (ORM / document / dataclass-style), not serializers
        persistent = re.search(r"Model|Base\b|Document|db\.Model|declarative|Entity|Record|Table|Schema", base_names) or any(
            isinstance(s, (ast.Assign, ast.AnnAssign)) and "Column(" in ast.unparse(s) for s in node.body)
        if not persistent or re.search(r"Serializer|Schema\b|BaseModel|Form\b", base_names) and "Model" not in base_names.replace("BaseModel", ""):
            continue
        fields: dict[str, str] = {}
        for s in node.body:
            target = s.targets[0] if isinstance(s, ast.Assign) and s.targets else getattr(s, "target", None)
            if isinstance(target, ast.Name) and getattr(s, "value", None) is not None or isinstance(s, ast.AnnAssign):
                if isinstance(target, ast.Name):
                    cat = policy.classify(target.id)
                    if cat:
                        fields[target.id] = cat.key
        if fields:
            models[node.name] = fields


_STRONG_HASH = re.compile(r"(?:^|\.)(?:\w*hash\w*|bcrypt\w*|argon2\w*|scrypt\w*|pbkdf2\w*|make_password|hashpw|encode_password)$", re.I)


def _hashing_functions(files: list[SourceFile]) -> frozenset[str]:
    """Names of project functions that hash one of their parameters (directly, or by handing it to another such function).

    `upsert_admin(db, email, password)` calling `hash_password(password)` stores a hash even though its name looks like a plain
    write, so a caller passing a password to it is not persisting clear text. A name defined more than once counts only if
    every definition hashes; the analysis is by name, like the rest of this module."""
    defs: dict[str, list[tuple[set[str], list[ast.Call]]]] = {}
    for sf in files:
        if sf.language != "python":
            continue
        try:
            tree = parse_python(sf.text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = n.args
                params = {x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs]} - {"self", "cls"}
                calls = [c for c in ast.walk(n) if isinstance(c, ast.Call)]
                defs.setdefault(n.name, []).append((params, calls))
    hashers: set[str] = set()

    def hashes(params: set[str], calls: list[ast.Call]) -> bool:
        for c in calls:
            nm = _dotted(c.func)
            if nm and (_STRONG_HASH.search(nm) or nm.split(".")[-1] in hashers):
                used = {x.id for a in [*c.args, *[k.value for k in c.keywords]] for x in ast.walk(a) if isinstance(x, ast.Name)}
                if used & params:
                    return True
        return False

    for _ in range(4):  # a chain of wrappers: create_admin -> upsert_admin -> hash_password
        grew = False
        for name, versions in defs.items():
            if name not in hashers and all(hashes(p, c) for p, c in versions):
                hashers.add(name)
                grew = True
        if not grew:
            break
    return frozenset(hashers)


def _analyze_python(sf: SourceFile, policy: Policy, handlers: dict[str, Endpoint], models: dict[str, dict[str, str]], out: DataResult,
                    hashers: frozenset[str] = frozenset()) -> None:
    try:
        tree = parse_python(sf.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        out.warnings.append(f"{sf.path}: could not be parsed; sensitive-data flow skipped")
        return
    pf = _PyFlow(sf, policy, models, handlers, out)
    pf.hashers = hashers

    def walk(body: list[ast.stmt], cls: str) -> None:
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pf.run_function(n, f"{cls}.{n.name}" if cls else n.name)
                walk(n.body, cls)
            elif isinstance(n, ast.ClassDef):
                walk(n.body, n.name)
            elif isinstance(n, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                for attr in ("body", "orelse", "finalbody"):
                    walk(getattr(n, attr, []) or [], cls)
    pf.fn, pf.env = "", {}
    walk(tree.body, "")
    # module-level literals
    pf.fn, pf.env = "<module>", {}
    for st in tree.body:
        if isinstance(st, ast.Assign):
            for t in st.targets:
                if isinstance(t, ast.Name) and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                    pf._literal(t, st.value)  # noqa: SLF001


# ================================================================================ lexical languages

_LOG_LEX: dict[str, re.Pattern[str]] = {
    "js": re.compile(r"\b(?:console\.(?:log|info|warn|error|debug|trace)|(?:logger|log|winston|bunyan|pino)\.(?:log|info|warn|error|debug|trace|fatal))\s*\("),
    "java": re.compile(r"\b(?:System\.(?:out|err)\.print(?:ln|f)?|(?:log|logger|LOG|LOGGER)\.(?:trace|debug|info|warn|error|fatal)|Log\.[diwev])\s*\("),
    "csharp": re.compile(r"\b(?:Console\.Write(?:Line)?|_?logger\.Log\w*|Debug\.Write(?:Line)?|Trace\.Write(?:Line)?)\s*\("),
    "php": re.compile(r"\b(?:error_log|var_dump|print_r|echo|\$?(?:this->)?logger->\w+|Log::\w+)\b\s*\(?"),
    "go": re.compile(r"\b(?:log\.(?:Print\w*|Fatal\w*|Panic\w*)|fmt\.(?:Print\w*|Fprint\w*)|(?:logger|zap|logrus|slog)\.\w+)\s*\("),
    "ruby": re.compile(r"\b(?:puts|p|pp|Rails\.logger\.\w+|logger\.\w+)\b\s*[ (]"),
    "rust": re.compile(r"\b(?:println|eprintln|print|dbg|info|warn|error|debug|trace)!\s*\(|\blog::\w+!\s*\("),
    "swift": re.compile(r"\b(?:print|debugPrint|NSLog|os_log|logger\.\w+)\s*\("),
    "c": re.compile(r"\b(?:printf|fprintf|syslog|NSLog|puts|std::cout|cerr|LOG\w*)\b"),
}
_LANG_FAMILY = {"javascript": "js", "typescript": "js", "java": "java", "kotlin": "java", "scala": "java", "csharp": "csharp", "php": "php",
                "go": "go", "ruby": "ruby", "rust": "rust", "swift": "swift", "c": "c", "c++": "c", "objective-c": "c"}
_RESP_LEX = re.compile(r"\b(?:res(?:ponse)?\.(?:json|send|status\(\d+\)\.(?:json|send)|render)|c\.JSON|ctx\.JSON|JsonResponse|ResponseEntity\.\w+|"
                       r"ok|Ok|Json|render\s+json:|json_response|Response\.json|reply\.send|return\s+Results\.\w+|new\s+JsonResult|\$response->json|"
                       r"response\(\)->json|return\s+response\(|jsonify)\s*\(")
_STORE_LEX = re.compile(r"\b(?:localStorage\.setItem|sessionStorage\.setItem|fs\.(?:writeFile|appendFile)(?:Sync)?|file_put_contents|"
                        r"(?:new\s+)?FileWriter|File\.(?:WriteAll\w*|AppendAll\w*)|os\.WriteFile|ioutil\.WriteFile|NSUserDefaults|"
                        r"UserDefaults\.standard\.set|SharedPreferences|\.putString|document\.cookie\s*=|File\.write)\b")
_DB_LEX = re.compile(r"\b(?:\.(?:create|insert|insertOne|insertMany|save|update|updateOne|upsert|execute|exec|query|Exec|Create|Save|Insert)|"
                     r"INSERT\s+INTO|UPDATE\s+\w+\s+SET)\b", re.I)
_HTTP_LEX = re.compile(r"\b(?:fetch|axios(?:\.\w+)?|got|superagent|request|http\.(?:Get|Post|NewRequest)|HttpClient\.?\w*|WebClient|"
                       r"RestTemplate\.\w+|restTemplate\.\w+|curl_(?:init|setopt)|file_get_contents|Net::HTTP\.\w+|Faraday\.\w+|reqwest::\w+|"
                       r"URLSession\.\w+|OkHttp\w*|Unirest\.\w+)\s*[.(<]")
_MASK_LEX = re.compile(r"\b(?:mask\w*|redact\w*|hash\w*|bcrypt\w*|argon2\w*|scrypt\w*|pbkdf2\w*|sha\d+|md5|encrypt\w*|hmac\w*|digest|"
                       r"obfuscat\w*|tokeni[sz]e\w*|crypt\w*|decrypt\w*|unseal\w*|last4|lastFour|checkpw|compare\w*|verify\w*|sign)\s*\(|\.(?:slice|substring|substr)\(\s*-?\d+|"
                       r"\[-\d+:\]|\.\.\.\s*\d|\.length\b|\.len\(\)", re.I)
_IDENT_LEX = re.compile(r"[A-Za-z_$@][\w$]*")
_PROP_KEY = re.compile(r"""["']?([A-Za-z_][\w]*)["']?\s*:""")
_ASSIGN_LEX = re.compile(r"^\s*(?:(?:const|let|var|val|final|auto|def|my)\s+)?(?:[\w<>\[\],?.*&]+\s+)?[$@]?([A-Za-z_]\w*)\s*(?::=|=|<-)\s*(.+)$")
_LEX_KEYWORDS = frozenset({"if", "else", "for", "while", "return", "new", "this", "self", "true", "false", "null", "nil", "none", "var", "let",
                           "const", "function", "async", "await", "string", "int", "bool", "void", "public", "private", "static", "class"})


def _literal_idents(stmt: str) -> list[str]:
    """Identifier-like tokens of a statement, excluding the text inside string literals except `${x}` / `#{x}` / `$x`."""
    stripped = re.sub(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`(?:[^`\\]|\\.)*`', lambda m: " ".join(
        re.findall(r"(?:\$\{|#\{|\{\{?|\$)\s*([A-Za-z_][\w.]*)", m.group(0))) + " ", stmt)
    return [m.group(0) for m in _IDENT_LEX.finditer(stripped)]


def _analyze_lexical(sf: SourceFile, policy: Policy, endpoints_by_file: dict[str, list[Endpoint]], out: DataResult) -> None:
    fam = _LANG_FAMILY.get(sf.language)
    spec = tl.SPECS.get(sf.language)
    if fam is None or spec is None:
        return
    log_rx = _LOG_LEX[fam]
    lines = sf.text.splitlines()
    env: dict[str, tuple[Category, str, int]] = {}
    fn_name = ""
    comment = re.compile(r"^\s*(//|#|\*|/\*)")
    for lineno, stmt in tl._statements(lines):  # noqa: SLF001
        s = stmt.strip()
        if not s or comment.match(s):
            continue
        if spec.func_start.search(stmt) and not tl.CONTROL.match(stmt):
            parsed = tl._parse_funcdef(stmt, sf.language)  # noqa: SLF001
            env = {}
            fn_name = parsed[0] if parsed else "<anonymous>"
            if parsed:
                for p in parsed[1]:
                    cat = policy.classify(p.lstrip("$"))
                    if cat:
                        env[p] = (cat, p.lstrip("$"), lineno)
        eps = [e for e in endpoints_by_file.get(sf.path, []) if abs(e.line - lineno) < 400 and e.line <= lineno]
        ep = max(eps, key=lambda e: e.line) if eps else None
        m = _ASSIGN_LEX.match(s)
        hits = [(c, i, ln or lineno) for c, i, ln in _lex_hits(s, policy, env, exclude=None)]  # no earlier origin: the sink line
        masked = bool(_MASK_LEX.search(s))
        if m and not masked:
            var = m.group(1)
            rhs_hits = _lex_hits(m.group(2), policy, env, exclude=None)
            if rhs_hits:
                env[var] = (rhs_hits[0][0], rhs_hits[0][1], lineno)
            else:
                cat = policy.classify(var)
                if cat and not re.fullmatch(r"""["'][^"']*["']|\d+|true|false|null|nil|None""", m.group(2).strip().rstrip(";")):
                    env[var] = (cat, var, lineno)
        elif m:
            env.pop(m.group(1), None)
        if not hits:
            continue
        emitted = False

        def emit(rule: str, cat: Category, ident: str, src: int, kind: str, desc: str, target: str = "", host: str = "", via: bool = False,
                 extra: dict[str, str] | None = None) -> None:
            nonlocal emitted
            f = _mk(rule, cat, ident, sf.path, lineno, s, fn_name, confidence="potential",
                    message=f"{cat.label} ('{ident}') {desc} in {fn_name or 'module code'}.",
                    trace=[TraceStep(sf.path, src, "source", f"sensitive identifier '{ident}'"),
                           TraceStep(sf.path, lineno, "sink", desc, s[:160])], extra=extra, sink=kind)
            if any(x.fingerprint == f.fingerprint for x in out.findings):
                return
            out.findings.append(f)
            out.flows.append(Flow(cat.key, cat.label, cat.sensitivity, ident, fn_name, sf.path, src, kind, lineno, target, "finding", (), rule,
                                  f.fingerprint, host))
            emitted = True

        if masked and hits:
            # a protection call sits in the statement: record the movement, raise nothing
            for cat, ident, src in hits[:2]:
                out.flows.append(Flow(cat.key, cat.label, cat.sensitivity, ident, fn_name, sf.path, src, "database" if _DB_LEX.search(s) else "log" if log_rx.search(s) else "response",
                                      lineno, "", "none", ("masked/hashed/encrypted/truncated",), "", ""))
            continue
        distinct: list[tuple[Category, str, int]] = []
        for h in hits:
            if all(h[0].key != d[0].key for d in distinct):
                distinct.append(h)
        for cat, ident, src in distinct[:3]:
            if log_rx.search(s):
                if cat.key in ("payment_card", "identity"):
                    emit("CG-DATA-008", cat, ident, src, "log", "is logged without masking", via=False)
                else:
                    emit("CG-DATA-001", cat, ident, src, "log", "is written to a log call", via=False)
            elif _STORE_LEX.search(s):
                emit("CG-DATA-005", cat, ident, src, "browser_storage" if re.search(r"localStorage|sessionStorage|document\.cookie", s) else "file",
                     "is stored in clear text", via=False)
            elif _HTTP_LEX.search(s):
                hurl = re.search(r"""["'`](https?)://([^"'`/\s?]+)""", s)
                host = hurl.group(2) if hurl else ""
                q = re.search(r"""\?[^"'`]*(?:\$\{|\+|%s|\{)|["'`][^"'`]*\?\w+=["'`]?\s*\+""", s)
                if q:
                    emit("CG-DATA-006", cat, ident, src, "http", "is placed in a URL query string", host=host)
                elif hurl and hurl.group(1) == "http" or re.search(r"rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|verify\s*=\s*false|CURLOPT_SSL_VERIFYPEER\W+(?:false|0)", s, re.I):
                    emit("CG-DATA-007", cat, ident, src, "http", "is sent over cleartext HTTP or with TLS verification disabled", host=host)
                else:
                    out.flows.append(Flow(cat.key, cat.label, cat.sensitivity, ident, fn_name, sf.path, src, "http", lineno, "", "none", (), "", "", host))
            elif ep is not None and _RESP_LEX.search(s):
                if cat.key == "auth_token" and AUTH_ROUTE.search(ep.path):
                    out.flows.append(Flow(cat.key, cat.label, cat.sensitivity, ident, fn_name, sf.path, src, "response", lineno, f"{ep.method} {ep.path}",
                                          "none", ("issued by an authentication endpoint",), "", ""))
                elif cat.key in ("payment_card", "identity"):
                    emit("CG-DATA-008", cat, ident, src, "response", f"is returned by {ep.method} {ep.path} without masking",
                         f"{ep.method} {ep.path}", extra={"endpoint": f"{ep.method} {ep.path}", "endpoint_auth": ep.auth})
                else:
                    emit("CG-DATA-002", cat, ident, src, "response", f"is returned by {ep.method} {ep.path}", f"{ep.method} {ep.path}",
                         extra={"endpoint": f"{ep.method} {ep.path}", "endpoint_auth": ep.auth})
            elif _DB_LEX.search(s):
                if cat.key == "password" and not re.search(r"hash|bcrypt|argon|scrypt|pbkdf|crypt|digest", s, re.I):
                    emit("CG-DATA-004", cat, ident, src, "database", "is persisted without hashing")
                else:
                    out.flows.append(Flow(cat.key, cat.label, cat.sensitivity, ident, fn_name, sf.path, src, "database", lineno, "", "none", (), "", ""))


def _lex_hits(text: str, policy: Policy, env: dict[str, tuple[Category, str, int]], exclude: str | None) -> list[tuple[Category, str, int]]:
    hits: list[tuple[Category, str, int]] = []
    seen: set[str] = set()
    for tok in _literal_idents(text):
        last = tok.split(".")[-1]
        for cand in (tok, last):
            if cand in seen or cand in _LEX_KEYWORDS or cand == exclude:
                continue
            if cand in env:
                seen.add(cand)
                c, origin, ln = env[cand]
                hits.append((c, origin, ln))
                break
            cat = policy.classify(cand)
            if cat is not None and cand == last:
                seen.add(cand)
                hits.append((cat, cand, 0))
                break
    for m in _PROP_KEY.finditer(text):  # object-literal / hash keys: { password: x }
        key = m.group(1)
        cat = policy.classify(key)
        if cat is not None and key not in seen:
            seen.add(key)
            hits.append((cat, key, 0))
    return [(c, i, ln or 0) for c, i, ln in hits]


# ===================================================================================== entry point

def analyze(files: list[SourceFile], endpoints: list[Endpoint], policy: Policy,
            checkpoint: Callable[[], None] = lambda: None) -> DataResult:
    out = DataResult()
    handlers: dict[str, Endpoint] = {}
    by_file: dict[str, list[Endpoint]] = {}
    for e in endpoints:
        by_file.setdefault(e.file, []).append(e)
        name = re.sub(r"\s*\([^)]*\)\s*$", "", e.handler)
        last = re.split(r"@|#|::|\.", name)[-1]
        handlers[f"{e.file}::{last}"] = e
    py = [f for f in files if f.language == "python"]
    for sf in py:  # models first so route handlers can see every declared model
        try:
            _py_models(parse_python(sf.text), policy, out.models)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
    hashers = _hashing_functions(py)
    for sf in files:
        checkpoint()
        if _TEST_PATH.search(sf.path):
            continue  # fixtures and specs hold fake data; flows there are noise
        if sf.language == "python":
            _analyze_python(sf, policy, handlers, out.models, out, hashers)
        elif sf.language in _LANG_FAMILY:
            _analyze_lexical(sf, policy, by_file, out)
        else:
            continue
        out.files_analyzed += 1
    # movement evidence for low-sensitivity data (an email address reaching a database) is noise; findings are kept
    out.flows = [f for f in out.flows if f.risk != "none" or f.sensitivity != "low"]
    # one finding per fingerprint (keep first)
    uniq: dict[str, EngineFinding] = {}
    for f in out.findings:
        uniq.setdefault(f.fingerprint, f)
    out.findings = list(uniq.values())
    return out
