"""Django REST framework serializer analysis: which fields a client can set or read through each route.

The route reader already gives every `ModelViewSet`/generic view its actions (`POST /users`, `GET /users/{pk}`), but the
behaviour of those actions lives in the serializer (`Meta.fields`, `read_only_fields`, `extra_kwargs`, declared fields) and
the model it names, which no call graph connects to a route because the framework supplies `create`/`update`/`list`. This
module reads those declarations directly:

  * CG-DRF-001: a privileged field (role, is_staff, groups, balance, ...) is writable through a route that creates or updates;
  * CG-DRF-002: a secret field (password, token, ssh key, ...) is returned by a route that reads.

A field is not reported when it is read-only (`read_only_fields`, `extra_kwargs`, `read_only=True`), when the serializer pops or
validates it away (`validated_data.pop("role")`, `validate_role`), or when the view assigns it itself
(`serializer.save(role=...)`). Models imported from Django's auth app carry their well-known fields. The route's
authentication state decides severity; nothing here proves the route is reachable or the field is stored."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from app.codeguard.model import Endpoint, EngineFinding, SourceFile, TraceStep
from app.codeguard.pyparse import parse_python

PRIVILEGED = re.compile(
    r"(?i)^(?:role|roles|user_?role|is_?staff|is_?superuser|is_?admin|admin|is_?moderator|permissions?|user_permissions|groups?|"
    r"is_?verified|is_?approved|is_?active|balance|credits?|account_?balance|owner|owner_?id|tenant(?:_?id)?|scopes?|privileges?)$")
SECRET = re.compile(
    r"(?i)(?:^|_)(?:password|passwd|pwd|secret|token|api_?key|apikey|private_?key|ssh_?key|sshkey|otp|totp|mfa_?secret|"
    r"hash|salt|session_?key|refresh)(?:$|_)|^sshkey$")
_AUTH_MODEL = {"password": "CharField", "is_staff": "BooleanField", "is_superuser": "BooleanField", "is_active": "BooleanField",
               "groups": "ManyToManyField", "user_permissions": "ManyToManyField", "username": "CharField", "email": "EmailField",
               "first_name": "CharField", "last_name": "CharField", "last_login": "DateTimeField", "date_joined": "DateTimeField"}
_USER_BASES = {"AbstractUser", "AbstractBaseUser", "User", "PermissionsMixin"}
_OPEN = {"none-detected", "public", "unknown", ""}


@dataclass
class _Serializer:
    name: str
    path: str
    line: int
    model: str = ""
    fields: list[str] | str = field(default_factory=list)  # names, or "__all__"
    exclude: set[str] = field(default_factory=set)
    read_only: set[str] = field(default_factory=set)
    write_only: set[str] = field(default_factory=set)
    declared: dict[str, tuple[bool, bool]] = field(default_factory=dict)  # name -> (read_only, write_only)
    text: str = ""


def _strs(node: ast.AST | None) -> list[str] | str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, (ast.Tuple, ast.List)):
        return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return None


def _name_set(node: ast.AST) -> set[str]:
    v = _strs(node)
    return {v} if isinstance(v, str) else set(v or [])


def _kw_true(call: ast.Call, name: str) -> bool:
    return any(k.arg == name and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords)


def _base_names(cls: ast.ClassDef) -> list[str]:
    out = []
    for b in cls.bases:
        out.append(b.attr if isinstance(b, ast.Attribute) else b.id if isinstance(b, ast.Name) else "")
    return out


def _collect(files: list[SourceFile]) -> tuple[dict[str, dict[str, str]], dict[str, _Serializer], dict[str, tuple[str, str, str]]]:
    models: dict[str, dict[str, str]] = {}
    sers: dict[str, _Serializer] = {}
    views: dict[str, tuple[str, str, str]] = {}  # view class -> (serializer name, file, class text)
    for sf in files:
        if sf.language != "python" or not re.search(r"serializers|models|class\s+\w+\(", sf.text):
            continue
        try:
            tree = parse_python(sf.text, sf.path)
        except (SyntaxError, ValueError, RecursionError):
            continue
        for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
            bases = _base_names(cls)
            ctext = ast.get_source_segment(sf.text, cls) or ""
            if any(b.endswith("Serializer") for b in bases):
                s = _Serializer(cls.name, sf.path, cls.lineno, text=ctext)
                for st in cls.body:
                    if isinstance(st, ast.ClassDef) and st.name == "Meta":
                        for a in st.body:
                            if not isinstance(a, ast.Assign) or not a.targets or not isinstance(a.targets[0], ast.Name):
                                continue
                            key = a.targets[0].id
                            if key == "model":
                                s.model = a.value.id if isinstance(a.value, ast.Name) else (
                                    a.value.attr if isinstance(a.value, ast.Attribute) else "")
                            elif key == "fields":
                                v = _strs(a.value)
                                s.fields = v if v is not None else []
                            elif key == "exclude":
                                s.exclude = _name_set(a.value)
                            elif key == "read_only_fields":
                                s.read_only = _name_set(a.value)
                            elif key == "write_only_fields":
                                s.write_only = _name_set(a.value)
                            elif key == "extra_kwargs" and isinstance(a.value, ast.Dict):
                                for ek, ev in zip(a.value.keys, a.value.values, strict=False):
                                    if isinstance(ek, ast.Constant) and isinstance(ev, ast.Dict):
                                        opts = {ok.value: ov.value for ok, ov in zip(ev.keys, ev.values, strict=False)
                                                if isinstance(ok, ast.Constant) and isinstance(ov, ast.Constant)}
                                        if opts.get("read_only") is True:
                                            s.read_only.add(str(ek.value))
                                        if opts.get("write_only") is True:
                                            s.write_only.add(str(ek.value))
                    elif isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) \
                            and isinstance(st.value, ast.Call):
                        fn = st.value.func
                        fname = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
                        if fname.endswith(("Field", "Serializer", "Related")):
                            s.declared[st.targets[0].id] = (_kw_true(st.value, "read_only"), _kw_true(st.value, "write_only"))
                sers.setdefault(cls.name, s)
            if any(b.endswith("Model") or b in _USER_BASES for b in bases) or "models.Model" in ctext[:200]:
                fields = {}
                for st in cls.body:
                    if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) \
                            and isinstance(st.value, ast.Call):
                        fn = st.value.func
                        fname = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
                        if fname.endswith("Field") or fname in ("ForeignKey", "OneToOneField", "ManyToManyField"):
                            fields[st.targets[0].id] = fname
                if set(bases) & _USER_BASES:
                    fields = {**_AUTH_MODEL, **fields}
                models[cls.name] = fields
            for st in cls.body:
                if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) \
                        and st.targets[0].id == "serializer_class" and isinstance(st.value, (ast.Name, ast.Attribute)):
                    views[cls.name] = (st.value.id if isinstance(st.value, ast.Name) else st.value.attr, sf.path, ctext)
    for builtin in ("User",):
        models.setdefault(builtin, dict(_AUTH_MODEL))
    return models, sers, views


def _effective(s: _Serializer, models: dict[str, dict[str, str]]) -> dict[str, tuple[bool, bool]]:
    """field name -> (writable, readable)."""
    names: list[str]
    if s.fields == "__all__":
        names = list(models.get(s.model, {}))
    elif isinstance(s.fields, list) and s.fields:
        names = list(s.fields)
    else:
        names = list(models.get(s.model, {})) if s.exclude else []
    names = [n for n in names if n not in s.exclude]
    names += [n for n in s.declared if n not in names]
    out: dict[str, tuple[bool, bool]] = {}
    for n in names:
        decl_ro, decl_wo = s.declared.get(n, (False, False))
        writable = not (decl_ro or n in s.read_only or n in ("id", "pk", "url"))
        readable = not (decl_wo or n in s.write_only)
        out[n] = (writable, readable)
    return out


def analyze(files: list[SourceFile], routes: list[Endpoint]) -> list[EngineFinding]:
    if not any(f.language == "python" and "Serializer" in f.text for f in files):
        return []
    models, sers, views = _collect(files)
    by_cls: dict[str, list[Endpoint]] = {}
    for r in routes:
        cls = r.handler.split(".")[0] if "." in r.handler else ""
        if cls in views:
            by_cls.setdefault(cls, []).append(r)
    out: list[EngineFinding] = []
    seen: set[tuple[str, str, str]] = set()
    for vcls, (sname, _vpath, vtext) in views.items():
        s = sers.get(sname)
        if s is None or vcls not in by_cls:
            continue
        eff = _effective(s, models)
        write_routes = [r for r in by_cls[vcls] if r.method in ("POST", "PUT", "PATCH")]
        read_routes = [r for r in by_cls[vcls] if r.method == "GET"]
        for fname, (writable, readable) in eff.items():
            if writable and write_routes and PRIVILEGED.match(fname) and not _neutralised(fname, s, vtext):
                rt = _worst(write_routes)
                if (s.name, fname, "w") not in seen:
                    seen.add((s.name, fname, "w"))
                    out.append(_finding("CG-DRF-001", s, fname, rt, write_routes, vcls))
            if readable and read_routes and SECRET.search(fname) and fname not in s.write_only:
                rt = _worst(read_routes)
                if (s.name, fname, "r") not in seen:
                    seen.add((s.name, fname, "r"))
                    out.append(_finding("CG-DRF-002", s, fname, rt, read_routes, vcls))
    return out


def _neutralised(fname: str, s: _Serializer, view_text: str) -> bool:
    q = rf"""['"]{re.escape(fname)}['"]"""
    if re.search(rf"\.pop\(\s*{q}", s.text) or re.search(rf"def\s+validate_{re.escape(fname)}\b", s.text):
        return True
    return bool(re.search(rf"\.save\([^)]*\b{re.escape(fname)}\s*=", view_text))


def _worst(routes: list[Endpoint]) -> Endpoint:
    return next((r for r in routes if r.auth in _OPEN), routes[0])


def _finding(rule: str, s: _Serializer, fname: str, rt: Endpoint, routes: list[Endpoint], vcls: str) -> EngineFinding:
    open_route = rt.auth in _OPEN
    sev = "high" if open_route else "medium"
    listed = ", ".join(f"{r.method} {r.path}" for r in routes[:4])
    if rule == "CG-DRF-001":
        title = f"Privileged field '{fname}' is writable through the API"
        msg = (f"{s.name} (used by {vcls}) lets a client set '{fname}' on {listed}; the route has "
               f"{'no authentication control that this analysis could see' if open_route else 'authentication'}.")
        cwe, owasp, cat = [915], ["A01:2021-Broken Access Control"], "authorization"
        impact = (f"A client can send '{fname}' in the request body and change a privilege, ownership or balance value "
                  "that the server should decide.")
        fix = f"Add '{fname}' to read_only_fields (or extra_kwargs read_only) and set it in the view with serializer.save()."
    else:
        title = f"Secret field '{fname}' is returned by the API"
        msg = (f"{s.name} (used by {vcls}) returns '{fname}' on {listed}; the route has "
               f"{'no authentication control that this analysis could see' if open_route else 'authentication'}.")
        cwe, owasp, cat = [200, 522], ["A02:2021-Cryptographic Failures"], "sensitive_data"
        impact = f"'{fname}' is serialised into responses, so any caller who can reach the route reads it."
        fix = f"Remove '{fname}' from fields, or mark it write_only (extra_kwargs = {{'{fname}': {{'write_only': True}}}})."
    return EngineFinding(
        rule_id=rule, engine="api_security", title=title, message=msg, severity=sev, confidence="potential",
        path=s.path, line=s.line, cwe=cwe, owasp=owasp, category=cat, code=f"class {s.name}: Meta.fields includes '{fname}'",
        trace=[TraceStep(s.path, s.line, "source", f"serializer {s.name} declares '{fname}'"),
               TraceStep(rt.file, rt.line, "sink", f"{rt.method} {rt.path} ({vcls}) uses it")],
        remediation=fix, secure_example=fix, impact=impact,
        explanation=("Read from the serializer's Meta (fields, exclude, read_only_fields, extra_kwargs), declared fields and the "
                     "model it names; the field is neither read-only nor handled in the serializer or view. A lead, not proof "
                     "that the field is stored or that the route is reachable."),
        extra={"serializer": s.name, "view": vcls, "field": fname, "route": f"{rt.method} {rt.path}",
               "auth": rt.auth},
        anchor=f"{rule}|{s.name}|{fname}")
