"""NestJS request DTOs: which privileged fields a client can set through each route that creates or updates.

A controller method such as `@Put(':id') update(@Body() dto: UpdateUserDto)` accepts every property the DTO class
declares. When that class (or one it extends) declares a privileged property (`isAdmin`, `role`, `balance`, ...) and nothing
removes it from input (`@Exclude()` without `toPlainOnly`, `@IsEmpty()`, `@Equals(...)`), a client can send it. This is the
Nest counterpart of CG-DRF-001; the route's authentication state decides severity. A lead, not proof that the field is
stored: the service may drop it, which this analysis does not follow."""

from __future__ import annotations

import re

from app.codeguard.drf import PRIVILEGED
from app.codeguard.model import Endpoint, EngineFinding, SourceFile, TraceStep

_CLASS = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(\w+)(?:<[^>]*>)?(?:\s+extends\s+(\w+))?[^{]*\{", re.M)
_PROP = re.compile(r"^\s{1,8}(?:public\s+|readonly\s+)*(\w+)\s*[?!]?\s*:\s*[^;=(){}]+(?:=\s*[^;]+)?;?\s*$")
_BODY = re.compile(r"@Body\(\s*(?:['\"`]\w+['\"`])?\s*\)\s*\w+\s*[?]?\s*:\s*([A-Z]\w*)")
_NEUTRAL = re.compile(r"@(?:IsEmpty|Equals|Allow\(\s*\)\s*$)\s*\(|@Exclude\(\s*(?:\{[^}]*toClassOnly[^}]*\}|)\s*\)")
_ACCOUNT_DTO = re.compile(r"(?i)user|account|member|customer|profile|admin|employee|staff|person|tenant|org")
_CHAT_DTO = re.compile(r"(?i)message|chat|prompt|completion|conversation|llm")
_STATE_FLAG = re.compile(r"(?i)^(?:is_?(?:active|verified|approved|moderator))$")
_OPEN = {"none-detected", "public", "unknown", ""}


class _Dto:
    def __init__(self, name: str, base: str, path: str, line: int) -> None:
        self.name, self.base, self.path, self.line = name, base, path, line
        self.fields: dict[str, tuple[int, bool]] = {}  # field -> (line, removed from input)


def _snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _collect(files: list[SourceFile]) -> dict[str, _Dto]:
    out: dict[str, _Dto] = {}
    for sf in files:
        if sf.language not in ("typescript", "javascript") or "class " not in sf.text:
            continue
        lines = sf.text.splitlines()
        for m in _CLASS.finditer(sf.text):
            start = sf.text[:m.start()].count("\n")
            dto = _Dto(m.group(1), m.group(2) or "", sf.path, start + 1)
            depth, pending = 0, []
            for k in range(start, min(len(lines), start + 400)):
                ln = lines[k]
                if k > start or "{" in ln:
                    if depth == 1:
                        st = ln.strip()
                        if st.startswith("@"):
                            pending.append(st)
                        elif (pm := _PROP.match(ln)) and not st.startswith(("constructor", "return")):
                            deco = " ".join(pending)
                            dto.fields[pm.group(1)] = (k + 1, bool(_NEUTRAL.search(deco)))
                            pending = []
                        elif st and not st.startswith(("//", "*", "/*", ")", "}", "]")) and "(" in st:
                            pending = []
                depth += ln.count("{") - ln.count("}")
                if depth <= 0 and k > start:
                    break
            out[dto.name] = dto
    return out


def _effective(dto: _Dto, dtos: dict[str, _Dto]) -> dict[str, tuple[int, bool, str]]:
    seen: set[str] = set()
    fields: dict[str, tuple[int, bool, str]] = {}
    cur: _Dto | None = dto
    while cur is not None and cur.name not in seen:
        seen.add(cur.name)
        for f, (ln, removed) in cur.fields.items():
            fields.setdefault(f, (ln, removed, cur.path))
        cur = dtos.get(cur.base) if cur.base else None
    return fields


def _signature(lines: list[str], verb_idx: int) -> str:
    """The method signature that follows the verb decorator (past any stacked decorators), up to its opening brace."""
    indent = len(lines[verb_idx]) - len(lines[verb_idx].lstrip())
    for k in range(verb_idx + 1, min(len(lines), verb_idx + 80)):
        ln = lines[k]
        if ln.strip() and len(ln) - len(ln.lstrip()) <= indent and not ln.lstrip().startswith(("@", ")", "}", "]", "//", "*", "/*")):
            out = []
            for j in range(k, min(len(lines), k + 20)):
                out.append(lines[j])
                if lines[j].rstrip().endswith("{"):
                    break
            return " ".join(out)
    return ""


def analyze(files: list[SourceFile], routes: list[Endpoint]) -> list[EngineFinding]:
    nest = [r for r in routes if r.framework == "nestjs" and r.method in ("POST", "PUT", "PATCH")]
    if not nest:
        return []
    dtos = _collect(files)
    by_path = {f.path: f.text.splitlines() for f in files}
    out: list[EngineFinding] = []
    seen: set[tuple[str, str]] = set()
    for r in nest:
        lines = by_path.get(r.file)
        if not lines:
            continue
        bm = _BODY.search(_signature(lines, r.line - 1))
        if bm is None or bm.group(1) not in dtos:
            continue
        dto = dtos[bm.group(1)]
        for fname, (ln, removed, fpath) in _effective(dto, dtos).items():
            if removed or not PRIVILEGED.match(_snake(fname)) or (dto.name, fname) in seen:
                continue
            if (_snake(fname) == "role" and _CHAT_DTO.search(dto.name)) or (_STATE_FLAG.match(_snake(fname)) and not _ACCOUNT_DTO.search(dto.name)):
                continue  # a chat message's role, or an active flag on something that is not an account
            seen.add((dto.name, fname))
            out.append(_finding(dto, fname, ln, fpath, r))
    return out


def _finding(dto: _Dto, fname: str, ln: int, fpath: str, rt: Endpoint) -> EngineFinding:
    open_route = rt.auth in _OPEN
    state = "no authentication control that this analysis could see" if open_route else "authentication"
    fix = (f"Remove '{fname}' from {dto.name}, or mark it @Exclude({{ toPlainOnly: false }}) / @IsEmpty() and set it in the "
           "service from the authenticated principal; enable ValidationPipe with whitelist and forbidNonWhitelisted.")
    return EngineFinding(
        rule_id="CG-NEST-001", engine="api_security", title=f"Privileged property '{fname}' is writable through the request DTO",
        message=f"{dto.name} lets a client set '{fname}' on {rt.method} {rt.path}; the route has {state}.",
        severity="high" if open_route else "medium", confidence="potential", path=fpath, line=ln, cwe=[915],
        owasp=["A01:2021-Broken Access Control"], category="authorization", code=f"{fname} declared in {dto.name}",
        trace=[TraceStep(fpath, ln, "source", f"DTO {dto.name} declares '{fname}'"),
               TraceStep(rt.file, rt.line, "sink", f"{rt.method} {rt.path} binds the body to {dto.name}")],
        remediation=fix, secure_example=fix,
        impact=f"A client can send '{fname}' in the request body and change a privilege, ownership or balance value the server should decide.",
        explanation=("Read from the DTO class (and the classes it extends) bound with @Body() on a creating or updating route; the "
                     "property is not excluded from input. A lead: the service may ignore the property."),
        extra={"dto": dto.name, "field": fname, "route": f"{rt.method} {rt.path}", "auth": rt.auth},
        anchor=f"CG-NEST-001|{dto.name}|{fname}")
