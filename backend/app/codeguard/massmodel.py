"""Model-aware mass assignment: which attributes of the bound model a client can really set.

The taint engines report that request data reaches a model write (`Email email` from `@RequestBody`, `Model::create($request->all())`,
`new Account(req.body)`); they cannot say whether that matters. This module reads the model declarations:

  * Laravel `$fillable` / `$guarded`, Rails `permit(...)` lists and the `users` columns in `db/schema.rb`;
  * Java/Kotlin entity and DTO fields (`@JsonIgnore`, `@JsonProperty(access = READ_ONLY)`, `@JsonIgnoreProperties`);
  * C# model properties (`[JsonIgnore]`, `[BindNever]`);
  * Mongoose and Sequelize schemas.

It does three things. `refine` re-grades an existing mass-assignment finding: severity goes up when the model has a privileged
attribute (role, is_admin, balance, owner, ...) that is not protected, and down to `low` when the model has none or the
whitelist leaves them out. `analyze` adds CG-MASS-001 where the declaration alone shows a privileged attribute that a creating
or updating route accepts: a Rails `permit(:admin)`, a Laravel `$fillable` with `is_admin`, a `@RequestBody` entity with an
unprotected `role`. Names are matched, nothing is executed; a model the module cannot find keeps its original grading."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.codeguard.drf import PRIVILEGED
from app.codeguard.model import EngineFinding, SourceFile, TraceStep

_ADMINISH = re.compile(r"(?i)admin|role|staff|superuser|permission|privilege|scope")


def _snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).replace("-", "_").lower()


def is_privileged(name: str) -> bool:
    return bool(PRIVILEGED.match(_snake(name)))


@dataclass
class _Model:
    name: str
    path: str
    line: int
    fields: dict[str, int] = field(default_factory=dict)  # attribute -> line
    protected: set[str] = field(default_factory=set)  # cannot be set from a request
    whitelist: set[str] | None = None  # when set, only these can be written (Laravel $fillable, attr_accessible)
    blacklist_all_open: bool = False  # `$guarded = []`
    language: str = ""

    def writable(self) -> dict[str, int]:
        out = {}
        for f, ln in self.fields.items():
            if f in self.protected:
                continue
            if self.whitelist is not None and f not in self.whitelist:
                continue
            out[f] = ln
        return out

    def privileged_writable(self) -> list[tuple[str, int]]:
        return [(f, ln) for f, ln in self.writable().items() if is_privileged(f)]


# --------------------------------------------------------------------------------------------------------------------
# model extraction


def _list_items(text: str) -> list[str]:
    return re.findall(r"""['"]([\w$.-]+)['"]""", text) or re.findall(r":(\w+)", text)


def _php_models(sf: SourceFile) -> list[_Model]:
    out = []
    for m in re.finditer(r"\bclass\s+(\w+)\s+extends\s+(?:Model|Authenticatable|Pivot|[A-Z]\w*Model)\b", sf.text):
        end = sf.text.find("\nclass ", m.end())
        body = sf.text[m.end(): end if end > 0 else len(sf.text)]
        line = sf.text[:m.start()].count("\n") + 1
        mod = _Model(m.group(1), sf.path, line, language="php")
        fm = re.search(r"\$fillable\s*=\s*\[([^\]]*)\]", body, re.S)
        gm = re.search(r"\$guarded\s*=\s*\[([^\]]*)\]", body, re.S)
        if fm:
            items = _list_items(fm.group(1))
            mod.whitelist = set(items)
            base = sf.text[:m.end()].count("\n") + body[:fm.start()].count("\n") + 1
            for i in items:
                mod.fields[i] = base + fm.group(1)[:fm.group(1).find(i)].count("\n")
        elif gm is not None:
            items = _list_items(gm.group(1))
            if not items:
                mod.blacklist_all_open = True
            mod.protected |= set(items)
        out.append(mod)
    return out


def _php_columns(files: list[SourceFile]) -> dict[str, dict[str, int]]:
    """table -> {column: line} from Laravel migrations (`$table->boolean('is_admin')`)."""
    cols: dict[str, dict[str, int]] = {}
    for sf in files:
        if sf.language != "php" or "Schema::" not in sf.text:
            continue
        tm = re.search(r"Schema::(?:create|table)\(\s*['\"](\w+)['\"]", sf.text)
        if not tm:
            continue
        for cm in re.finditer(r"\$table->\w+\(\s*['\"](\w+)['\"]", sf.text):
            cols.setdefault(tm.group(1), {})[cm.group(1)] = sf.text[:cm.start()].count("\n") + 1
    return cols


def _rails_columns(files: list[SourceFile]) -> dict[str, dict[str, int]]:
    cols: dict[str, dict[str, int]] = {}
    for sf in files:
        if not sf.path.endswith("schema.rb"):
            continue
        for tm in re.finditer(r'create_table\s+"(\w+)"[^\n]*do[^\n]*\n(.*?)\n\s*end', sf.text, re.S):
            for cm in re.finditer(r't\.\w+\s+"(\w+)"', tm.group(2)):
                cols.setdefault(tm.group(1), {})[cm.group(1)] = sf.text[:tm.start(2) + cm.start()].count("\n") + 1
    return cols


def _java_models(sf: SourceFile) -> list[_Model]:
    out = []
    lines = sf.text.splitlines()
    for m in re.finditer(r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:public\s+)?(?:final\s+)?(?:abstract\s+)?(?:class|record)\s+(\w+)", sf.text, re.M):
        start = sf.text[:m.start()].count("\n")
        mod = _Model(m.group(1), sf.path, start + 1, language=sf.language)
        head = "\n".join(lines[max(0, start - 6): start + 1])
        ig = re.search(r"@JsonIgnoreProperties\s*\(\s*(?:value\s*=\s*)?\{?([^)}]*)", head)
        if ig:
            mod.protected |= set(re.findall(r'"(\w+)"', ig.group(1)))
        depth, pending = 0, []
        for k in range(start, min(len(lines), start + 600)):
            ln = lines[k]
            if depth == 1:
                st = ln.strip()
                if st.startswith("@"):
                    pending.append(st)
                fm = re.match(r"(?:@\w+(?:\([^)]*\))?\s+)*(?:private|protected|public)\s+(?:final\s+)?(?:static\s+)?[\w<>\[\],.? ]+?\s+(\w+)\s*(?:=[^;]*)?;", st) \
                    or re.match(r"(?:@\w+(?:\([^)]*\))?\s+)*(?:var|val)\s+(\w+)\s*:", st) \
                    or re.match(r"(?:@\w+(?:\([^)]*\))?\s+)*(?:public\s+)?[\w<>\[\],.?]+\s+(\w+)\s*\{\s*get;", st)
                if fm and "static" not in st.split(fm.group(1))[0]:
                    deco = " ".join(pending) + " " + st
                    if re.search(r"@JsonIgnore\b(?!Properties)|READ_ONLY|@BindNever|\[JsonIgnore\]|\[BindNever\]|@ReadOnlyProperty|@Transient", deco):
                        mod.protected.add(fm.group(1))
                    mod.fields[fm.group(1)] = k + 1
                    pending = []
                elif st and not st.startswith(("@", "//", "*", "/*")):
                    pending = []
            depth += ln.count("{") - ln.count("}")
            if depth <= 0 and k > start and "{" in "".join(lines[start:k + 1]):
                break
        if mod.fields:
            out.append(mod)
    return out


def _js_models(sf: SourceFile) -> list[_Model]:
    out = []
    for m in re.finditer(r"\b(?:mongoose\.)?model\s*\(\s*['\"](\w+)['\"]", sf.text):
        sm = re.search(r"new\s+(?:mongoose\.)?Schema\s*\(\s*\{", sf.text)
        if not sm:
            continue
        mod = _Model(m.group(1), sf.path, sf.text[:m.start()].count("\n") + 1, language="javascript")
        depth, i, key_start = 1, sm.end(), sm.end()
        lines_before = sf.text[:sm.end()].count("\n") + 1
        while i < len(sf.text) and depth:
            ch = sf.text[i]
            if ch in "{[(":
                depth += 1
            elif ch in "}])":
                depth -= 1
            elif depth == 1 and ch == ",":
                key_start = i + 1
            if depth == 1 and ch == ":":
                key = sf.text[key_start:i].strip().strip("'\"")
                if re.fullmatch(r"[A-Za-z_$][\w$]*", key):
                    mod.fields.setdefault(key, lines_before + sf.text[sm.end():i].count("\n"))
            i += 1
        out.append(mod)
    for m in re.finditer(r"\.define\s*\(\s*['\"](\w+)['\"]\s*,\s*\{", sf.text):
        mod = _Model(m.group(1), sf.path, sf.text[:m.start()].count("\n") + 1, language="javascript")
        depth, i = 1, m.end()
        key_start = i
        while i < len(sf.text) and depth:
            ch = sf.text[i]
            if ch in "{[(":
                depth += 1
            elif ch in "}])":
                depth -= 1
            elif depth == 1 and ch == ",":
                key_start = i + 1
            if depth == 1 and ch == ":":
                key = sf.text[key_start:i].strip().strip("'\"")
                if re.fullmatch(r"[A-Za-z_$][\w$]*", key):
                    mod.fields.setdefault(key, sf.text[:i].count("\n") + 1)
            i += 1
        out.append(mod)
    return out


def _collect(files: list[SourceFile]) -> dict[str, _Model]:
    models: dict[str, _Model] = {}
    for sf in files:
        found: list[_Model] = []
        if sf.language == "php":
            found = _php_models(sf)
        elif sf.language in ("java", "kotlin", "csharp"):
            found = _java_models(sf)
        elif sf.language in ("javascript", "typescript"):
            found = _js_models(sf)
        for mod in found:
            models.setdefault(mod.name, mod)
    for table, columns in _rails_columns(files).items():  # Rails models carry no attribute list: the schema is it
        name = (table[:-3] + "y" if table.endswith("ies") else table[:-1] if table.endswith("s") else table)
        name = "".join(p.capitalize() for p in name.split("_"))
        if name not in models:
            first = next(iter(columns.values()), 1)
            models[name] = _Model(name, next((sf.path for sf in files if sf.path.endswith("schema.rb")), "db/schema.rb"), first,
                                  {c: ln for c, ln in columns.items() if c not in ("id", "created_at", "updated_at")}, language="ruby")
    # models that only name their table: attach migration / schema columns so `$guarded = []` can be judged
    cols = {**_rails_columns(files), **_php_columns(files)}
    for mod in models.values():
        if mod.language == "php" and mod.blacklist_all_open and not mod.fields:
            table = _snake(mod.name) + "s"
            for c, ln in cols.get(table, {}).items():
                mod.fields[c] = ln
    return models


# --------------------------------------------------------------------------------------------------------------------
# refining existing findings


_TYPE_NEAR = r"(?:@RequestBody\s+|\[FromBody\]\s*|@ModelAttribute\s+)?(?:@Valid\s+|@Validated\s+)?(?:final\s+)?([A-Z]\w*)(?:<[^>]*>)?\s+{p}\b"


def _model_name(f: EngineFinding, text: str) -> str:
    code = f.code or ""
    pm = re.search(r"parameter '(\w+)'", f.message)
    if pm and f.path.endswith((".java", ".kt", ".cs")):
        lines = text.splitlines()
        window = "\n".join(lines[max(0, f.line - 40): f.line])
        hits = list(re.finditer(_TYPE_NEAR.format(p=re.escape(pm.group(1))), window))
        if hits:
            return hits[-1].group(1)
    if f.path.endswith((".js", ".ts")):
        jm = re.search(r"\bnew\s+([A-Z]\w*)\s*\(|\b([A-Z]\w*)\.(?:create|insertMany|insertOne|update\w*|findByIdAndUpdate|findOneAndUpdate|"
                       r"bulkCreate|upsert|build|save)\s*\(", code)
        if jm:
            return jm.group(1) or jm.group(2)
    if f.path.endswith(".rb"):
        rm = re.search(r"\bparams\.require\(\s*:(\w+)\s*\)", code) or re.search(r"\b([A-Z]\w*)\.(?:new|create!?|update!?)\s*\(", code)
        if rm:
            return "".join(p.capitalize() for p in rm.group(1).split("_")) if rm.group(1)[0].islower() else rm.group(1)
    if f.path.endswith(".php"):
        pm2 = re.search(r"\b([A-Z]\w*)::(?:create|update\w*|forceCreate|firstOrCreate|updateOrCreate|make|insert)\s*\(|\b([A-Z]\w*)\s*\(\s*\)\s*->\s*fill\s*\(", code)
        if pm2:
            return pm2.group(1) or pm2.group(2)
    return ""


def refine(findings: list[EngineFinding], files: list[SourceFile]) -> list[EngineFinding]:
    """Re-grade lexical mass-assignment findings once the bound model is known."""
    targets = [f for f in findings if f.extra.get("vuln_class") == "mass_assignment" and f.rule_id.endswith("MASS")]
    if not targets:
        return findings
    models = _collect(files)
    text_of = {sf.path: sf.text for sf in files}
    for f in targets:
        name = _model_name(f, text_of.get(f.path, ""))
        mod = models.get(name)
        if mod is None or not mod.fields:
            continue
        priv = mod.privileged_writable()
        f.extra["model"] = mod.name
        if priv:
            names = ", ".join(p for p, _ in priv[:4])
            f.message += f" The bound model {mod.name} ({mod.path}:{mod.line}) accepts privileged attribute(s): {names}."
            f.severity = "high" if any(_ADMINISH.search(p) for p, _ in priv) else (
                f.severity if _RANK.get(f.severity, 0) >= _RANK["medium"] else "medium")
            f.extra["privileged_fields"] = names
        else:
            f.severity = "low"
            f.message += (f" The bound model {mod.name} ({mod.path}:{mod.line}) declares no privileged attribute "
                          f"({', '.join(list(mod.writable())[:5]) or 'no writable attribute'}), so this is an integrity issue at most.")
            f.extra["privileged_fields"] = ""
    return findings


_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# --------------------------------------------------------------------------------------------------------------------
# declaration-level findings


def _finding(mod_name: str, fname: str, path: str, line: int, how: str, route: str = "") -> EngineFinding:
    fix = (f"Remove '{fname}' from the attributes a request may set ({how}) and assign it in server code from the authenticated principal.")
    return EngineFinding(
        rule_id="CG-MASS-001", engine="api_security", title=f"Privileged attribute '{fname}' can be set through request data",
        message=f"{mod_name} lets a client set '{fname}' ({how}).{(' Reached from ' + route + '.') if route else ''}",
        severity="high" if _ADMINISH.search(fname) else "medium", confidence="potential", path=path, line=line, cwe=[915],
        owasp=["A01:2021-Broken Access Control"], category="authorization", code=f"{mod_name}.{fname} is writable ({how})",
        trace=[TraceStep(path, line, "source", f"{mod_name} accepts '{fname}' from the request ({how})")],
        remediation=fix, secure_example=fix,
        impact=f"A client can send '{fname}' and change a privilege, ownership or balance value that only the server should decide.",
        explanation=("Read from the model or parameter declaration; a lead, not proof that a request reaches a write: the controller or "
                     "service may overwrite or ignore the attribute."),
        extra={"model": mod_name, "field": fname, "route": route}, anchor=f"CG-MASS-001|{mod_name}|{fname}")


def analyze(files: list[SourceFile]) -> list[EngineFinding]:
    out: list[EngineFinding] = []
    seen: set[tuple[str, str]] = set()
    # Rails: strong parameters that list a privileged attribute
    for sf in files:
        if sf.language != "ruby" or "permit" not in sf.text:
            continue
        for m in re.finditer(r"\.permit\(([^)]*)\)", sf.text):
            for sym in re.findall(r":(\w+)", m.group(1)):
                if is_privileged(sym) and (sf.path, sym) not in seen:
                    seen.add((sf.path, sym))
                    req = re.search(r"require\(\s*:(\w+)\s*\)\s*$", sf.text[max(0, m.start() - 40): m.start()])
                    out.append(_finding(req.group(1).capitalize() if req else "strong parameters", sym, sf.path,
                                        sf.text[:m.start()].count("\n") + 1, "listed in permit()"))
    models = _collect(files)
    for mod in models.values():
        if mod.language == "php" and mod.whitelist is not None:
            for fname, ln in mod.privileged_writable():
                if (mod.name, fname) not in seen:
                    seen.add((mod.name, fname))
                    out.append(_finding(mod.name, fname, mod.path, ln, "listed in $fillable"))
        elif mod.language == "php" and mod.blacklist_all_open:
            for fname, ln in mod.privileged_writable():
                if (mod.name, fname) not in seen:
                    seen.add((mod.name, fname))
                    out.append(_finding(mod.name, fname, mod.path, ln, "$guarded = [] leaves every column fillable"))
    # Java / Kotlin / C#: an entity or DTO with an unprotected privileged attribute bound from the request body
    for sf in files:
        if sf.language not in ("java", "kotlin", "csharp"):
            continue
        for m in re.finditer(r"(?:@(?:Post|Put|Patch)Mapping|\[Http(?:Post|Put|Patch)\b)[^\n]*\n(?:[^\n]*\n){0,12}?[^\n]*?"
                             r"(?:@RequestBody\s+|\[FromBody\]\s*)(?:@Valid\s+)?([A-Z]\w*)\s+\w+", sf.text):
            bound = models.get(m.group(1))
            if bound is None:
                continue
            line = sf.text[:m.end()].count("\n") + 1
            for fname, _ in bound.privileged_writable():
                if (bound.name, fname) not in seen:
                    seen.add((bound.name, fname))
                    out.append(_finding(bound.name, fname, bound.path, bound.fields[fname], "bound from the request body", f"{sf.path}:{line}"))
    return out
