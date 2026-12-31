"""Resolve a call in one file to the summary of a function in another file of the same scan.

Only what the code itself states is followed: a name defined in the same file, or a name bound by
an import that points at a file in the scan. A name defined more than once, a package re-export, a
bare name that merely exists in some other file, and a module outside the scan stay unresolved.
"""

from __future__ import annotations

import re

from app.ruleengine.summary import Summary, local_table

JS_EXTENSIONS = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs")
MAX_BINDINGS = 2000


def _norm(path: str) -> str:
    path = path.replace("\\", "/")
    return path[2:] if path.startswith("./") else path


# --- import bindings --------------------------------------------------------------------------
_PY_FROM = re.compile(
    r"^[ \t]{0,40}from[ \t]{1,20}(\.{0,10}[\w.]{0,200})[ \t]{1,20}import[ \t]{1,20}"
    r"(\([^)]{0,4000}\)|[^\n]{0,2000})",
    re.M,
)
_PY_IMPORT = re.compile(r"^[ \t]{0,40}import[ \t]{1,20}([^\n;#]{1,2000})", re.M)
_PY_ALIAS = re.compile(r"([\w.]+)(?:[ \t]+as[ \t]+(\w+))?")


AMBIGUOUS = "?:?"


def _bind(out: dict[str, str], name: str, value: str) -> None:
    """A name bound twice to different things is ambiguous and is never resolved."""
    if name in out and out[name] != value:
        out[name] = AMBIGUOUS
    else:
        out[name] = value


def _python_imports(text: str) -> dict[str, str]:
    """Import bindings by line pattern: much cheaper than parsing the file, and tolerant of files
    that do not parse."""
    out: dict[str, str] = {}
    for m in _PY_FROM.finditer(text):
        if len(out) >= MAX_BINDINGS:
            break
        module = m.group(1)
        names = re.sub(r"#[^\n]*", "", m.group(2)).replace("(", " ").replace(")", " ")
        for item in names.split(","):
            a = _PY_ALIAS.match(item.strip())
            if a and a.group(1) != "*":
                _bind(out, a.group(2) or a.group(1), f"{module}:{a.group(1)}")
    for m in _PY_IMPORT.finditer(text):
        if len(out) >= MAX_BINDINGS:
            break
        for item in m.group(1).split(","):
            a = _PY_ALIAS.match(item.strip())
            if a:
                _bind(out, a.group(2) or a.group(1), f"{a.group(1)}:")
    return out


_JS_FROM = re.compile(
    r"""import\s{1,40}([^'"()\s][^'"()]{0,1500}?)\s{1,40}from\s{0,40}(['"])([^'"\n]{1,300})\2"""
)
_JS_REQUIRE = re.compile(
    r"""(?:const|let|var)\s{1,40}(\{[^}]{0,1500}\}|[\w$]{1,200})\s{0,40}=\s{0,40}require\(\s{0,40}"""
    r"""(['"])([^'"\n]{1,300})\2\s{0,40}\)(\.[\w$]{1,200})?"""
)
_NAMED = re.compile(r"([\w$]+)\s*(?:(?:as|:)\s*([\w$]+))?")


def _named(block: str, spec: str, out: dict[str, str]) -> None:
    for m in _NAMED.finditer(block.strip("{} \n\t")):
        _bind(out, m.group(2) or m.group(1), f"{spec}:{m.group(1)}")


def _js_imports(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _JS_FROM.finditer(text):
        clause, spec = m.group(1).strip(), m.group(3)
        star = re.search(r"\*\s+as\s+([\w$]+)", clause)
        if star:
            out[star.group(1)] = f"{spec}:"
            clause = clause[: star.start()].strip().rstrip(",")
        brace = re.search(r"\{[^}]*\}", clause)
        if brace:
            _named(brace.group(0), spec, out)
            clause = clause[: brace.start()].strip().rstrip(",")
        if clause and re.fullmatch(r"[\w$]+", clause):
            out[clause] = f"{spec}:default"
    for m in _JS_REQUIRE.finditer(text):
        target, spec, member = m.group(1), m.group(3), m.group(4)
        if target.startswith("{"):
            _named(target.replace(":", " as "), spec, out)
        elif member:
            out[target] = f"{spec}:{member[1:]}"
        else:
            out[target] = f"{spec}:"
    return dict(list(out.items())[:MAX_BINDINGS])


def file_imports(language: str, text: str) -> dict[str, str]:
    """Local name -> `module:name` (`module:` binds the whole module)."""
    if language == "python":
        return _python_imports(text)
    if language in ("javascript", "typescript", "tsx", "jsx"):
        return _js_imports(text)
    return {}


# --- the table --------------------------------------------------------------------------------
class SummaryTable:
    def __init__(self) -> None:
        self._tables: dict[str, dict[str, Summary]] = {}
        self._defined: dict[str, set[str]] = {}
        self._imports: dict[str, dict[str, str]] = {}
        self._cache: dict[tuple[str, str], str | None] = {}

    def add(self, path: str, summaries: list[Summary], imports: dict[str, str]) -> None:
        path = _norm(path)
        self._tables[path] = local_table(summaries)
        self._defined[path] = {s.qual for s in summaries}
        self._imports[path] = dict(imports)
        self._cache.clear()

    def imported_files(self, path: str) -> set[str]:
        """Files of the scan that `path` imports (functions, modules or submodules)."""
        path = _norm(path)
        out: set[str] = set()
        for bound in self._imports.get(path, {}).values():
            if bound == AMBIGUOUS:
                continue
            module, _, name = bound.rpartition(":")
            file = self._locate(path, module)
            if file is not None and file != path:
                out.add(file)
            if name and name != "default" and path.endswith(".py"):
                sub = f"{module}{name}" if module.endswith(".") else f"{module}.{name}"
                subfile = self._locate(path, sub)
                if subfile is not None and subfile != path:
                    out.add(subfile)
        return out

    def items(self, path: str) -> list[Summary]:
        """The unambiguous summaries of one file (what `add` kept)."""
        return list(self._tables.get(_norm(path), {}).values())

    def imports_of(self, path: str) -> dict[str, str]:
        return self._imports.get(_norm(path), {})

    def __len__(self) -> int:
        return sum(len(t) for t in self._tables.values())

    # -- locating files
    def _exists(self, path: str) -> bool:
        return path in self._tables

    def _locate(self, importer: str, module: str) -> str | None:
        key = (importer, module)
        if key not in self._cache:
            py = importer.endswith(".py")
            self._cache[key] = (
                self._locate_python(importer, module) if py else self._locate_js(importer, module)
            )
        return self._cache[key]

    def _locate_python(self, importer: str, module: str) -> str | None:
        level = len(module) - len(module.lstrip("."))
        rest = module[level:].replace(".", "/")
        here = importer.rsplit("/", 1)[0] if "/" in importer else ""
        if level:
            base = here.split("/") if here else []
            if level - 1 > len(base):
                return None
            base = base[: len(base) - (level - 1)]
            bases = ["/".join(base)]
        else:
            bases = ["", here]
        for b in bases:
            prefix = f"{b}/" if b else ""
            for cand in (
                (f"{prefix}{rest}.py", f"{prefix}{rest}/__init__.py")
                if rest
                else (f"{prefix}__init__.py",)
            ):
                if self._exists(cand):
                    return cand
        if not level and "/" in rest:  # src/ layouts: a unique path suffix
            hits = [
                p for p in self._tables
                if p.endswith((f"/{rest}.py", f"/{rest}/__init__.py"))
            ]  # fmt: skip
            if len(hits) == 1:
                return hits[0]
        return None

    def _locate_js(self, importer: str, spec: str) -> str | None:
        if not spec.startswith("."):
            return None
        here = importer.rsplit("/", 1)[0].split("/") if "/" in importer else []
        parts = list(here)
        for seg in spec.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                if not parts:
                    return None
                parts.pop()
            else:
                parts.append(seg)
        base = "/".join(parts)
        cands = [base]
        if base.endswith((".js", ".jsx", ".mjs", ".cjs")):  # TS sources imported as .js
            stem = base.rsplit(".", 1)[0]
            cands += [f"{stem}.ts", f"{stem}.tsx"]
        cands += [f"{base}{e}" for e in JS_EXTENSIONS]
        cands += [f"{base}/index{e}" for e in JS_EXTENSIONS]
        for c in cands:
            if self._exists(c):
                return c
        return None

    # -- resolving
    def _binding(self, path: str, alias: str) -> tuple[str, Summary | str] | None:
        """What an imported name stands for: ("func", Summary) or ("module", file path)."""
        bound = self._imports.get(path, {}).get(alias)
        if bound is None:
            return None
        if bound == AMBIGUOUS:
            return None
        module, _, name = bound.rpartition(":")
        if name == "default":
            return None
        if name == "":
            file = self._locate(path, module)
            return ("module", file) if file else None
        file = self._locate(path, module)
        if file is not None and file != path:
            if name in self._tables[file]:
                return "func", self._tables[file][name]
            if name in self._defined[file]:
                return None  # defined more than once: ambiguous
        if path.endswith(".py"):  # `from pkg import mod` may bind a submodule
            sub = f"{module}{name}" if module.endswith(".") else f"{module}.{name}"
            subfile = self._locate(path, sub)
            if subfile is not None:
                return "module", subfile
        return None

    def resolve(self, path: str, call_name: str, receiver: str) -> Summary | None:
        path = _norm(path)
        if path not in self._tables:
            return None
        if not receiver:
            if call_name in self._defined[path]:
                return self._tables[path].get(call_name)  # a local name shadows any import
            hit = self._binding(path, call_name)
            return hit[1] if hit and hit[0] == "func" else None  # type: ignore[return-value]
        hit = self._binding(path, receiver)
        if hit and hit[0] == "module":
            return self._tables[hit[1]].get(call_name)  # type: ignore[index]
        return None

    def view(self, path: str) -> dict[str, Summary]:
        """Every callable name visible in `path`, as `taint.run(..., summaries=...)` expects."""
        path = _norm(path)
        if path not in self._tables:
            return {}
        out: dict[str, Summary] = {}
        for alias in self._imports[path]:
            hit = self._binding(path, alias)
            if hit is None:
                continue
            if hit[0] == "func":
                out[alias] = hit[1]  # type: ignore[assignment]
            else:
                for qual, s in self._tables[hit[1]].items():  # type: ignore[index]
                    if "." not in qual:
                        out[f"{alias}.{qual}"] = s
        for name in self._defined[path]:  # local names win; a duplicated one hides any import
            out.pop(name, None)
        out.update(self._tables[path])
        return out
