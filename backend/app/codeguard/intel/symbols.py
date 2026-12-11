"""Function / call / reference extraction shared by the security graph and reachability engine.

Python uses the stdlib AST. Every other supported language uses the same lexical function-start
heuristics as the lexical taint engine (a function extends to the next function start), so the call
graph has the same honest limits: calls are matched by name and edges carry a *strength*:

* ``confirmed``  – bare call to a name defined exactly once, ``self./this.`` call to a method of the
  same class, or a Python call resolved through an import to a function in an analysed file.
* ``potential``  – a call through some other receiver (``obj.name(...)``) or to a name defined more
  than once, or a plain identifier reference to a function (callback, registration).

Nothing here executes repository code.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from app.codeguard import taint_lexical as tl
from app.codeguard.model import SourceFile

MAX_FUNC_LINES = 600
KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "sizeof", "new", "synchronized", "using", "lock",
    "foreach", "else", "do", "typeof", "function", "def", "fn", "fun", "func", "print", "super", "echo",
    "isset", "empty", "array", "list", "defer", "go", "await", "async", "throw", "elif", "except", "with",
    "assert", "lambda", "match", "when", "select", "case", "and", "or", "not", "in", "is", "len", "str",
    "int", "float", "bool", "dict", "set", "tuple", "range", "map", "filter", "min", "max", "sum", "any",
    "all", "open", "type", "isinstance", "getattr", "setattr", "hasattr", "require", "import", "include",
})

# Constructs that make a name-based call graph incomplete. A function that is not reached while one
# of these is present is reported as "unknown", never "unreachable".
DYNAMIC_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("reflection", re.compile(r"\bgetattr\(|\bimportlib\b|\b__import__\(|\bClass\.forName\b|\bgetDeclaredMethod\b|"
                              r"\bReflect\.(?:apply|get|construct)\b|\.invoke\(|\bMethodInfo\b|\bcall_user_func(?:_array)?\(|"
                              r"\bmethod_missing\b|\.send\(\s*:|\bpublic_send\(|\breflect\.(?:ValueOf|TypeOf)\b|\bdlsym\(|"
                              r"\bNSSelectorFromString\b|\bperformSelector\b")),
    ("eval", re.compile(r"\beval\(|\bexec\(|\bnew Function\(|\bFunction\(\s*[\"']|\bassert\(\s*[\"']")),
    ("dependency-injection", re.compile(r"@Autowired|@Inject\b|@Injectable|@Component\b|@Service\b|@Bean\b|\bContainer\.(?:resolve|get)\b|"
                                        r"\bIServiceProvider\b|\bAddScoped<|\bAddTransient<|\bAddSingleton<|\binject\(|\bProvide\(|"
                                        r"\bdependency_injector\b|\bwire\(|\bDepends\(")),
    ("plugin-loading", re.compile(r"\bentry_points\b|\bpkg_resources\b|\bpluggy\b|\bServiceLoader\b|\bLoadLibrary\b|\bdlopen\(|"
                                  r"\brequire\(\s*[A-Za-z_]|\bimport\(\s*[A-Za-z_`]|\bAssembly\.Load")),
    ("event-dispatch", re.compile(r"\.on\(\s*[\"'][\w:.-]+[\"']\s*,|\bsignal\.connect\(|\bEventEmitter\b|\.addEventListener\(|"
                                  r"\.subscribe\(|\bdispatch\(|\bpublish\(")),
)

# Literal text that every alternative of the matching DYNAMIC_MARKERS pattern contains. A file with none of a marker's hints
# cannot match it, so the (slow, whole-file) regex runs only on files that might. Keep in step with DYNAMIC_MARKERS.
MARKER_HINTS: dict[str, tuple[str, ...]] = {
    "reflection": ("getattr(", "importlib", "__import__(", "Class.forName", "getDeclaredMethod", "Reflect.", ".invoke(", "MethodInfo",
                   "call_user_func", "method_missing", ".send(", "public_send(", "reflect.", "dlsym(", "NSSelectorFromString",
                   "performSelector"),
    "eval": ("eval(", "exec(", "Function(", "assert("),
    "dependency-injection": ("@Autowired", "@Inject", "@Component", "@Service", "@Bean", "Container.", "IServiceProvider", "AddScoped<",
                             "AddTransient<", "AddSingleton<", "inject(", "Provide(", "dependency_injector", "wire(", "Depends("),
    "plugin-loading": ("entry_points", "pkg_resources", "pluggy", "ServiceLoader", "LoadLibrary", "dlopen(", "require(", "import(",
                       "Assembly.Load"),
    "event-dispatch": (".on(", "signal.connect(", "EventEmitter", ".addEventListener(", ".subscribe(", "dispatch(", "publish("),
}


@dataclass
class Func:
    fid: str  # "path::qualified.name:line" (unique)
    name: str
    qual: str
    path: str
    language: str
    start: int
    end: int
    cls: str = ""
    params: tuple[str, ...] = ()
    decorators: tuple[str, ...] = ()


@dataclass(frozen=True)
class Call:
    caller: str  # fid or "<module>:path"
    name: str  # callee last segment
    dotted: str
    line: int
    kind: str  # call | ref
    receiver: str  # "" bare | self | other | module alias
    conditional: bool = False


@dataclass
class Symbols:
    funcs: dict[str, Func] = field(default_factory=dict)
    by_name: dict[str, list[str]] = field(default_factory=dict)
    by_file: dict[str, list[str]] = field(default_factory=dict)  # fids sorted by start line
    calls: list[Call] = field(default_factory=list)
    classes: dict[str, list[str]] = field(default_factory=dict)  # path -> class names
    imports: dict[str, dict[str, str]] = field(default_factory=dict)  # path -> alias -> dotted target
    dynamic: dict[str, list[str]] = field(default_factory=dict)  # path -> markers present
    parse_errors: list[str] = field(default_factory=list)

    def add(self, fn: Func) -> None:
        self.funcs[fn.fid] = fn
        self.by_name.setdefault(fn.name, []).append(fn.fid)
        self.by_file.setdefault(fn.path, []).append(fn.fid)

    def enclosing(self, path: str, line: int) -> Func | None:
        best: Func | None = None
        for fid in self.by_file.get(path, []):
            f = self.funcs[fid]
            if f.start <= line <= f.end and (best is None or f.start >= best.start):
                best = f
        return best


def _fid(path: str, qual: str, line: int) -> str:
    return f"{path}::{qual}:{line}"


# ---------------------------------------------------------------------------------------- Python

class _PyVisitor(ast.NodeVisitor):
    def __init__(self, sf: SourceFile, sym: Symbols) -> None:
        self.sf, self.sym = sf, sym
        self.stack: list[str] = []  # caller fids / module marker
        self.cls: list[str] = []
        self.cond = 0
        self.module = f"<module>:{sf.path}"

    def _caller(self) -> str:
        return self.stack[-1] if self.stack else self.module

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.sym.imports.setdefault(self.sf.path, {})[a.asname or a.name.split(".")[0]] = a.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = ("." * node.level) + (node.module or "")
        for a in node.names:
            self.sym.imports.setdefault(self.sf.path, {})[a.asname or a.name] = f"{mod}:{a.name}"

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.sym.classes.setdefault(self.sf.path, []).append(node.name)
        for d in node.decorator_list:
            self.visit(d)
        self.cls.append(node.name)
        for n in node.body:
            self.visit(n)
        self.cls.pop()

    def _func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        cls = self.cls[-1] if self.cls else ""
        qual = f"{cls}.{node.name}" if cls else node.name
        decos = tuple(ast.unparse(d)[:120] for d in node.decorator_list)
        params = tuple(a.arg for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs])
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        first = min([node.lineno, *(d.lineno for d in node.decorator_list)])  # decorators belong to the function
        fn = Func(_fid(self.sf.path, qual, node.lineno), node.name, qual, self.sf.path, "python", first, end, cls, params, decos)
        self.sym.add(fn)
        for d in node.decorator_list:
            self.visit(d)  # decorators execute at definition time (module level)
        self.stack.append(fn.fid)
        saved, self.cond = self.cond, 0
        for n in node.body:
            self.visit(n)
        self.cond = saved
        self.stack.pop()

    visit_FunctionDef = _func
    visit_AsyncFunctionDef = _func

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        test = node.test
        if isinstance(test, ast.Constant) and not test.value:  # `if False:` / `if 0:` never runs
            for n in node.orelse:
                self.visit(n)
            return
        self.cond += 1
        for n in node.body:
            self.visit(n)
        self.cond -= 1
        for n in node.orelse:
            self.visit(n)

    def visit_Call(self, node: ast.Call) -> None:
        f = node.func
        if isinstance(f, ast.Name):
            self.sym.calls.append(Call(self._caller(), f.id, f.id, node.lineno, "call", "", self.cond > 0))
        elif isinstance(f, ast.Attribute):
            recv = ""
            if isinstance(f.value, ast.Name):
                recv = "self" if f.value.id in ("self", "cls") else f.value.id
            else:
                recv = "other"
            self.sym.calls.append(Call(self._caller(), f.attr, ast.unparse(f)[:120], node.lineno, "call", recv, self.cond > 0))
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.sym.calls.append(Call(self._caller(), node.id, node.id, node.lineno, "ref", "", self.cond > 0))

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, ast.Load) and isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
            self.sym.calls.append(Call(self._caller(), node.attr, f"self.{node.attr}", node.lineno, "ref", "self", self.cond > 0))
        self.generic_visit(node)


def _extract_python(sf: SourceFile, sym: Symbols) -> None:
    try:
        tree = ast.parse(sf.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        sym.parse_errors.append(f"{sf.path}: {exc.__class__.__name__}")
        return
    _PyVisitor(sf, sym).visit(tree)


# ---------------------------------------------------------------------------------------- lexical

_CALL = re.compile(r"(?<![\w$@])((?:this|self|cls|super|\$this)\s*(?:\.|->|::)\s*)?(?:([A-Za-z_$][\w$]*)\s*(?:\.|->|::)\s*)?([A-Za-z_$][\w$]*)\s*\(")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_CLASS = re.compile(r"^\s*(?:export\s+)?(?:public\s+|private\s+|protected\s+|internal\s+|abstract\s+|final\s+|static\s+|sealed\s+|open\s+|data\s+)*"
                    r"(?:class|struct|interface|object|trait|impl)\s+(\w+)")
_IMPORT = re.compile(r"^\s*(?:import\b|from\b.*\bimport\b|using\b|use\b|require(?:_once)?\b|include\b|#include\b|const\b.*=\s*require\()")


@dataclass
class _LexDefs:
    lines: list[str]
    defs: list[tuple[str, int, tuple[str, ...]]]


def _extract_lexical_defs(sf: SourceFile, sym: Symbols, anon: tuple[tuple[str, int], ...] = ()) -> _LexDefs | None:
    spec = tl.SPECS.get(sf.language)
    if spec is None:
        return None
    lines = sf.text.splitlines()
    comment = re.compile(r"^\s*(//|#|\*|/\*)")
    stmts = [(ln, st) for ln, st in tl._statements(lines)  # noqa: SLF001 - shared heuristic
             if st.strip() and not comment.match(st.strip()) and spec.func_start.search(st) and not tl.CONTROL.match(st)]
    defs: list[tuple[str, int, tuple[str, ...]]] = []
    for ln, st in stmts:
        parsed = tl._parse_funcdef(st, sf.language)  # noqa: SLF001
        if parsed is None:
            continue
        defs.append((parsed[0], ln, tuple(parsed[1])))
    for label, ln in anon:  # inline route handlers (closures/lambdas) registered on that line
        if not any(d[1] == ln for d in defs):
            defs.append((label, ln, ()))
    defs.sort(key=lambda d: d[1])
    cur_class = ""
    class_at: dict[int, str] = {}
    for i, line in enumerate(lines, 1):
        m = _CLASS.match(line)
        if m:
            cur_class = m.group(1)
            sym.classes.setdefault(sf.path, []).append(cur_class)
        class_at[i] = cur_class
    for k, (name, ln, params) in enumerate(defs):
        end = min(defs[k + 1][1] - 1 if k + 1 < len(defs) else len(lines), ln + MAX_FUNC_LINES)
        cls = class_at.get(ln, "")
        qual = f"{cls}.{name}" if cls else name
        sym.add(Func(_fid(sf.path, qual, ln), name, qual, sf.path, sf.language, ln, max(end, ln), cls, params))
    return _LexDefs(lines, defs)


def _extract_lexical_calls(sf: SourceFile, sym: Symbols, ld: _LexDefs, known: frozenset[str]) -> None:
    lines, defs = ld.lines, ld.defs
    comment = re.compile(r"^\s*(//|#|\*|/\*)")
    def_lines = {d[1]: d[0] for d in defs}
    func_lines: dict[int, str] = {}
    for fid in sym.by_file.get(sf.path, []):
        f = sym.funcs[fid]
        for i in range(f.start, f.end + 1):
            func_lines[i] = fid
    module = f"<module>:{sf.path}"
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s or comment.match(s):
            continue
        if _IMPORT.match(line):
            sym.imports.setdefault(sf.path, {})[f"line{i}"] = s[:200]
            continue
        caller = func_lines.get(i, module)
        is_def = i in def_lines
        for m in _CALL.finditer(line):
            name = m.group(3)
            if name not in known or name in KEYWORDS or (is_def and name == def_lines[i]):
                continue
            self_recv = bool(m.group(1))
            recv = "self" if self_recv else (m.group(2) or "")
            sym.calls.append(Call(caller, name, m.group(0).rstrip("( ").strip(), i, "call", recv if recv else ""))
        for m in _IDENT.finditer(line):
            nxt = line[m.end():].lstrip()[:1]
            if nxt != "(" and m.group(0) in known and m.group(0) not in KEYWORDS and not is_def:
                sym.calls.append(Call(caller, m.group(0), m.group(0), i, "ref", ""))


def build_symbols(files: list[SourceFile], checkpoint: Callable[[], None] = lambda: None,
                  anonymous_routes: dict[str, list[tuple[str, int]]] | None = None) -> Symbols:
    """`anonymous_routes` maps a file path to (label, line) route registrations whose handler is inline."""
    sym = Symbols()
    lex: list[tuple[SourceFile, _LexDefs]] = []
    for sf in files:
        checkpoint()
        if sf.language == "python":
            _extract_python(sf, sym)
        elif sf.language in tl.SPECS:
            ld = _extract_lexical_defs(sf, sym, tuple((anonymous_routes or {}).get(sf.path, ())))
            if ld is not None:
                lex.append((sf, ld))
        found = [name for name, rx in DYNAMIC_MARKERS if any(h in sf.text for h in MARKER_HINTS[name]) and rx.search(sf.text)]
        if found:
            sym.dynamic[sf.path] = found
    known = frozenset(sym.by_name)
    for sf, ld in lex:
        checkpoint()
        _extract_lexical_calls(sf, sym, ld, known)
    sym.calls = [c for c in sym.calls if c.name in known]  # only names that can resolve to an analysed function
    for fids in sym.by_file.values():
        fids.sort(key=lambda f: sym.funcs[f].start)
    return sym


def _call_path(caller: str) -> str:
    return caller.split(":", 1)[1] if caller.startswith("<module>:") else caller.split("::", 1)[0]


def with_anonymous_routes(sym: Symbols, files: list[SourceFile], anonymous_routes: dict[str, list[tuple[str, int]]],
                          checkpoint: Callable[[], None] = lambda: None) -> Symbols:
    """The same result as `build_symbols(files, checkpoint, anonymous_routes)`, re-extracting only the lexical files that gain
    a synthetic inline-handler function. Every other file's functions, calls, classes, imports and dynamic-dispatch markers
    are copied from `sym` in their original order (the synthetic labels can never be called by name, so they cannot change
    another file's calls)."""
    touched = {p for p, labels in anonymous_routes.items() if labels}
    if not touched:
        return sym
    funcs_of: dict[str, list[Func]] = {}
    for fn in sym.funcs.values():
        funcs_of.setdefault(fn.path, []).append(fn)
    calls_of: dict[str, list[Call]] = {}
    for c in sym.calls:
        calls_of.setdefault(_call_path(c.caller), []).append(c)
    # classes and imports are rebuilt in file order so the dicts keep the order a full rebuild gives
    new = Symbols(dynamic=dict(sym.dynamic), parse_errors=list(sym.parse_errors))
    lex: list[tuple[SourceFile, _LexDefs | None]] = []
    for sf in files:
        checkpoint()
        if sf.path in touched and sf.language in tl.SPECS:
            ld = _extract_lexical_defs(sf, new, tuple(anonymous_routes[sf.path]))
            lex.append((sf, ld))
            continue
        for fn in funcs_of.get(sf.path, ()):
            new.add(fn)
        if sf.path in sym.classes:
            new.classes[sf.path] = sym.classes[sf.path]
        if sf.language == "python":
            new.calls.extend(calls_of.get(sf.path, ()))
            if sf.path in sym.imports:
                new.imports[sf.path] = sym.imports[sf.path]
        elif sf.language in tl.SPECS:
            lex.append((sf, None))
    known = frozenset(new.by_name)
    for sf, ld in lex:
        if ld is None:
            new.calls.extend(calls_of.get(sf.path, ()))
            if sf.path in sym.imports:
                new.imports[sf.path] = sym.imports[sf.path]
        else:
            checkpoint()
            _extract_lexical_calls(sf, new, ld, known)
    new.calls = [c for c in new.calls if c.name in known]
    for fids in new.by_file.values():
        fids.sort(key=lambda f: new.funcs[f].start)
    return new
