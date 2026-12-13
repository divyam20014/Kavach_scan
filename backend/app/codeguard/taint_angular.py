"""Angular component wiring for the lexical taint pass: which `@Input()` properties a parent template feeds.

`<app-child [query]="searchText">` hands the parent's `searchText` to the child's `query` input. When the parent
property holds request data (a route or query parameter, `location.hash`), the child's `this.query` is tainted in every
method of the child. This module only reads text: it finds components, their inputs and the template bindings; the
taint of the parent's properties comes from the lexical pass.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from app.codeguard.model import SourceFile

_COMPONENT = re.compile(r"@Component\s*\(\s*\{")
_SELECTOR = re.compile(r"""\bselector\s*:\s*['"`]([^'"`]+)['"`]""")
_TEMPLATE_URL = re.compile(r"""\btemplateUrl\s*:\s*['"`]([^'"`]+)['"`]""")
_INLINE_TEMPLATE = re.compile(r"""\btemplate\s*:\s*(?:`([^`]*)`|'([^'\n]*)'|"([^"\n]*)")""", re.S)
_CLASS = re.compile(r"\bexport\s+(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")
# `@Input() name: string`, `@Input('alias') set name(v: string)`, `@Input({ required: true }) name!: string`
_INPUT = re.compile(
    r"""@Input\s*\(\s*(?:['"]([\w-]+)['"]|\{[^}]*\})?\s*\)\s*(?:(?:public|protected|private|readonly)\s+)*(?:set\s+)?"""
    r"""([A-Za-z_$][\w$]*)\s*(?:\(\s*\w+\s*(?::\s*([^)]+))?\)|[!?]?\s*(?::\s*([\w<>\[\]|'\" .]+?))?\s*(?:[=;\n]|$))""")
# `query = input<string>()`, `query = input.required<string>({ alias: 'q' })`: a signal, read as `this.query()`
_SIGNAL_INPUT = re.compile(
    r"""(?m)^\s*(?:(?:public|protected|private|readonly)\s+)*([A-Za-z_$][\w$]*)\s*=\s*input(?:\.required)?\s*(?:<([^>\n]*)>)?\s*\(([^)\n]*)\)""")
_ALIAS = re.compile(r"""\balias\s*:\s*['"]([\w-]+)['"]""")
_INPUTS_LIST = re.compile(r"\binputs\s*:\s*\[([^\]]*)\]")
_NON_TEXT_TYPE = re.compile(r"^\s*(?:number|boolean|bigint|Date|\d+|true|false)(?:\s*\|\s*(?:undefined|null))*\s*$")
_ELEMENT = re.compile(r"<([a-z][\w]*-[\w-]*)\b((?:[^<>\"']|\"[^\"]*\"|'[^']*')*)>", re.S)
_BOUND = re.compile(r"""\[(?!\()([\w.-]+)\]\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_INTERPOLATED = re.compile(r"""(?<![\[\(\w-])([\w-]+)\s*=\s*"([^"]*\{\{[^"]*\}\}[^"]*)\"""")
_IDENT = re.compile(r"(?<![\w$.'\"])([A-Za-z_$][\w$]*)")


@dataclass(frozen=True)
class Binding:
    """One `[input]="expr"` on a child element in a parent template."""
    child: str  # selector
    input: str  # the child's binding name (property or alias)
    expr: str
    path: str  # file holding the template
    line: int


@dataclass
class Component:
    path: str
    cls: str
    selector: str
    inputs: dict[str, str] = field(default_factory=dict)  # binding name (alias or property) -> property
    bindings: list[Binding] = field(default_factory=list)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _bindings(path: str, template: str, base_line: int) -> list[Binding]:
    out: list[Binding] = []
    for em in _ELEMENT.finditer(template):
        attrs = em.group(2)
        line = base_line + template.count("\n", 0, em.start())
        for bm in _BOUND.finditer(attrs):
            out.append(Binding(em.group(1), bm.group(1), bm.group(2) if bm.group(2) is not None else bm.group(3), path, line))
        for im in _INTERPOLATED.finditer(attrs):
            expr = " ".join(re.findall(r"\{\{(.*?)\}\}", im.group(2)))
            out.append(Binding(em.group(1), im.group(1), expr, path, line))
    return out


def expr_names(expr: str) -> set[str]:
    """Component properties an Angular template expression reads. Calls are left out: what a method returns is unknown."""
    if "(" in expr:
        return set()
    return set(_IDENT.findall(expr.split("|")[0]))


def components(files: list[SourceFile]) -> list[Component]:
    """Every `@Component` class in a TypeScript file with its inputs and the child bindings in its template."""
    texts = {f.path: f.text for f in files}
    out: list[Component] = []
    for sf in files:
        if sf.language != "typescript" or "@Component" not in sf.text or sf.path.endswith((".spec.ts", ".d.ts")):
            continue
        cm = _COMPONENT.search(sf.text)
        if cm is None:
            continue
        head = sf.text[cm.end():cm.end() + 4000]
        sel = _SELECTOR.search(head)
        cls = _CLASS.search(sf.text, cm.end())
        if cls is None:
            continue
        comp = Component(sf.path, cls.group(1), sel.group(1).strip() if sel else "")
        for im in _INPUT.finditer(sf.text):
            typ = im.group(3) or im.group(4) or ""
            if _NON_TEXT_TYPE.match(typ):
                continue  # a number or boolean cannot carry markup
            comp.inputs[im.group(1) or im.group(2)] = im.group(2)
        for sm in _SIGNAL_INPUT.finditer(sf.text):
            if not _NON_TEXT_TYPE.match(sm.group(2) or ""):
                am = _ALIAS.search(sm.group(3))
                comp.inputs[am.group(1) if am else sm.group(1)] = sm.group(1) + "()"  # read as a call
        lm = _INPUTS_LIST.search(head)
        for entry in re.findall(r"""['"]([^'"]+)['"]""", lm.group(1)) if lm else []:
            prop, _, alias = entry.partition(":")
            comp.inputs[alias.strip() or prop.strip()] = prop.strip()
        um = _TEMPLATE_URL.search(head)
        if um is not None:
            tpath = posixpath.normpath(posixpath.join(posixpath.dirname(sf.path), um.group(1)))
            if tpath in texts:
                comp.bindings = _bindings(tpath, texts[tpath], 1)
        else:
            tm = _INLINE_TEMPLATE.search(head)
            if tm is not None:
                gi = next(i for i in (1, 2, 3) if tm.group(i) is not None)
                comp.bindings = _bindings(sf.path, tm.group(gi), _line_of(sf.text, cm.end() + tm.start(gi)))
        out.append(comp)
    return out


_INJECTABLE = re.compile(r"@Injectable\s*\([^)]*\)\s*export\s+class\s+([A-Za-z_$][\w$]*)")
_CTOR_PARAM = re.compile(r"\b(?:private|public|protected)\s+(?:readonly\s+)?([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)")
_INJECT_FIELD = re.compile(
    r"\b(?:private|public|protected)\s+(?:readonly\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=;]+)?=\s*inject\s*\(\s*([A-Za-z_$][\w$]*)\s*\)")


def injectables(files: list[SourceFile]) -> dict[str, str]:
    """`@Injectable()` class name -> the file that declares it."""
    return {m.group(1): f.path for f in files if f.language == "typescript" and "@Injectable" in f.text
            for m in _INJECTABLE.finditer(f.text)}


def injected(text: str, known: dict[str, str]) -> dict[str, str]:
    """Property name -> service class for the services a class receives through its constructor or `inject()`."""
    out = {m.group(1): m.group(2) for m in _CTOR_PARAM.finditer(text) if m.group(2) in known}
    out.update({m.group(1): m.group(2) for m in _INJECT_FIELD.finditer(text) if m.group(2) in known})
    return out


def setter_property(service_text: str, method: str) -> str | None:
    """The property a service method stores its first argument in (`setQuery(q) { this.query = q }`)."""
    m = re.search(rf"\b{re.escape(method)}\s*\(\s*([A-Za-z_$][\w$]*)[^)]*\)\s*(?::\s*[\w<>\[\]|]+\s*)?\{{\s*this\.([A-Za-z_$][\w$]*)\s*=\s*\1\s*;?",
                  service_text)
    return m.group(2) if m else None
