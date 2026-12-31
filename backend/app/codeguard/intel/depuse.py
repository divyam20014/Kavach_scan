"""Which third-party modules does the scanned code import? (Phase 5: dependency usage.)

An index of top-level import names per file, built without running anything. The classifier in
this package uses it to say whether a vulnerable dependency is imported by the project's own code.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from app.codeguard.model import SourceFile

MAX_SCAN_CHARS = 1024 * 1024


@dataclass(frozen=True)
class Use:
    path: str
    line: int
    module: str
    dev: bool


@dataclass
class ImportIndex:
    by_module: dict[str, list[Use]] = field(default_factory=dict)
    dynamic_files: set[str] = field(default_factory=set)
    #: why this index may miss imports ("" when it should see all of them)
    incomplete: str = ""


@dataclass(frozen=True)
class NameGuess:
    names: tuple[str, ...]
    certain: bool


# Normalised distribution name (lower case, "_" and "." folded to "-") -> import names.
PYTHON_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "scikit-image": ("skimage",),
    "python-dateutil": ("dateutil",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "opencv-contrib-python": ("cv2",),
    "pyjwt": ("jwt",),
    "protobuf": ("google.protobuf",),
    "attrs": ("attr", "attrs"),
    "msgpack-python": ("msgpack",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pycrypto": ("Crypto",),
    "psycopg2-binary": ("psycopg2",),
    "psycopg-binary": ("psycopg",),
    "mysqlclient": ("MySQLdb",),
    "mysql-python": ("MySQLdb",),
    "setuptools": ("setuptools", "pkg_resources"),
    "python-jose": ("jose",),
    "python-multipart": ("multipart", "python_multipart"),
    "python-dotenv": ("dotenv",),
    "python-magic": ("magic",),
    "python-slugify": ("slugify",),
    "python-ldap": ("ldap",),
    "python-memcached": ("memcache",),
    "pyopenssl": ("OpenSSL",),
    "pyserial": ("serial",),
    "pyusb": ("usb",),
    "pymongo": ("pymongo", "bson", "gridfs"),
    "pycurl": ("pycurl",),
    "pynacl": ("nacl",),
    "pyzmq": ("zmq",),
    "pexpect": ("pexpect",),
    "ruamel-yaml": ("ruamel",),
    "markdown": ("markdown",),
    "jinja2": ("jinja2",),
    "markupsafe": ("markupsafe",),
    "websocket-client": ("websocket",),
    "google-cloud-storage": ("google.cloud",),
    "google-cloud-bigquery": ("google.cloud",),
    "google-api-python-client": ("googleapiclient",),
    "google-auth": ("google.auth",),
    "azure-storage-blob": ("azure.storage",),
    "azure-identity": ("azure.identity",),
    "djangorestframework": ("rest_framework",),
    "django-cors-headers": ("corsheaders",),
    "django-filter": ("django_filters",),
    "djangorestframework-simplejwt": ("rest_framework_simplejwt",),
    "flask-cors": ("flask_cors",),
    "flask-sqlalchemy": ("flask_sqlalchemy",),
    "flask-login": ("flask_login",),
    "pytest-asyncio": ("pytest_asyncio",),
    "typing-extensions": ("typing_extensions",),
    "sqlalchemy": ("sqlalchemy",),
    "twisted": ("twisted",),
    "tensorflow-cpu": ("tensorflow",),
    "tensorflow-gpu": ("tensorflow",),
    "faiss-cpu": ("faiss",),
    "pytorch": ("torch",),
    "grpcio": ("grpc",),
    "grpcio-tools": ("grpc_tools",),
    "lxml": ("lxml",),
    "pyasn1": ("pyasn1",),
    "ldap3": ("ldap3",),
    "gitpython": ("git",),
    "pyscaffold": ("pyscaffold",),
    "zope-interface": ("zope.interface",),
}

_DEV_DIRS = {"tests", "test", "spec", "__tests__", "scripts"}
_DEV_FILE = re.compile(r"(\.test\.|\.spec\.)|(^|/)conftest\.py$")
_NODE_BUILTINS = frozenset(
    "assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel "
    "dns domain events fs http http2 https inspector module net os path perf_hooks process punycode "
    "querystring readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm "
    "wasi worker_threads zlib".split()
)  # fmt: skip


def _is_dev(path: str) -> bool:
    parts = path.split("/")
    return any(p in _DEV_DIRS for p in parts[:-1]) or bool(_DEV_FILE.search(path))


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def import_names(ecosystem: str, package: str) -> NameGuess | None:
    """The import names a package is used under, and whether that is certain."""
    eco = ecosystem.lower()
    if eco in ("pypi", "python"):
        hit = PYTHON_ALIASES.get(_norm(package))
        if hit:
            return NameGuess(hit, True)
        return NameGuess((re.sub(r"[-.]+", "_", package),), False)
    if eco in ("npm", "node", "javascript"):
        return NameGuess((package,), True)
    return None


def _py_top(name: str) -> str:
    return name.split(".", 1)[0]


def _py_walk(tree: ast.AST) -> tuple[list[tuple[int, str]], bool]:
    found: list[tuple[int, str]] = []
    dynamic = False
    for node in ast.walk(tree):  # not NodeVisitor: a deep expression must not hit the recursion limit
        if isinstance(node, ast.Import):
            found.extend((node.lineno, _py_top(a.name)) for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                found.append((node.lineno, _py_top(node.module)))
        elif isinstance(node, ast.Call):
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
            if name in ("__import__", "import_module"):
                arg = node.args[0] if node.args else None
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value:
                    found.append((node.lineno, _py_top(arg.value)))
                else:
                    dynamic = True
    found.sort()
    return found, dynamic


_PY_LINE = re.compile(r"^\s*(?:from|import)\s+([A-Za-z_][\w.]*)", re.M)


def _python_regex(text: str) -> tuple[list[tuple[int, str]], bool]:
    out = [
        (text.count("\n", 0, m.start(1)) + 1, _py_top(m.group(1))) for m in _PY_LINE.finditer(text)
    ]
    return out, bool(re.search(r"(?:__import__|import_module)\s*\(\s*[^'\")\s]", text))


def _python_uses(text: str) -> tuple[list[tuple[int, str]], bool]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return _python_regex(text)
    try:
        return _py_walk(tree)
    except (RecursionError, MemoryError):
        return _python_regex(text)


# Strings are tokens too, so a comment marker inside a string (`'/api/*'`) starts no comment.
_TOKEN = re.compile(
    r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\[\s\S]|[^`\\])*`"""
)
_FROM = re.compile(r"""\bfrom\s*(['"])([^'"\n]+)\1""")
_BARE = re.compile(r"""(?<![\w.$])import\s*(['"])([^'"\n]+)\1""")
_CALL = re.compile(r"(?<![\w.$])(require|import)\s*\(\s*")
_LITERAL = re.compile(r"""(['"])([^'"\n$`]+)\1\s*[,)]""")


def _blank(m: re.Match[str]) -> str:
    tok = m.group(0)
    return re.sub(r"[^\n]", " ", tok) if tok.startswith(("//", "/*")) else tok


def _js_top(spec: str) -> str | None:
    if not spec or spec.startswith((".", "/")):
        return None
    if spec.startswith("node:"):
        return None
    parts = spec.split("/")
    top = "/".join(parts[:2]) if spec.startswith("@") and len(parts) > 1 else parts[0]
    if top in _NODE_BUILTINS:
        return None
    return top


def _js_uses(text: str) -> tuple[list[tuple[int, str]], bool]:
    text = _TOKEN.sub(_blank, text)
    out: list[tuple[int, str]] = []
    dynamic = False

    def add(pos: int, spec: str) -> None:
        top = _js_top(spec)
        if top:
            out.append((text.count("\n", 0, pos) + 1, top))

    for m in _FROM.finditer(text):
        add(m.start(), m.group(2))
    for m in _BARE.finditer(text):
        add(m.start(), m.group(2))
    for m in _CALL.finditer(text):
        lit = _LITERAL.match(text, m.end())
        if lit:
            add(m.start(), lit.group(2))
        else:
            dynamic = True
    out.sort()
    return out, dynamic


def index_imports(files: list[SourceFile]) -> ImportIndex:
    idx = ImportIndex()
    for f in files:
        if f.language == "python":
            scan = _python_uses
        elif f.language in ("javascript", "typescript"):
            scan = _js_uses
        else:
            continue
        text = f.text
        if len(text) > MAX_SCAN_CHARS:
            idx.incomplete = idx.incomplete or "a very large file was only partly read"
            text = text[:MAX_SCAN_CHARS]
            text = text[: text.rfind("\n") + 1] or text
        found, dynamic = scan(text)
        dev = _is_dev(f.path)
        for line, module in found:
            idx.by_module.setdefault(module, []).append(Use(f.path, line, module, dev))
        if dynamic:
            idx.dynamic_files.add(f.path)
    return idx


# --- classification ---------------------------------------------------------------------------

LOCKFILES = frozenset(
    "package-lock.json yarn.lock pnpm-lock.yaml npm-shrinkwrap.json poetry.lock pipfile.lock "
    "go.sum cargo.lock gemfile.lock composer.lock packages.lock.json gradle.lockfile "
    "pdm.lock uv.lock conda-lock.yml".split()
)  # fmt: skip
SUPPORTED = {"pypi": "pypi", "python": "pypi", "npm": "npm", "node": "npm", "javascript": "npm"}
STATES = ("imported", "not_imported_in_scope", "transitive", "dev_only", "unknown")


@dataclass(frozen=True)
class DepUse:
    state: str
    evidence: tuple[Use, ...]
    reason: str


def _base(path: str) -> str:
    return path.rsplit("/", 1)[-1].lower()


_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _req_names(text: str) -> set[str]:
    out: set[str] = set()
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "-")):
            continue
        m = _REQ_NAME.match(s)
        if m:
            out.add(_norm(m.group(1)))
    return out


def _pep508_name(spec: object) -> str | None:
    m = _REQ_NAME.match(spec) if isinstance(spec, str) else None
    return _norm(m.group(1)) if m else None


def _parse_manifest(path: str, text: str) -> tuple[str, dict[str, bool]] | None:
    """(ecosystem, {normalised name: declared only for development}) or None if it is not a manifest."""
    import json
    import tomllib

    base = _base(path)
    if base == "package.json":
        doc = json.loads(text)
        out: dict[str, bool] = {}
        if not isinstance(doc, dict):
            raise ValueError("package.json is not an object")
        for key, dev in (("dependencies", False), ("optionalDependencies", False),
                         ("peerDependencies", False), ("devDependencies", True)):  # fmt: skip
            block = doc.get(key)
            for name in block if isinstance(block, dict) else ():
                out[name] = out.get(name, True) and dev
        return "npm", out
    if re.fullmatch(r"[\w.-]*requirements[\w.-]*\.(txt|in)", base):
        dev = bool(re.search(r"dev|test|lint|ci", base))
        return "pypi", {n: dev for n in _req_names(text)}
    if base == "pyproject.toml":
        doc = tomllib.loads(text)
        out = {}

        def put(name: str | None, dev: bool) -> None:
            if name:
                out[name] = out.get(name, True) and dev

        proj = doc.get("project", {})
        for spec in proj.get("dependencies", []):
            put(_pep508_name(spec), False)
        for group, specs in proj.get("optional-dependencies", {}).items():
            for spec in specs:
                put(_pep508_name(spec), bool(re.search(r"dev|test|lint|doc", group)))
        for specs in doc.get("dependency-groups", {}).values():
            for spec in specs:
                put(_pep508_name(spec) if isinstance(spec, str) else None, True)
        poetry = doc.get("tool", {}).get("poetry", {})
        for name in poetry.get("dependencies", {}):
            put(_norm(name), False)
        for name in poetry.get("dev-dependencies", {}):
            put(_norm(name), True)
        for gname, grp in poetry.get("group", {}).items():
            for name in grp.get("dependencies", {}):
                put(_norm(name), gname != "main")
        return "pypi", out
    if base == "pipfile":
        doc = tomllib.loads(text)
        out = {_norm(n): False for n in doc.get("packages", {})}
        for n in doc.get("dev-packages", {}):
            out.setdefault(_norm(n), True)
        return "pypi", out
    return None


def _declared(manifest_text: dict[str, str]) -> tuple[dict[str, dict[str, dict[str, bool]]], bool]:
    """{ecosystem: {manifest path: {name: dev}}}, and whether any manifest failed to parse."""
    out: dict[str, dict[str, dict[str, bool]]] = {}
    broken = False
    for path, text in manifest_text.items():
        try:
            parsed = _parse_manifest(path, text)
        except Exception:  # noqa: BLE001 - hostile manifests must not abort a scan
            broken = True
            continue
        if parsed:
            out.setdefault(parsed[0], {})[path] = parsed[1]
    return out, broken


def _key(eco: str, name: str) -> str:
    return name if eco == "npm" else _norm(name)


def classify(
    package: str,
    ecosystem: str,
    source_file: str,
    index: ImportIndex,
    manifest_text: dict[str, str],
    *,
    _declared_cache: tuple[dict[str, dict[str, dict[str, bool]]], bool] | None = None,
) -> DepUse:
    eco = SUPPORTED.get(ecosystem.lower())
    if source_file.lower().endswith((".js", ".ts", ".mjs", ".cjs")):
        return DepUse("unknown", (), "a bundled copy of the library, not a declared dependency")
    if eco is None:
        return DepUse("unknown", (), f"import analysis is not available for {ecosystem}")
    declared, broken = _declared_cache or _declared(manifest_text)
    key = _key(eco, package)
    decl = [(p, m[key]) for p, m in declared.get(eco, {}).items() if key in m]
    lock_only = _base(source_file) in LOCKFILES and not decl
    if lock_only and broken:
        return DepUse("unknown", (), "a manifest could not be parsed")
    declared_dev = bool(decl) and all(dev for _, dev in decl)
    if not decl and not lock_only and not _parse_manifest_kind(_base(source_file)):
        return DepUse("unknown", (), "the declaring file is not a known manifest")
    guess = import_names(eco, package)
    assert guess is not None
    wanted = {n.split(".", 1)[0].lower() for n in guess.names}
    uses = [u for m, us in index.by_module.items() if m.lower() in wanted for u in us]
    live = [u for u in uses if not u.dev]
    if live:
        return DepUse("imported", tuple(live[:3]), "imported by non-test code")
    if lock_only:
        return DepUse(
            "transitive", (), "found only in a lockfile, not declared by any manifest in the scan"
        )
    if declared_dev:
        return DepUse("dev_only", tuple(uses[:3]), "declared as a development dependency only")
    if uses:
        return DepUse("dev_only", tuple(uses[:3]), "imported only from tests or scripts")
    if not guess.certain:
        return DepUse("unknown", (), "the import name is a guess and no import matched")
    if index.dynamic_files:
        return DepUse("unknown", (), "the project imports modules by a computed name")
    if index.incomplete:
        return DepUse("unknown", (), index.incomplete)
    return DepUse("not_imported_in_scope", (), "no import of this package in the scanned source")


def _parse_manifest_kind(base: str) -> bool:
    return base in ("package.json", "pyproject.toml", "pipfile") or bool(
        re.fullmatch(r"[\w.-]*requirements[\w.-]*\.(txt|in)", base)
    )


def annotate(
    findings: list[object],
    files: list[SourceFile],
    manifest_text: dict[str, str] | None = None,
    incomplete: str = "",
) -> dict[str, int]:
    """Set extra["dep_use"], ["dep_use_evidence"] and ["dep_use_reason"] on dependency findings."""
    counts = dict.fromkeys(STATES, 0)
    index = index_imports(files)
    index.incomplete = index.incomplete or incomplete
    texts = manifest_text or {}
    cache = _declared(texts)
    for f in findings:
        extra = getattr(f, "extra", None)
        if getattr(f, "engine", "") != "dependencies" or not isinstance(extra, dict):
            continue
        pkg = extra.get("package")
        if not pkg:
            continue
        code = getattr(f, "code", "") or ""
        source = getattr(f, "path", "")
        if code.endswith("(bundled copy)"):
            res = DepUse("unknown", (), "a bundled copy of the library, not a declared dependency")
        else:
            res = classify(pkg, str(extra.get("ecosystem", "")), source, index, texts,
                           _declared_cache=cache)  # fmt: skip
        extra["dep_use"] = res.state
        extra["dep_use_evidence"] = ", ".join(f"{u.path}:{u.line}" for u in res.evidence)
        extra["dep_use_reason"] = res.reason
        counts[res.state] += 1
    return counts
