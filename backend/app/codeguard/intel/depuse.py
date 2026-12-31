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
    "python-multipart": ("multipart",),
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
    "pywin32": ("win32api", "win32con", "pythoncom"),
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


class _PyVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.found: list[tuple[int, str]] = []
        self.dynamic = False

    def visit_Import(self, node: ast.Import) -> None:  # noqa: N802
        for a in node.names:
            self.found.append((node.lineno, _py_top(a.name)))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:  # noqa: N802
        if node.level == 0 and node.module:
            self.found.append((node.lineno, _py_top(node.module)))

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        fn = node.func
        name = (
            fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
        )
        if name in ("__import__", "import_module"):
            arg = node.args[0] if node.args else None
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value:
                self.found.append((node.lineno, _py_top(arg.value)))
            else:
                self.dynamic = True
        self.generic_visit(node)


_PY_LINE = re.compile(r"^\s*(?:from|import)\s+([A-Za-z_][\w.]*)", re.M)


def _python_uses(text: str) -> tuple[list[tuple[int, str]], bool]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        out = [
            (text.count("\n", 0, m.start(1)) + 1, _py_top(m.group(1)))
            for m in _PY_LINE.finditer(text)
        ]
        return out, bool(re.search(r"(?:__import__|import_module)\s*\(\s*[^'\")\s]", text))
    v = _PyVisitor()
    v.visit(tree)
    return v.found, v.dynamic


_BLOCK = re.compile(r"/\*.*?\*/", re.S)
_LINE = re.compile(r"(?<![:\w'\"\\])//[^\n]*")
_FROM = re.compile(r"""\bfrom\s*(['"])([^'"\n]+)\1""")
_BARE = re.compile(r"""(?<![\w.$])import\s*(['"])([^'"\n]+)\1""")
_CALL = re.compile(r"(?<![\w.$])(require|import)\s*\(\s*")
_LITERAL = re.compile(r"""(['"])([^'"\n$`]+)\1\s*[,)]""")


def _blank(m: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", m.group(0))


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
    text = _LINE.sub(_blank, _BLOCK.sub(_blank, text))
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
            text = text[:MAX_SCAN_CHARS]
            text = text[: text.rfind("\n") + 1] or text
        found, dynamic = scan(text)
        dev = _is_dev(f.path)
        for line, module in found:
            idx.by_module.setdefault(module, []).append(Use(f.path, line, module, dev))
        if dynamic:
            idx.dynamic_files.add(f.path)
    return idx
