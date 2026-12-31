"""Safe repository walk, language/framework/manifest detection and coverage statistics."""

from __future__ import annotations

import fnmatch
import os
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from app.codeguard.model import SourceFile
from app.codeguard.vendored import VendoredLib
from app.codeguard.vendored import detect as detect_vendored

MAX_FILE_BYTES = 2_000_000
MAX_FILES = 30_000
MAX_TOTAL_BYTES = 400_000_000
SKIP_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", ".tox",
    ".mypy_cache", ".pytest_cache", "vendor", "bower_components", ".next", "target", "bin", "obj",
    ".gradle", ".idea", ".vscode", ".claude", ".cursor", ".windsurf", "site-packages", "coverage", ".nuxt", "Pods", "Carthage", ".build", "DerivedData",
})

EXT_LANG = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".cs": "csharp", ".php": "php", ".go": "go", ".rb": "ruby", ".kt": "kotlin", ".rs": "rust",
    ".c": "c", ".h": "c", ".cpp": "c++", ".cc": "c++", ".cxx": "c++", ".hpp": "c++", ".hh": "c++",
    ".swift": "swift", ".scala": "scala", ".sc": "scala",
    ".cshtml": "razor", ".razor": "razor",  # Razor views: pattern rules only, no taint engine
    ".leaf": "leaf",  # Vapor/Leaf views: pattern rules only
}
# Server-side template engines: read by the stored-taint pass (unescaped output of a stored field), no other engine
TEMPLATE_EXT = frozenset({".ejs", ".hbs", ".handlebars", ".pug", ".jade", ".swig", ".njk", ".nunjucks", ".mustache", ".twig"})
_TEMPLATE_DIR = re.compile(r"(?:^|/)(?:views?|templates?)/")
UNSUPPORTED_SOURCE_EXT = {
    ".dart": "dart", ".lua": "lua", ".pl": "perl", ".groovy": "groovy", ".ex": "elixir", ".exs": "elixir",
    ".hs": "haskell", ".clj": "clojure", ".vue": "vue", ".svelte": "svelte", ".astro": "astro",
    ".mts": "typescript-module", ".cts": "typescript-module", ".ipynb": "jupyter",
}
# `.m`/`.mm` are shared with MATLAB/Mathematica, so they count as Objective-C only with its markers.
OBJC_EXT = frozenset({".m", ".mm"})
_OBJC_MARKERS = re.compile(r"@(?:interface|implementation|protocol|end|property|class)\b|^\s*#import\b|\bNS[A-Z]\w+", re.M)
CONFIG_NAMES = {
    "dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
    "nginx.conf", ".env", "web.config", "appsettings.json", "application.properties",
    "application.yml", "application.yaml", "settings.py", "php.ini", ".htaccess", "androidmanifest.xml",
    ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".pgpass", ".dockercfg",
}
CONFIG_EXT = {".yml", ".yaml", ".conf", ".properties", ".env", ".ini", ".tf", ".json", ".toml", ".plist",
              ".pem", ".key", ".crt", ".cer",  # key and certificate files
              ".cfg", ".txt", ".sh", ".bash", ".zsh"}  # plain text a credential is often pasted into, read for secrets
#: read for secrets under a separate, smaller budget so they cannot push source code out of the scan
LOOSE_TEXT_EXT = frozenset({".cfg", ".txt", ".sh", ".bash", ".zsh"})
MANIFESTS = {
    "requirements.txt", "pyproject.toml", "pipfile.lock", "pipfile", "package.json",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pom.xml", "build.gradle",
    "build.gradle.kts", "gradle.lockfile", "packages.config", "composer.json", "composer.lock",
    "poetry.lock", "go.mod",
}

_FRAMEWORK_HINTS: dict[str, list[tuple[str, re.Pattern[str]]]] = {
    "python": [
        ("fastapi", re.compile(r"^\s*(from|import)\s+fastapi\b", re.M)),
        ("flask", re.compile(r"^\s*(from|import)\s+flask\b", re.M)),
        ("django", re.compile(r"^\s*(from|import)\s+django\b", re.M)),
    ],
    "javascript": [
        ("express", re.compile(r"""require\(\s*['"]express['"]\s*\)|from\s+['"]express['"]""")),
    ],
    "typescript": [
        ("nestjs", re.compile(r"""from\s+['"]@nestjs/""")),
        ("express", re.compile(r"""from\s+['"]express['"]|require\(\s*['"]express['"]\s*\)""")),
        ("react", re.compile(r"""from\s+['"]react['"]""")),
    ],
    "java": [
        ("spring", re.compile(r"import\s+org\.springframework\.")),
        ("spring-security", re.compile(r"import\s+org\.springframework\.security\.")),
    ],
    "csharp": [
        ("aspnetcore", re.compile(r"Microsoft\.AspNetCore|\[ApiController\]|ControllerBase")),
        ("entityframework", re.compile(r"Microsoft\.EntityFrameworkCore|DbContext")),
    ],
    "php": [
        ("laravel", re.compile(r"Illuminate\\|Route::(get|post|put|delete|patch)")),
        ("symfony", re.compile(r"Symfony\\|#\[Route\(|@Route\(")),
    ],
}


@dataclass
class Inventory:
    root: str
    files: list[SourceFile] = field(default_factory=list)  # language source files
    config_files: list[SourceFile] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    frameworks: dict[str, list[str]] = field(default_factory=dict)  # language -> frameworks
    language_files: Counter[str] = field(default_factory=Counter)
    language_lines: Counter[str] = field(default_factory=Counter)
    unsupported: Counter[str] = field(default_factory=Counter)
    skipped: list[str] = field(default_factory=list)
    vendored: list[VendoredLib] = field(default_factory=list)  # libraries identified by banner or version constant
    bundled: int = 0  # third-party/minified JavaScript files left out of the analysis
    warnings: list[str] = field(default_factory=list)
    truncated: bool = False

    def coverage(self) -> dict[str, object]:
        total = sum(self.language_files.values())
        return {
            "analyzed_files": total,
            "languages": {
                lang: {
                    "files": n,
                    "lines": self.language_lines[lang],
                    "share_pct": round(100.0 * n / total, 1) if total else 0.0,
                    "frameworks": self.frameworks.get(lang, []),
                }
                for lang, n in sorted(self.language_files.items(), key=lambda kv: -kv[1])
            },
            "config_files": len(self.config_files),
            "manifests": sorted(self.manifests),
            "unsupported_source_files": dict(self.unsupported),
            "skipped": self.skipped[:50],
            "bundled_files_skipped": self.bundled,
            "vendored_libraries": [{"name": v.name, "version": v.version, "path": v.path} for v in self.vendored[:100]],
            "truncated": self.truncated,
        }

    def all_frameworks(self) -> set[str]:
        return {fw for fws in self.frameworks.values() for fw in fws}


_BUNDLE_DIR = re.compile(r"(?i)(?:^|/)(?:static|assets?|public|media|www|js|lib|libs|third[_-]?party|vendors?|plugins?|statics?)/")
_VENDOR_DIR = re.compile(
    r"(?i)(?:^|/)(?:tinymce|ckeditor|jquery[\w.-]*|bootstrap[\w.-]*|codemirror|mathjax|select2|datatables|fullcalendar|leaflet|"
    r"swagger-ui[\w-]*|redoc[\w-]*|drf-yasg|rest_framework[\w-]*|grappelli|admin/js|vendors?|third[_-]?party|bower_components|libs)/")
_STATIC_ROOT = re.compile(r"(?i)(?:^|/)(?:static|statics|assets?|public|media|www)/")
_LIB_BANNER = re.compile(
    r"(?i)\b(?:jquery|tinymce|bootstrap|angular(?:js)?|lodash|underscore|moment|react(?:-dom)?|vue|d3|highcharts|chart\.js|swagger|"
    r"redoc|graphiql|ckeditor|codemirror|backbone|prototype|mootools|require\.js|socket\.io|popper|select2|datatables|"
    r"fullcalendar|leaflet|three\.js|mathjax|handlebars|knockout|ember|polymer|webpack|browserify|core-js|babel)\b")
_LICENSE_WORDS = re.compile(r"(?i)licen[sc]e|copyright|@version|\bv?\d+\.\d+\.\d+")
_WEBPACK = re.compile(r"webpackJsonp|__webpack_require__|webpackChunk|\(function\s*\(\s*modules\s*\)")


# Libraries copied into a native or server-side project (`third_party/miniz`, `extern/lua`, `contrib/`, `3rdparty/`): another
# project's code, reviewed upstream, and the noisiest place for memory-safety and injection findings the project cannot fix.
_VENDORED_TREE = re.compile(r"(?i)(?:^|/)(?:third[_-]?party|3rd[_-]?party|externals?|extern|contrib|vendored|submodules)/")


def looks_vendored_tree(rel: str, language: str) -> bool:
    """Source of another project copied under a third-party directory, for any language the engines read."""
    return bool(language) and language != "play-routes" and _VENDORED_TREE.search(rel) is not None


_DEP_PARENT = frozenset({"lib", "libs", "deps", "dep", "dependencies", "ext", "vendor", "vendors", "contrib"})
_LICENSE_FILE = re.compile(r"(?i)^(?:licen[sc]e|copying|unlicense|notice)(?:[._-]\w+)?$")


def looks_vendored_dir(rel: str, licensed: set[str]) -> bool:
    """A library copied under another name: a directory below `lib/`, `deps/`, `ext/` and the like that carries its own
    LICENSE or COPYING file is another project's tree (`deps/lua/COPYING`, `lib/zlib/LICENSE`), whatever it is called.
    `licensed` holds the directories seen so far that have such a file."""
    parts = rel.split("/")[:-1]
    return any(parts[k - 1].lower() in _DEP_PARENT and "/".join(parts[:k + 1]) in licensed for k in range(1, len(parts)))


def looks_bundled(rel: str, text: str, language: str) -> bool:
    """Third-party JavaScript shipped inside the repository (a minified file, a webpack bundle, a library such as TinyMCE or
    jQuery in a `static/` folder). It is not the project's code, it is the slowest thing to analyse (a megabyte on one line
    defeats every statement-based engine), and a finding in it is not actionable, so it is left out and reported as skipped."""
    if language not in ("javascript", "typescript"):
        return False
    if _STATIC_ROOT.search(rel) and _VENDOR_DIR.search(rel):
        return True  # a known library folder under a static/assets directory
    if len(text) < 20_000:
        return False
    lines = text.splitlines()
    longest = max((len(ln) for ln in lines), default=0)
    if longest > 2_000 or len(text) / max(len(lines), 1) > 200:
        return True  # minified
    head = text[:2_000]
    if _WEBPACK.search(text[:60_000]) and len(text) > 50_000:
        return True
    in_asset_dir = _BUNDLE_DIR.search(rel) is not None
    if len(text) >= 150_000 and in_asset_dir:
        return True  # a file this large in a static/assets/lib folder is a vendored library, not the app's code
    return bool(len(text) >= 30_000 and in_asset_dir and _LIB_BANNER.search(head) and _LICENSE_WORDS.search(head))


def _looks_binary(blob: bytes) -> bool:
    return b"\x00" in blob[:4096]


def build_inventory(root: Path, *, checkpoint: Callable[[], None] = lambda: None,
                    exclude: tuple[str, ...] = ()) -> Inventory:
    inv = Inventory(root=str(root))
    total_bytes = 0
    text_bytes = 0
    seen = 0
    fw_found: dict[str, set[str]] = {}
    root = root.resolve()
    licensed: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        checkpoint()
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
        )
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        if rel_dir != "." and any(_LICENSE_FILE.match(n) for n in filenames):
            licensed.add(rel_dir)
        for name in sorted(filenames):
            full = Path(dirpath, name)
            rel = full.relative_to(root).as_posix()
            if exclude and any(fnmatch.fnmatch(rel, pat) or rel.startswith(pat.rstrip('*/') + '/') for pat in exclude):
                inv.skipped.append(f"{rel}: excluded by scan configuration")
                continue
            if full.is_symlink():
                inv.skipped.append(f"{rel}: symlink not followed")
                continue
            seen += 1
            if seen > MAX_FILES:
                inv.truncated = True
                inv.warnings.append(f"file limit {MAX_FILES} reached; remaining files not analysed")
                inv.frameworks = {k: sorted(v) for k, v in fw_found.items()}
                return inv
            lower = name.lower()
            ext = full.suffix.lower()
            if lower in MANIFESTS:
                inv.manifests.append(rel)
            lang = EXT_LANG.get(ext, "")
            if ext in OBJC_EXT:
                lang = "objective-c"
            if not lang and (ext in TEMPLATE_EXT or (ext in (".html", ".htm") and (_TEMPLATE_DIR.search(rel.lower()) or lower.endswith(".component.html")))):
                lang = "template"  # (an Angular component's template is read for the `@Input()` bindings it holds)
            if lower == ".htaccess":
                lang = "htaccess"  # Apache rewrite rules: read for the API inventory, not a counted language
            if (lower == "routes" and full.parent.name == "conf") or lower.endswith(".routes"):
                lang = "play-routes"  # Play route table: read for the API inventory, not a counted language
            is_config = (
                lower in CONFIG_NAMES
                or lower.startswith(("dockerfile", ".env"))
                or lower.endswith(".dockerfile")
                or (ext in CONFIG_EXT and not lang)
            )
            if not lang and not is_config:
                if ext in UNSUPPORTED_SOURCE_EXT:
                    inv.unsupported[UNSUPPORTED_SOURCE_EXT[ext]] += 1
                continue
            try:
                size = full.stat().st_size
            except OSError as exc:
                inv.skipped.append(f"{rel}: unreadable ({exc.__class__.__name__})")
                continue
            if size > MAX_FILE_BYTES:
                inv.skipped.append(f"{rel}: {size} bytes exceeds {MAX_FILE_BYTES} limit")
                continue
            loose = not lang and ext in LOOSE_TEXT_EXT
            if loose and text_bytes + size > MAX_TOTAL_BYTES // 10:
                inv.skipped.append(f"{rel}: plain-text file budget reached")
                continue
            if not loose and total_bytes + size > MAX_TOTAL_BYTES:
                inv.truncated = True
                inv.warnings.append("total byte budget reached; remaining files not analysed")
                inv.frameworks = {k: sorted(v) for k, v in fw_found.items()}
                return inv
            try:
                blob = full.read_bytes()
            except OSError as exc:
                inv.skipped.append(f"{rel}: unreadable ({exc.__class__.__name__})")
                continue
            utf16 = blob[:2] in (b"\xff\xfe", b"\xfe\xff")
            if not utf16 and _looks_binary(blob):
                inv.skipped.append(f"{rel}: binary content")
                continue
            if loose:
                text_bytes += size
            else:
                total_bytes += size
            text = blob.decode("utf-16" if utf16 else "utf-8", errors="replace")
            bundled = looks_bundled(rel, text, lang) or looks_vendored_tree(rel, lang) or (bool(lang) and looks_vendored_dir(rel, licensed))
            if lang in ("javascript", "typescript") and (bundled or _STATIC_ROOT.search(rel) or _BUNDLE_DIR.search(rel)):
                lib = detect_vendored(rel, text)
                if lib is not None:
                    inv.vendored.append(lib)
            if bundled:
                inv.skipped.append(f"{rel}: bundled or minified third-party code")
                inv.bundled += 1
                if loose:
                    text_bytes -= size
                else:
                    total_bytes -= size
                lang = ""
                if not is_config:
                    continue
            if lang == "objective-c" and not _OBJC_MARKERS.search(text):
                inv.unsupported["non-objective-c " + ext + " file (MATLAB/other)"] += 1
                lang = ""
            if lang in ("play-routes", "htaccess"):
                inv.files.append(SourceFile(rel, lang, text, size))
            elif lang:
                inv.files.append(SourceFile(rel, lang, text, size))
                inv.language_files[lang] += 1
                inv.language_lines[lang] += text.count("\n") + 1
                for fw, pat in _FRAMEWORK_HINTS.get(lang, []):
                    if pat.search(text):
                        fw_found.setdefault(lang, set()).add(fw)
            if is_config:
                inv.config_files.append(SourceFile(rel, "config", text, size))
    inv.frameworks = {k: sorted(v) for k, v in fw_found.items()}
    return inv
