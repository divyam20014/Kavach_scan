"""Language registry: file extension to tree-sitter grammar, loaded lazily from bundled wheels.

Grammars come only from the per-language wheels (no network, no runtime download). A grammar that
cannot be loaded disables that language with a reason; nothing else is affected.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from tree_sitter import Language, Parser, Tree

LANGUAGES: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
}


class GrammarUnavailable(Exception):
    """The grammar for a language could not be loaded; the message says why."""


class ParseTimeout(Exception):
    """Parsing one file took longer than its limit."""


def _python() -> Any:
    import tree_sitter_python

    return tree_sitter_python.language()


def _javascript() -> Any:
    import tree_sitter_javascript

    return tree_sitter_javascript.language()


def _typescript() -> Any:
    import tree_sitter_typescript

    return tree_sitter_typescript.language_typescript()


def _tsx() -> Any:
    import tree_sitter_typescript

    return tree_sitter_typescript.language_tsx()


_LOADERS: dict[str, Callable[[], Any]] = {
    "python": _python,
    "javascript": _javascript,
    "typescript": _typescript,
    "tsx": _tsx,
}
_CACHE: dict[str, Language] = {}
_FAILED: dict[str, str] = {}
_LOCK = threading.Lock()


def language_for(path: str) -> str | None:
    dot = path.rfind(".")
    return LANGUAGES.get(path[dot:].lower()) if dot >= 0 else None


def _load(language: str) -> Language:
    with _LOCK:
        if language in _CACHE:
            return _CACHE[language]
        if language in _FAILED:
            raise GrammarUnavailable(_FAILED[language])
        loader = _LOADERS.get(language)
        if loader is None:
            raise GrammarUnavailable(f"no grammar for {language}")
        try:
            lang = Language(loader())
        except (ImportError, OSError, ValueError, TypeError) as exc:
            _FAILED[language] = f"{language} grammar could not be loaded: {exc}"
            raise GrammarUnavailable(_FAILED[language]) from exc
        _CACHE[language] = lang
        return lang


SMALL_SOURCE = 128 * 1024


def parse(language: str, source: bytes, timeout: float | None = None) -> Tree:
    """Parse `source`; syntax errors still give a tree (check `root_node.has_error`).

    With `timeout` (seconds), parsing stops and `ParseTimeout` is raised when it takes longer.
    """
    parser = Parser(_load(language))
    if timeout is None or len(source) <= SMALL_SOURCE:  # too small to need the clock
        return parser.parse(source)
    deadline = time.monotonic() + timeout

    def read(
        offset: int, _point: object
    ) -> bytes:  # a callable source, so the callback is honoured
        return source[offset : offset + 65536]

    def stop(*_state: object) -> bool:
        return time.monotonic() > deadline

    try:
        tree = parser.parse(read, progress_callback=stop)
    except ValueError as exc:  # parsing was halted by the callback
        if time.monotonic() > deadline:
            raise ParseTimeout(f"parsing took longer than {timeout:g} s") from exc
        raise
    if tree is None:
        raise ParseTimeout(f"parsing took longer than {timeout:g} s")
    # A tree parsed from a callable source reads its node text back through that callable, which
    # makes every `node.text` many times slower. The first parse proved the file parses in time;
    # parse it again from the bytes so the tree the analysis walks is fast.
    return parser.parse(source)


def available() -> dict[str, str]:
    """Language name to "" when its grammar loads, otherwise the reason it does not."""
    out: dict[str, str] = {}
    for name in _LOADERS:
        try:
            _load(name)
            out[name] = ""
        except GrammarUnavailable as exc:
            out[name] = str(exc)
    return out
