import socket
import sys

import pytest

from app.ruleengine import grammar


def test_python_parses() -> None:
    assert grammar.parse("python", b"x = f(1)\n").root_node.type == "module"


def test_typescript_and_tsx_are_separate_languages() -> None:
    assert grammar.language_for("a.tsx") == "tsx"
    assert grammar.language_for("a.ts") == "typescript"
    assert grammar.language_for("a.mjs") == "javascript"
    assert grammar.language_for("a.rb") is None


def test_syntax_error_still_returns_a_tree() -> None:
    assert grammar.parse("python", b"def (:\n").root_node.has_error


def test_missing_grammar_is_a_warning_not_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> object:
        raise ImportError("no grammar wheel")

    monkeypatch.setitem(grammar._LOADERS, "javascript", boom)
    monkeypatch.setattr(grammar, "_CACHE", {})
    monkeypatch.setattr(grammar, "_FAILED", {})
    with pytest.raises(grammar.GrammarUnavailable):
        grammar.parse("javascript", b"x")
    avail = grammar.available()
    assert avail["javascript"] and avail["python"] == ""


def test_no_network_needed(monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*a: object, **k: object) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    assert grammar.parse("python", b"a=1").root_node.type == "module"
    assert "tree_sitter_language_pack" not in sys.modules
