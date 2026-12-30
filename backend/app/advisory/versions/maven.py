"""Maven `ComparableVersion` ordering: alpha < beta < milestone < rc < snapshot < release < sp."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from itertools import zip_longest

_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_RELEASE = str(_QUALIFIERS.index(""))
_DIGITS = "0123456789"
# A real version only: placeholders (`${v}`), ranges (`[1,2)`) and keywords (`LATEST`) are not.
_VALID = re.compile(r"[0-9A-Za-z._+-]*[0-9][0-9A-Za-z._+-]*")


@dataclass
class _Int:
    value: int


@dataclass
class _Str:
    value: str

    @classmethod
    def make(cls, text: str, followed_by_digit: bool) -> _Str:
        if followed_by_digit and len(text) == 1:
            text = _SHORT.get(text, text)
        return cls(_ALIASES.get(text, text))

    def comparable(self) -> str:
        if self.value in _QUALIFIERS:
            return str(_QUALIFIERS.index(self.value))
        return f"{len(_QUALIFIERS)}-{self.value}"


@dataclass
class _List:
    items: list[_Int | _Str | _List] = field(default_factory=list)


_Item = _Int | _Str | _List


def _sign(x: int) -> int:
    return (x > 0) - (x < 0)


def _cmp_text(a: str, b: str) -> int:
    return (a > b) - (a < b)


def _cmp(a: _Item, b: _Item | None) -> int:
    if isinstance(a, _Int):
        if b is None:
            return 0 if a.value == 0 else 1
        if isinstance(b, _Int):
            return _sign(a.value - b.value)
        return 1
    if isinstance(a, _Str):
        if b is None:
            return _cmp_text(a.comparable(), _RELEASE)
        if isinstance(b, _Str):
            return _cmp_text(a.comparable(), b.comparable())
        return -1
    if b is None:
        return _cmp(a.items[0], None) if a.items else 0
    if isinstance(b, _Int):
        return -1
    if isinstance(b, _Str):
        return 1
    for left, right in zip_longest(a.items, b.items):
        if left is None and right is None:
            continue
        result = -_cmp(right, None) if left is None else _cmp(left, right)
        if result:
            return result
    return 0


def _is_null(item: _Item) -> bool:
    if isinstance(item, _Int):
        return item.value == 0
    if isinstance(item, _Str):
        return item.value == ""
    return not item.items


def _normalize(lst: _List) -> None:
    for i in range(len(lst.items) - 1, -1, -1):
        last = lst.items[i]
        if _is_null(last):
            del lst.items[i]
        elif not isinstance(last, _List):
            break


def _item(is_digit: bool, text: str) -> _Int | _Str:
    return _Int(int(text)) if is_digit else _Str.make(text, False)


def _parse(version: str) -> _List:
    if not _VALID.fullmatch(version):
        raise ValueError(f"not a Maven version: {version!r}")
    v = version.lower()
    root = _List()
    current = root
    stack = [root]
    is_digit = False
    start = 0

    def descend() -> _List:
        nested = _List()
        current.items.append(nested)
        stack.append(nested)
        return nested

    for i, c in enumerate(v):
        if c in ".-":
            current.items.append(_Int(0) if i == start else _item(is_digit, v[start:i]))
            start = i + 1
            if c == "-":
                current = descend()
        elif c in _DIGITS:
            if not is_digit and i > start:
                current.items.append(_Str.make(v[start:i], True))
                start = i
                current = descend()
            is_digit = True
        else:
            if is_digit and i > start:
                current.items.append(_item(True, v[start:i]))
                start = i
                current = descend()
            is_digit = False
    if len(v) > start:
        current.items.append(_item(is_digit, v[start:]))
    for lst in reversed(stack):
        _normalize(lst)
    return root


def compare(a: str, b: str) -> int:
    return _cmp(_parse(a), _parse(b))
