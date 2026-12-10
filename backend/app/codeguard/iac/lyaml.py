"""Line-aware, safe YAML reader for infrastructure files (Kubernetes manifests, CloudFormation templates).

Mappings become `LDict` (a dict that remembers the line of the mapping and of every key), sequences become `LList`.
Unknown tags (CloudFormation `!Ref`, `!Sub`, `!GetAtt` ...) are kept as `Tagged(tag, value)` so a computed value is
never mistaken for a literal. Nothing is constructed as a Python object (no `!!python` tags); alias expansion is
budgeted so a "billion laughs" document cannot exhaust memory. Never raises: a broken document is reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml

MAX_NODES = 200_000
MAX_DOCS = 200


class LDict(dict[str, Any]):
    line: int = 0

    def __init__(self) -> None:
        super().__init__()
        self.klines: dict[str, int] = {}

    def at(self, key: str) -> int:
        return self.klines.get(key, self.line)


class LList(list[Any]):
    line: int = 0

    def __init__(self) -> None:
        super().__init__()
        self.ilines: list[int] = []


@dataclass(frozen=True)
class Tagged:
    tag: str
    value: Any


def as_dict(v: Any) -> LDict:
    """`v` when it is a mapping, otherwise an empty mapping (keeps callers free of isinstance ladders)."""
    return v if isinstance(v, LDict) else LDict()


class _Budget(Exception):
    pass


def _is_custom(tag: str) -> bool:
    return tag.startswith("!") and not tag.startswith("!!")


class _Builder:
    def __init__(self, loader: yaml.SafeLoader) -> None:
        self.loader = loader
        self.budget = MAX_NODES

    def conv(self, n: yaml.Node, depth: int = 0) -> Any:
        self.budget -= 1
        if self.budget < 0 or depth > 60:
            raise _Budget("document is too large or too deeply nested to analyse")
        if _is_custom(n.tag):
            if isinstance(n, yaml.ScalarNode):
                return Tagged(n.tag, n.value)
            plain = "tag:yaml.org,2002:map" if isinstance(n, yaml.MappingNode) else "tag:yaml.org,2002:seq"
            clone = type(n)(tag=plain, value=n.value, start_mark=n.start_mark, end_mark=n.end_mark)
            return Tagged(n.tag, self.conv(clone, depth + 1))
        if isinstance(n, yaml.MappingNode):
            d = LDict()
            d.line = n.start_mark.line + 1
            for k, v in n.value:
                key = self.conv(k, depth + 1)
                key = key if isinstance(key, str) else str(key)
                value = self.conv(v, depth + 1)
                if key == "<<":  # merge key: fold the merged mapping(s) in; keys already present win
                    for mm in value if isinstance(value, list) else [value]:
                        if isinstance(mm, LDict):
                            for mk, mv in mm.items():
                                if mk not in d:
                                    d[mk] = mv
                                    d.klines[mk] = mm.klines.get(mk, d.line)
                    continue
                d[key] = value
                d.klines[key] = k.start_mark.line + 1
            return d
        if isinstance(n, yaml.SequenceNode):
            lst = LList()
            lst.line = n.start_mark.line + 1
            for item in n.value:
                lst.append(self.conv(item, depth + 1))
                lst.ilines.append(item.start_mark.line + 1)
            return lst
        try:
            return self.loader.construct_object(n, deep=True)
        except yaml.YAMLError:
            return getattr(n, "value", None)


def load_all(text: str) -> tuple[list[Any], str]:
    """(documents, error). Documents parsed before an error are still returned."""
    loader = yaml.SafeLoader(text)
    docs: list[Any] = []
    err = ""
    try:
        while loader.check_node() and len(docs) < MAX_DOCS:
            node = loader.get_node()
            if node is None:
                break
            docs.append(_Builder(loader).conv(node))
    except (yaml.YAMLError, _Budget, RecursionError, ValueError) as exc:
        first = str(exc).splitlines()[0][:160] if str(exc) else ""
        err = f"{exc.__class__.__name__}: {first}"
    finally:
        loader.dispose()
    return docs, err
