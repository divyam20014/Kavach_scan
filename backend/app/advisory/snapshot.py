"""The on-disk advisory snapshot: sharded JSONL files plus a manifest of their hashes.

    manifest.json                       format, metadata, counts and the sha256 of every shard
    shards/<ecosystem>/<xx>.jsonl       one line per affected package, `xx` from the package name
    manifest.sig, manifest.keyid        Ed25519 signature over the manifest (see `signing`)

A lookup reads one small shard and checks its hash first, so a corrupt or truncated snapshot
is detected instead of silently returning a partial answer. No network, no database.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

from app.advisory.model import (
    Advisory,
    AffectedPackage,
    AffectedRange,
    Event,
    normalize_name,
)

FORMAT_VERSION = 1
MANIFEST = "manifest.json"


class SnapshotError(ValueError):
    """The snapshot is missing, corrupt, tampered with, or not signed by a trusted key."""


@dataclass(frozen=True)
class SnapshotMeta:
    snapshot_version: str
    built_at: str
    sources: tuple[str, ...]
    licenses: tuple[str, ...]


@dataclass(frozen=True)
class Manifest:
    format_version: int
    meta: SnapshotMeta
    counts: dict[str, int]
    shards: dict[str, str]  # relative shard path -> sha256 hex


def shard_path(ecosystem: str, name: str) -> str:
    eco_dir = re.sub(r"[^a-z0-9.]+", "_", ecosystem.lower()).strip("_") or "unknown"
    key = f"{ecosystem.lower()}:{normalize_name(ecosystem, name)}"
    return f"shards/{eco_dir}/{hashlib.sha256(key.encode('utf-8')).hexdigest()[:2]}.jsonl"


def _package_dict(p: AffectedPackage) -> dict[str, Any]:
    return {
        "ecosystem": p.ecosystem,
        "name": p.name,
        "purl": p.purl,
        "ranges": [
            {"type": r.type, "events": [[e.kind, e.value] for e in r.events]} for r in p.ranges
        ],
        "versions": list(p.versions),
    }


def _package_from(d: dict[str, Any]) -> AffectedPackage:
    ranges = tuple(
        AffectedRange(r["type"], tuple(Event(k, v) for k, v in r["events"])) for r in d["ranges"]
    )
    return AffectedPackage(d["ecosystem"], d["name"], d["purl"], ranges, tuple(d["versions"]))


def _record(adv: Advisory, package: AffectedPackage) -> str:
    body = {
        "id": adv.id,
        "aliases": list(adv.aliases),
        "summary": adv.summary,
        "severity": adv.severity,
        "cvss": adv.cvss,
        "cwe": list(adv.cwe),
        "published": adv.published,
        "modified": adv.modified,
        "withdrawn": adv.withdrawn,
        "package": _package_dict(package),
        "references": list(adv.references),
        "source": adv.source,
        "license": adv.license,
        "epss": adv.epss,
        "kev": adv.kev,
    }
    line = {"p": normalize_name(package.ecosystem, package.name), "a": body}
    return json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _advisory_from(body: dict[str, Any]) -> Advisory:
    return Advisory(
        id=body["id"],
        aliases=tuple(body["aliases"]),
        summary=body["summary"],
        severity=body["severity"],
        cvss=body["cvss"],
        cwe=tuple(body["cwe"]),
        published=body["published"],
        modified=body["modified"],
        withdrawn=body["withdrawn"],
        packages=(_package_from(body["package"]),),
        references=tuple(body["references"]),
        source=body["source"],
        license=body["license"],
        epss=body["epss"],
        kev=body["kev"],
    )


class SnapshotWriter:
    """Collect advisories, then write every shard once, sorted, so builds are reproducible."""

    def __init__(self, dest: Path, meta: SnapshotMeta) -> None:
        self._dest = dest
        self._meta = meta
        self._shards: dict[str, set[str]] = {}
        self._ids: set[str] = set()
        self._per_ecosystem: dict[str, int] = {}

    @property
    def advisory_count(self) -> int:
        return len(self._ids)

    def add(self, advisory: Advisory) -> None:
        # build and check every record first so a bad one leaves the writer untouched
        records = [(p, _record(advisory, p)) for p in advisory.packages]
        for _package, line in records:
            line.encode("utf-8")  # a lone surrogate raises UnicodeEncodeError (a ValueError)
        self._ids.add(advisory.id)
        for package, line in records:
            lines = self._shards.setdefault(shard_path(package.ecosystem, package.name), set())
            if line not in lines:
                lines.add(line)
                eco = package.ecosystem.lower()
                self._per_ecosystem[eco] = self._per_ecosystem.get(eco, 0) + 1

    def finish(self) -> Manifest:
        shards: dict[str, str] = {}
        for rel in sorted(self._shards):
            data = ("\n".join(sorted(self._shards[rel])) + "\n").encode("utf-8")
            path = self._dest / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            shards[rel] = hashlib.sha256(data).hexdigest()
        counts = {"advisories": len(self._ids), "records": sum(self._per_ecosystem.values())}
        counts.update({f"ecosystem:{e}": n for e, n in sorted(self._per_ecosystem.items())})
        manifest = Manifest(FORMAT_VERSION, self._meta, counts, shards)
        doc = {
            "format_version": manifest.format_version,
            "meta": {
                "snapshot_version": self._meta.snapshot_version,
                "built_at": self._meta.built_at,
                "sources": list(self._meta.sources),
                "licenses": list(self._meta.licenses),
            },
            "counts": counts,
            "shards": shards,
        }
        self._dest.mkdir(parents=True, exist_ok=True)
        (self._dest / MANIFEST).write_text(
            json.dumps(doc, sort_keys=True, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        return manifest


def _safe_relative(rel: str) -> bool:
    p = PurePosixPath(rel)
    return not p.is_absolute() and ".." not in p.parts and p.parts[:1] == ("shards",)


def read_manifest(root: Path) -> Manifest:
    try:
        doc = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
        meta = doc["meta"]
        manifest = Manifest(
            int(doc["format_version"]),
            SnapshotMeta(
                meta["snapshot_version"],
                meta["built_at"],
                tuple(meta["sources"]),
                tuple(meta["licenses"]),
            ),
            {str(k): int(v) for k, v in doc["counts"].items()},
            {str(k): str(v) for k, v in doc["shards"].items()},
        )
        datetime.fromisoformat(meta["built_at"].replace("Z", "+00:00"))
    except OSError as exc:
        raise SnapshotError(f"cannot read {MANIFEST} in {root}: {exc}") from exc
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SnapshotError(f"{MANIFEST} is not a valid snapshot manifest: {exc}") from exc
    if manifest.format_version != FORMAT_VERSION:
        raise SnapshotError(f"unsupported snapshot format version {manifest.format_version}")
    for rel in manifest.shards:
        if not _safe_relative(rel):
            raise SnapshotError(f"{MANIFEST} lists an unsafe shard path: {rel!r}")
    return manifest


SHARD_CACHE_BYTES = 64 * 1024 * 1024  # raw record text kept per reader (a scan reuses shards)


class SnapshotReader:
    def __init__(self, root: Path) -> None:
        self._root = root
        self.manifest = read_manifest(root)
        # shard -> package name -> raw record lines, least recently used first
        self._cache: OrderedDict[str, dict[str, list[str]]] = OrderedDict()
        self._cache_size: dict[str, int] = {}
        self._cache_lock = threading.Lock()

    def _shard_bytes(self, rel: str) -> bytes:
        try:
            data = (self._root / rel).read_bytes()
        except FileNotFoundError:
            raise SnapshotError(f"shard {rel} is missing") from None
        except OSError as exc:
            raise SnapshotError(f"shard {rel} cannot be read: {exc}") from exc
        if hashlib.sha256(data).hexdigest() != self.manifest.shards[rel]:
            raise SnapshotError(
                f"shard {rel} failed verification (hash does not match the manifest)"
            )
        return data

    def _records(self, rel: str) -> dict[str, list[str]]:
        """The shard's raw records grouped by package, verified and parsed once per reader."""
        with self._cache_lock:
            cached = self._cache.get(rel)
            if cached is not None:
                self._cache.move_to_end(rel)
                return cached
        data = self._shard_bytes(rel)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SnapshotError(f"shard {rel} is not valid UTF-8") from exc
        grouped: dict[str, list[str]] = {}
        for raw in text.split("\n"):  # not splitlines(): U+2028 and U+0085 are legal in JSON
            if not raw:
                continue
            try:
                name = json.loads(raw)["p"]
            except (ValueError, KeyError, TypeError) as exc:
                raise SnapshotError(f"shard {rel} holds an unreadable record") from exc
            grouped.setdefault(name, []).append(raw)
        with self._cache_lock:
            self._cache[rel] = grouped
            self._cache_size[rel] = len(data)
            while (
                sum(self._cache_size[k] for k in self._cache) > SHARD_CACHE_BYTES
                and len(self._cache) > 1
            ):
                oldest, _ = self._cache.popitem(last=False)
                del self._cache_size[oldest]
        return grouped

    def verify_all(self) -> None:
        for rel in sorted(self.manifest.shards):
            self._shard_bytes(rel)

    def lookup(self, ecosystem: str, name: str) -> list[Advisory]:
        rel = shard_path(ecosystem, name)
        if rel not in self.manifest.shards:
            return []
        wanted = normalize_name(ecosystem, name)
        merged: dict[str, Advisory] = {}
        for raw in self._records(rel).get(wanted, ()):
            line = json.loads(raw)
            adv = _advisory_from(line["a"])
            if adv.withdrawn or adv.packages[0].ecosystem.lower() != ecosystem.lower():
                continue
            known = merged.get(adv.id)
            if known is None:
                merged[adv.id] = adv
            elif adv.packages[0] not in known.packages:
                merged[adv.id] = replace(known, packages=(*known.packages, adv.packages[0]))
        return [merged[k] for k in sorted(merged)]
