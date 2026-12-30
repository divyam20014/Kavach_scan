# Advisory Snapshot (roadmap Phase 1, TBD-121 to TBD-124)

> Code: `backend/app/advisory/`, `backend/app/api/advisory.py`, `backend/scripts/advisory_build.py`. Tests: `backend/tests/test_advisory_*.py`.

## 1. What it is

A signed, read-only file of vulnerability advisories (OSV format) that the **operator** builds offline and imports. The product never downloads advisory data and never calls any service. Nothing is bundled with the project. The repository scanner does not consume the snapshot yet (Phase 2); today it is importable, verifiable and queryable (`AdvisoryStore.lookup`).

## 2. Format

A zip archive (one top-level folder is allowed) holding only:

- `manifest.json` — snapshot version, build time, source licenses, per-ecosystem counts, and the sha256 of every shard.
- `manifest.sig`, `manifest.keyid` — Ed25519 signature over the canonical manifest, and the signer's key id.
- `shards/<ecosystem>/<xx>.jsonl` — one advisory per line, sorted, in the shard chosen by hashing the normalised package name (`xx` is two hex digits). Withdrawn advisories are skipped when reading.

Any other file, a link, an absolute or `..` path, or an oversize archive (4 GiB) is rejected.

## 3. Building a snapshot (offline)

1. Download, by hand, the public OSV dump zips for the ecosystems you want (`all.zip` per ecosystem from the OSV project's public bucket). Optionally download the EPSS CSV (FIRST) and the CISA KEV JSON.
2. Create a signing key once and keep the private half safe:
   `poetry run python scripts/advisory_build.py keygen --out mykey` (writes `mykey.private`, `mykey.public`).
3. Build: `poetry run python scripts/advisory_build.py --osv PyPI.zip --osv npm.zip --epss epss.csv --kev kev.json --key mykey.private --version 2026-12-30 --license "CC-BY-4.0 (OSV)" --out ./snap`, then zip the `snap` folder. The builder reads local files only and refuses a non-empty `--out`. It prints how many records were skipped (unreadable, or with no usable version range).

Builds are reproducible: the same inputs and `--built-at` give the same bytes.

## 4. Trusting and importing

Put the publisher's public key (the base64 text from `mykey.public`), one per line, in `<data dir>/advisory/trusted_keys.txt`. With no trusted key, import is refused. Then:

- `POST /api/advisory-snapshot/import` (multipart `file`, 201): verifies the signature, every shard hash, and the archive layout in a staging folder, then swaps it in. Any failure returns 422 and keeps the previous snapshot.
- `GET /api/advisory-snapshot`: installed, version, build time, signer, counts per ecosystem, licenses, age in days, `stale`.
- `DELETE /api/advisory-snapshot` (204).

Imports and removals are written to the audit log (`advisory_snapshot_imported`, `advisory_snapshot_removed`).

## 5. Staleness, unknown versions, licenses

- A snapshot older than 30 days (or with an unreadable build time) is reported `stale`. It is still used; the flag is the warning.
- Versions are compared with each ecosystem's own rules (semver variants, PEP 440, Maven, RubyGems, NuGet, Debian, RPM). A version that cannot be parsed is never guessed: the advisory is not reported as a match and is counted in `AdvisoryStore.last_unknown`, so callers can say "could not tell" rather than "clean".
- The snapshot records the licenses of its sources. The operator is responsible for complying with them (OSV data is mostly CC-BY-4.0 or CC0; EPSS and CISA KEV have their own terms).

## 6. Measured performance

Gate (`pytest -m slow -s tests/test_advisory_perf.py`): 200,000 advisories install in under 300 s and a lookup averages under 50 ms.

Measured 2026-12-30 on a Windows 11 development machine, with synthetic advisories across 8 ecosystems and two hex digits per shard (2,048 shards; the plan's fallback of three digits was not needed):

| Step | Result |
|---|---|
| Build 200,000 advisories and sign | 67 s |
| Archive size (synthetic, highly repetitive) | 4 MB |
| Verify and install | 59 s |
| Lookup, average of 100 | 26 ms (slowest 37 ms) |

A real OSV corpus is larger per advisory than the synthetic one, so expect a bigger archive and a somewhat slower install; re-run the gate with your own data volume if it matters.
