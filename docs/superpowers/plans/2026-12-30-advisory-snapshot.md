# Phase 1: Offline Advisory Snapshot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Kavach can load a signed, versioned vulnerability-advisory snapshot from a file, look up advisories by ecosystem and package, and decide whether a version is affected, with no network access and no third-party service at any point in the product.

**Architecture:** A new package `backend/app/advisory/` holds the data model, one version comparator per ecosystem, a sharded on-disk snapshot format with an Ed25519-signed manifest, and a lookup store. A separate offline builder script turns locally downloaded OSV dumps plus EPSS and KEV files into a snapshot. The existing `app/cve/` catalog is left untouched; Phase 2 connects the new store to the dependency scanner.

**Tech Stack:** Python 3.12+, stdlib (json, zipfile, hashlib, bisect), `cryptography` (Ed25519; promoted from dev to a runtime dependency), pytest, hypothesis, ruff.

**Spec:** Roadmap Phase 1 as agreed in conversation, with the decision "option 1, offline snapshot": the operator builds the snapshot elsewhere from public data, signs it, and imports the file. Exit gate: the store installs a 200,000-advisory snapshot in under 5 minutes, a single-package lookup takes under 50 ms, and version matching passes at least 500 edge-case vectors.

## Global Constraints

- No network access from anything under `backend/app/advisory/` or from `backend/scripts/advisory_build.py`. The operator downloads dumps themselves; the builder reads local files only.
- Filesystem-only persistence (no database, no SQLite), as in `docs/ARCHITECTURE.md`. The snapshot is sharded JSONL files.
- A version, range or spec that cannot be parsed yields `None` (unknown), never a guess and never a match. This is the rule `app/cve/version.py` already follows.
- A snapshot whose manifest signature is invalid, or that is signed by a key not in the operator's trusted keys, is rejected before anything is installed. Every shard is checked against the manifest hash before it is read.
- Archive extraction rejects `..` segments, absolute paths, symlinks and total size over 4 GiB (zip-slip safe).
- Per-advisory attribution is kept: each record stores `source` and `license`, and the status endpoint lists the licenses present.
- The existing `app/cve/` catalog, its API and its tests must keep passing unchanged.
- Python 3.12+, type-annotated, `ruff check` clean at line length 100. One commit per task; push only when asked.

## Review Focus

- Pre-release and build-metadata versions (`1.0.0-rc.1`, `1.0.0+build5`, `2.0.0.dev1`) order correctly and do not match a range that ends at the final release.
- An OSV range with `introduced: "0"` and no `fixed` means every version from the start is affected, and a `last_affected` event is inclusive while `fixed` is exclusive.
- An advisory listing the same package twice, or listing a package for two ecosystems, returns one match per distinct advisory id per lookup.
- A withdrawn advisory (`withdrawn` set) is never returned by a lookup.
- Package-name spelling variants (`Django`, `django`, `PyYAML` vs `pyyaml`, `typing_extensions` vs `typing-extensions`) find the same shard.
- A truncated snapshot (a shard missing or shortened) fails verification with the shard path in the message and installs nothing.

---

## File Structure

- Create `backend/app/advisory/__init__.py` — package marker.
- Create `backend/app/advisory/model.py` — dataclasses, name normalisation, purl building.
- Create `backend/app/advisory/osv.py` — OSV JSON to `Advisory`.
- Create `backend/app/advisory/versions/` — `semver.py`, `pep440.py`, `maven.py`, `rubygems.py`, `nuget.py`, `debian.py`, `rpm.py`, and `__init__.py` with `compare`, `is_affected`.
- Create `backend/app/advisory/snapshot.py` — shard writer and reader, manifest.
- Create `backend/app/advisory/signing.py` — Ed25519 sign and verify, trusted-key loading.
- Create `backend/app/advisory/enrich.py` — EPSS and KEV file parsers.
- Create `backend/app/advisory/store.py` — install, status, lookup.
- Create `backend/app/api/advisory.py` — import, status, delete routes.
- Create `backend/scripts/advisory_build.py` — offline builder CLI.
- Create `backend/tests/advisory_vectors/*.json` — version test vectors.
- Create `backend/tests/test_advisory_*.py` — one test file per module.
- Create `docs/ADVISORY_SNAPSHOT.md`; modify `backend/pyproject.toml`, `backend/app/main.py`, `backend/tests/test_health.py`, `TBD_DECISIONS.md`.

---

### Task 1: Advisory model and OSV parser

**Files:**
- Create: `backend/app/advisory/__init__.py`, `model.py`, `osv.py`
- Create: `backend/tests/advisory_fixtures/osv_pypi.json`, `osv_npm.json`, `osv_withdrawn.json`, `osv_git_only.json`
- Test: `backend/tests/test_advisory_osv.py`

**Interfaces:**
- Produces (`model.py`):
  - `@dataclass(frozen=True) class Event: kind: Literal["introduced", "fixed", "last_affected", "limit"]; value: str`
  - `@dataclass(frozen=True) class AffectedRange: type: Literal["SEMVER", "ECOSYSTEM"]; events: tuple[Event, ...]`
  - `@dataclass(frozen=True) class AffectedPackage: ecosystem: str; name: str; purl: str; ranges: tuple[AffectedRange, ...]; versions: tuple[str, ...]`
  - `@dataclass(frozen=True) class Advisory: id: str; aliases: tuple[str, ...]; summary: str; severity: str; cvss: str; cwe: tuple[str, ...]; published: str; modified: str; withdrawn: str; packages: tuple[AffectedPackage, ...]; references: tuple[str, ...]; source: str; license: str; epss: float | None = None; kev: bool = False`
  - `normalize_name(ecosystem: str, name: str) -> str` — PyPI: lower-case with runs of `-_.` collapsed to `-`; npm, crates.io, RubyGems, NuGet, Packagist: lower-case; Go and Maven: unchanged.
  - `build_purl(ecosystem: str, name: str) -> str` — e.g. `pkg:pypi/django`, `pkg:npm/%40scope/pkg`, `pkg:maven/group/artifact`, `pkg:golang/github.com/x/y`.
- Produces (`osv.py`): `parse_osv(text: str, source: str = "osv", license: str = "") -> Advisory | None` — `None` for a record with no usable package (for example only `GIT` ranges), raising `AdvisoryParseError(ValueError)` for invalid JSON or a missing `id`.

- [ ] **Step 1: Write failing tests** in `test_advisory_osv.py`:
  - `test_pypi_record_maps_ids_ranges_and_purl`: GHSA fixture gives `aliases` with a `CVE-…`, `packages[0].purl == "pkg:pypi/django"`, events `[("introduced","3.2"),("fixed","3.2.20")]`.
  - `test_severity_cvss_and_cwe_are_extracted` (`database_specific.severity`, `severity[].score`, `database_specific.cwe_ids`).
  - `test_explicit_versions_list_is_kept`.
  - `test_git_only_record_returns_none`.
  - `test_withdrawn_record_keeps_withdrawn_timestamp`.
  - `test_invalid_json_and_missing_id_raise_parse_error`.
  - `test_normalize_name_variants`: `normalize_name("PyPI", "typing_extensions") == "typing-extensions"`, `normalize_name("PyPI", "PyYAML") == "pyyaml"`, `normalize_name("Go", "GitHub.com/X/Y") == "GitHub.com/X/Y"`.
  - `test_scoped_npm_purl`: `build_purl("npm", "@scope/pkg") == "pkg:npm/%40scope/pkg"`.
- [ ] **Step 2: Run** `cd backend && python -I -m pytest tests/test_advisory_osv.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** the dataclasses, `normalize_name`, `build_purl` and `parse_osv`. Tolerate unknown OSV fields; take `license` from the argument, since OSV records do not carry one.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git add backend/app/advisory backend/tests/advisory_fixtures backend/tests/test_advisory_osv.py && git commit -m "Add advisory model and OSV parser"`.

---

### Task 2: Version comparators for the semver and Python families

**Files:**
- Create: `backend/app/advisory/versions/__init__.py`, `semver.py`, `pep440.py`
- Create: `backend/tests/advisory_vectors/semver.json`, `pep440.json` (each at least 120 vectors: `[a, b, expected]` with expected in `-1, 0, 1`, plus an `invalid` list)
- Test: `backend/tests/test_advisory_versions_a.py`

**Interfaces:**
- Consumes: `AffectedRange`, `Event` from Task 1.
- Produces (`versions/__init__.py`):
  - `class VersionError(ValueError)`
  - `compare(ecosystem: str, a: str, b: str) -> int` — `-1/0/1`; raises `VersionError` for an unparseable version or an unsupported ecosystem.
  - `is_affected(ecosystem: str, version: str, ranges: Sequence[AffectedRange], versions: Sequence[str] = ()) -> bool | None` — `True` if the version equals an entry in `versions` or falls in any interval `[introduced, fixed)` / `[introduced, last_affected]` (a `limit` event caps the interval, exclusive); `None` if the version or any bound is unparseable; `False` otherwise. An interval list is built by walking the sorted events: each `introduced` opens one (`"0"` opens at the lowest version), the next `fixed`/`last_affected` closes it.
  - Ecosystem routing table `COMPARATORS: dict[str, Callable[[str, str], int]]`: `npm`, `crates.io`, `Go`, `Packagist`, `Hex`, `Pub` use `semver.compare`; `NuGet` is added in Task 3; `PyPI` uses `pep440.compare`.
- Produces (`semver.py`): `compare(a: str, b: str) -> int` following SemVer 2.0 precedence (pre-release lower than release, numeric identifiers compare numerically, build metadata ignored); a leading `v` is accepted (Go); missing minor or patch is treated as `0` (npm-style `1.2`).
- Produces (`pep440.py`): `compare(a: str, b: str) -> int` for PEP 440: epochs, `.devN` < `aN` < `bN` < `rcN` < final < `.postN`, local versions (`+abc`) ordered after the public version, normalised spellings (`1.0-alpha1`, `1.0.0RC1`).

- [ ] **Step 1: Write failing tests** in `test_advisory_versions_a.py`:
  - `test_semver_vectors` and `test_pep440_vectors`: parametrised from the JSON vector files; includes `("1.0.0-rc.1","1.0.0",-1)`, `("1.0.0+b1","1.0.0",0)`, `("1.0.0-alpha.beta","1.0.0-alpha.1",1)`, `("2.0.0.dev1","2.0.0a1",-1)`, `("1!0.1","9.9",1)`, `("1.0.post1","1.0",1)`.
  - `test_invalid_versions_raise`: `compare("npm","1.x.2","1.0.0")` and `compare("PyPI","not-a-version","1.0")` raise `VersionError`.
  - `test_is_affected_fixed_is_exclusive_last_affected_inclusive`.
  - `test_is_affected_introduced_zero_and_no_fix_means_always_affected`.
  - `test_is_affected_prerelease_does_not_match_range_ending_at_release`: `is_affected("npm","1.0.0-rc.1", [introduced 0, fixed 1.0.0])` is `True` (it is lower than the fix) while `is_affected("npm","1.0.0", …)` is `False`.
  - `test_is_affected_unparseable_is_none`.
  - `test_explicit_versions_list_matches_exactly`.
  - `test_semver_total_order_property` (hypothesis): for three generated versions, `compare` is antisymmetric and transitive.
  - `test_pep440_agrees_with_packaging_when_installed`: `pytest.importorskip("packaging")`; for 300 generated versions the sign of `compare` equals the sign from `packaging.version.Version`.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_advisory_versions_a.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the two comparators and `is_affected`. Parse each version into a comparable key tuple once; `is_affected` takes the comparator from the routing table by ecosystem name, case-insensitively.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add semver and PEP 440 version comparison and affected-range evaluation"`.

---

### Task 3: Version comparators for Maven, RubyGems, NuGet, Debian and RPM

**Files:**
- Create: `backend/app/advisory/versions/maven.py`, `rubygems.py`, `nuget.py`, `debian.py`, `rpm.py`
- Modify: `backend/app/advisory/versions/__init__.py` (register in `COMPARATORS`)
- Create: `backend/tests/advisory_vectors/maven.json`, `rubygems.json`, `nuget.json`, `debian.json`, `rpm.json` (at least 70 vectors each)
- Test: `backend/tests/test_advisory_versions_b.py`

**Interfaces:**
- Consumes: `VersionError`, `COMPARATORS` from Task 2.
- Produces: `compare(a: str, b: str) -> int` in each module, registered for ecosystems `Maven`, `RubyGems`, `NuGet`, `Debian`, `Ubuntu` (both use `debian`), `Red Hat`, `Rocky Linux`, `AlmaLinux`, `SUSE` (use `rpm`). Rules to implement exactly:
  - Maven: Maven `ComparableVersion` ordering with qualifiers `alpha < beta < milestone < rc = cr < snapshot < "" = ga = final < sp`, numeric-versus-string segments, trailing zeros ignored (`1.0 == 1`).
  - RubyGems: `Gem::Version` ordering; a segment with letters is a pre-release and sorts below the release (`1.0.a < 1.0`).
  - NuGet: SemVer 2 with four numeric parts (`1.0.0.0 == 1.0.0`), case-insensitive pre-release labels.
  - Debian: `[epoch:]upstream[-revision]` with the `dpkg` algorithm (`~` sorts before anything, including the empty string).
  - RPM: `rpmvercmp` on `[epoch:]version[-release]` (segments of digits and letters, `~` and `^` handling).

- [ ] **Step 1: Write failing tests** in `test_advisory_versions_b.py`: one parametrised test per ecosystem over its vector file, and these named cases: `test_maven_trailing_zero_equal` (`1.0` == `1`), `test_maven_qualifier_order` (`1.0-alpha < 1.0-beta < 1.0-rc1 < 1.0 < 1.0-sp1`), `test_rubygems_prerelease_below_release`, `test_nuget_four_part_equals_three_part`, `test_debian_tilde_sorts_first` (`1.0~rc1 < 1.0`), `test_debian_epoch_dominates` (`1:0.5 > 9.9`), `test_rpm_caret_and_tilde`, `test_each_ecosystem_rejects_empty_string` (raises `VersionError`).
- [ ] **Step 2: Run** `python -I -m pytest tests/test_advisory_versions_b.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the five comparators and register them.
- [ ] **Step 4: Run** the same command. Expected: PASS. Then run `python -I -m pytest tests/test_advisory_versions_a.py tests/test_advisory_versions_b.py -q --co -q` and confirm the collected vector count is at least 500 (the Phase 1 gate).
- [ ] **Step 5: Commit** `git commit -m "Add Maven, RubyGems, NuGet, Debian and RPM version comparison"`.

---

### Task 4: Sharded snapshot format and signing

**Files:**
- Create: `backend/app/advisory/snapshot.py`, `signing.py`
- Modify: `backend/pyproject.toml` (move `cryptography` into `[project] dependencies` with the same constraint)
- Test: `backend/tests/test_advisory_snapshot.py`

**Interfaces:**
- Consumes: `Advisory`, `AffectedPackage`, `normalize_name` (Task 1); `is_affected` (Task 2).
- Produces (`snapshot.py`):
  - `@dataclass(frozen=True) class SnapshotMeta: snapshot_version: str; built_at: str; sources: tuple[str, ...]; licenses: tuple[str, ...]`
  - `@dataclass(frozen=True) class Manifest: format_version: int; meta: SnapshotMeta; counts: dict[str, int]; shards: dict[str, str]` (relative shard path to sha256 hex)
  - `shard_path(ecosystem: str, name: str) -> str` — `shards/<ecosystem-lowercase>/<xx>.jsonl` where `xx` is the first two hex digits of `sha256(f"{ecosystem}:{normalize_name(ecosystem, name)}")`.
  - `class SnapshotWriter`: `__init__(dest: Path, meta: SnapshotMeta)`, `add(advisory: Advisory) -> None` (writes one line per affected package into that package's shard: `{"p": normalised_name, "a": <advisory with only that package>}`), `finish() -> Manifest` (writes `manifest.json`, returns it).
  - `class SnapshotReader`: `__init__(root: Path)` (reads the manifest, no shard yet), `manifest: Manifest`, `lookup(ecosystem: str, name: str) -> list[Advisory]` (reads one shard, verifies its hash against the manifest first, skips withdrawn advisories, merges duplicate ids), `verify_all() -> None` (raises `SnapshotError` naming the first bad or missing shard).
  - `class SnapshotError(ValueError)`.
- Produces (`signing.py`):
  - `generate_keypair() -> tuple[bytes, bytes]` (private raw, public raw).
  - `canonical_manifest_bytes(manifest_path: Path) -> bytes` — the manifest JSON re-serialised with sorted keys and no whitespace.
  - `sign_manifest(snapshot_dir: Path, private_key: bytes) -> None` — writes `manifest.sig` (base64 Ed25519 signature) and `manifest.keyid` (first 16 hex chars of sha256 of the public key).
  - `load_trusted_keys(path: Path) -> dict[str, bytes]` — one base64 public key per line, `#` comments allowed; keyed by key id.
  - `verify_snapshot(snapshot_dir: Path, trusted: dict[str, bytes]) -> str` — returns the key id, raises `SnapshotError` for a missing signature, an unknown key id, a bad signature.

- [ ] **Step 1: Write failing tests** in `test_advisory_snapshot.py`:
  - `test_roundtrip_lookup`: write 3 advisories across two ecosystems, read back `lookup("PyPI", "Django")` and get the Django advisory only.
  - `test_lookup_is_name_variant_insensitive`: `PyYAML`, `pyyaml`, `PYYAML` return the same list.
  - `test_withdrawn_advisory_is_not_returned`.
  - `test_duplicate_package_entries_return_one_advisory`.
  - `test_shard_hash_mismatch_is_detected`: flip one byte in a shard → `lookup` raises `SnapshotError` containing the shard path.
  - `test_truncated_snapshot_fails_verify_all`: delete a shard file → `verify_all` raises, message includes its path.
  - `test_sign_and_verify_roundtrip`, `test_tampered_manifest_fails_verification`, `test_unknown_key_id_is_rejected`, `test_missing_signature_is_rejected`.
  - `test_unrelated_package_in_same_shard_is_filtered_out`: two packages forced into one shard (monkeypatch `shard_path`) → `lookup` returns only the asked one.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_advisory_snapshot.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the writer, reader and signing. The writer buffers lines per shard and writes each shard once in `finish()`, with sorted lines, so builds are reproducible byte for byte.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add sharded advisory snapshot format with Ed25519-signed manifest"`.

---

### Task 5: EPSS and KEV enrichment and the offline builder

**Files:**
- Create: `backend/app/advisory/enrich.py`, `backend/scripts/advisory_build.py`
- Create: `backend/tests/advisory_fixtures/epss.csv`, `kev.json`, `osv_dump/` (three small OSV files in two ecosystem folders)
- Test: `backend/tests/test_advisory_enrich.py`, `backend/tests/test_advisory_build.py`

**Interfaces:**
- Consumes: `parse_osv`, `SnapshotWriter`, `SnapshotMeta`, `sign_manifest`, `generate_keypair`.
- Produces (`enrich.py`):
  - `load_epss(path: Path) -> dict[str, float]` — CSV with an optional first `#model_version…` comment line and a `cve,epss,percentile` header; `.gz` accepted; rows with invalid scores are skipped.
  - `load_kev(path: Path) -> set[str]` — CISA KEV JSON (`vulnerabilities[].cveID`).
  - `apply_enrichment(adv: Advisory, epss: dict[str, float], kev: set[str]) -> Advisory` — `epss` is the highest score among the advisory's CVE aliases; `kev` is `True` if any alias is listed.
- Produces (`advisory_build.py`) CLI: `python -I scripts/advisory_build.py --osv DIR_OR_ZIP [--osv ...] --out DIR --version LABEL [--epss FILE] [--kev FILE] --key PRIVATE_KEY_FILE [--license LICENSE_TEXT]`; also `python -I scripts/advisory_build.py keygen --out PREFIX` writes `PREFIX.private` and `PREFIX.public`. Reads `*.json` recursively from directories and from `.zip` files (OSV `all.zip` layout), skips unparsable files with a counted warning, never opens a network connection, and prints counts per ecosystem and skipped totals.

- [ ] **Step 1: Write failing tests**:
  - `test_epss_with_comment_header_and_gz`, `test_epss_skips_invalid_rows`.
  - `test_kev_loads_cve_ids`.
  - `test_enrichment_uses_highest_alias_score_and_kev_flag`.
  - `test_builder_end_to_end`: run `main([...])` on the fixture dump → output dir passes `verify_snapshot` with the generated public key, `lookup` finds a known advisory with `epss` set.
  - `test_builder_reads_zip_and_directory_equally`.
  - `test_builder_counts_skipped_files_and_continues`: one corrupt JSON in the dump → exit code 0, summary reports `1 skipped`.
  - `test_builder_is_reproducible`: two runs with fixed `--version` and a fixed `built_at` (supplied through `--built-at`) produce identical `manifest.json` bytes.
  - `test_builder_makes_no_network_calls`: monkeypatch `socket.socket.connect` to raise; the build still passes.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_advisory_enrich.py tests/test_advisory_build.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `enrich.py` and the builder. Stream zip members one at a time instead of extracting to disk.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add EPSS/KEV enrichment and the offline advisory snapshot builder"`.

---

### Task 6: Store, import API and status

**Files:**
- Create: `backend/app/advisory/store.py`, `backend/app/api/advisory.py`
- Modify: `backend/app/main.py` (register router), `backend/app/storage/paths.py` (add the advisory directory next to the existing data-directory helpers), `backend/tests/test_health.py` (add the three new routes to the static route allowlist)
- Test: `backend/tests/test_advisory_store.py`, `backend/tests/test_advisory_api.py`

**Interfaces:**
- Consumes: `SnapshotReader`, `verify_snapshot`, `load_trusted_keys`, `is_affected`.
- Produces (`store.py`):
  - `@dataclass(frozen=True) class AdvisoryMatch: advisory_id: str; aliases: tuple[str, ...]; summary: str; severity: str; cvss: str; fixed_versions: tuple[str, ...]; epss: float | None; kev: bool; source: str; license: str`
  - `@dataclass(frozen=True) class SnapshotStatus: installed: bool; snapshot_version: str; built_at: str; key_id: str; counts: dict[str, int]; licenses: tuple[str, ...]; age_days: int | None; stale: bool`
  - `class AdvisoryStore`: `__init__(data_dir: Path, stale_after_days: int = 30)`, `install(archive: Path, trusted_keys: Path) -> SnapshotStatus` (extract to a temp dir under the data dir with the archive safety rules, `verify_snapshot`, `verify_all`, then atomically replace the active directory; on any failure the previous snapshot stays active), `status() -> SnapshotStatus`, `remove() -> None`, `lookup(ecosystem: str, name: str, version: str) -> list[AdvisoryMatch] | None` (`None` when no snapshot is installed, so callers can say "skipped, no data" rather than "clean"; an unparseable version is excluded from matches and counted through `unknown` below), `last_unknown: int` (count of advisories skipped for unparseable ranges in the last lookup).
  - `fixed_versions` are the `fixed` events of the range that matched the version.
- Produces (`api/advisory.py`): `GET /api/advisory-snapshot` returns `SnapshotStatus`; `POST /api/advisory-snapshot/import` (multipart `.zip`, size cap 4 GiB) returns `SnapshotStatus` with 201; `DELETE /api/advisory-snapshot` returns 204. The trusted-keys file is `<data_dir>/advisory_trusted_keys.txt`; with no file the import is refused with a message saying how to add a key.

- [ ] **Step 1: Write failing tests**:
  - `test_lookup_returns_none_without_snapshot`.
  - `test_lookup_matches_affected_and_excludes_fixed_version`: `Django 3.2.10` matches, `3.2.20` does not.
  - `test_matches_carry_fixed_versions_epss_kev_and_license`.
  - `test_failed_install_keeps_previous_snapshot`: install good, then install a tampered archive → `status().snapshot_version` is still the first one.
  - `test_install_rejects_zip_slip_symlink_and_oversize`: archive with `../evil`, absolute path, a symlink member → `SnapshotError`, nothing written outside the data directory.
  - `test_staleness_flag_after_threshold`: built 31 days ago, `stale_after_days=30` → `stale is True`.
  - API: `test_status_when_empty`, `test_import_then_status_then_delete`, `test_import_without_trusted_keys_is_refused_with_instructions`, `test_import_with_wrong_key_is_rejected_400`, `test_routes_are_loopback_only_like_the_rest` (reuse the guard the other settings routes use).
- [ ] **Step 2: Run** `python -I -m pytest tests/test_advisory_store.py tests/test_advisory_api.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `store.py` (install: unzip with member checks, verify, `os.replace` of the directory via the existing `app/storage/atomic.py` helpers where they apply) and the router. Keep the existing `StoredCveCatalog` untouched.
- [ ] **Step 4: Run** the new tests, then, once at the end of the task, `python -I -m pytest -q`, `ruff check .`, and `python -I scripts/codeguard_corpus_check.py --corpora <corpora dir>`. Expected: all pass.
- [ ] **Step 5: Commit** `git commit -m "Add advisory store, import API and status"`.

---

### Task 7: Performance gate, documentation and decisions

**Files:**
- Create: `backend/tests/test_advisory_perf.py`, `docs/ADVISORY_SNAPSHOT.md`
- Modify: `TBD_DECISIONS.md`, `docs/LIMITATIONS.md` (§5 and §3 repository-scanner bullet), `docs/CVE_CATALOG.md` (pointer to the new snapshot), `docs/IMPLEMENTATION_STATUS.md`
- Test: as listed

**Interfaces:**
- Consumes: the builder (Task 5) and `AdvisoryStore` (Task 6).

- [ ] **Step 1: Write the performance test** (marked `@pytest.mark.slow`, skipped unless `-m slow`): generate 200,000 synthetic advisories across 8 ecosystems with the writer, sign, then assert `install` completes in under 300 seconds and 100 random `lookup` calls average under 50 ms.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_advisory_perf.py -m slow -q`. Expected: PASS with the measured numbers printed. If it does not pass, change shard width (two to three hex digits) in `shard_path` and rerun; record the final value in the docs.
- [ ] **Step 3: Write `docs/ADVISORY_SNAPSHOT.md`**: the format, how to build one (where to download the public OSV `all.zip` files, EPSS and KEV files by hand, then the builder command), key generation and trust, how staleness is shown, licenses and attribution, and the measured numbers from Step 2.
- [ ] **Step 4: Record decisions** in `TBD_DECISIONS.md`: snapshot instead of live feeds; signed manifest with Ed25519 and `cryptography` promoted to a runtime dependency; sharded JSONL instead of a database; NVD deferred (its CPE-based records do not map reliably to packages; GHSA and most ecosystem databases already arrive in OSV form); this resolves TBD-028 for advisory data (operator-imported, never bundled, never fetched).
- [ ] **Step 5: Update** `docs/LIMITATIONS.md` to say dependency matching now has two sources: the legacy product-name catalog and the signed snapshot (matched by ecosystem and package; wired to the scanner in Phase 2).
- [ ] **Step 6: Commit** `git commit -m "Document the advisory snapshot and record the performance gate"`.

---

## Exit gate (Phase 1)

- Builder produces a signed snapshot from local OSV, EPSS and KEV files with no network access (`test_builder_makes_no_network_calls`).
- Store installs and rejects as specified, and a failed install never changes the active snapshot.
- At least 500 version vectors pass (Task 3, Step 4 count).
- Performance numbers from Task 7 meet the thresholds and are written into `docs/ADVISORY_SNAPSHOT.md`.
- Full suite, `ruff check` and the 49-corpus check pass.

## Out of scope (later phases)

Wiring the store into the dependency scanner and the lockfile parsers is Phase 2. NVD import, an advisory browser page in the frontend, and key rotation are later work.

## Self-review notes

- Spec coverage: OSV importer (T1), per-ecosystem comparators for semver, PEP 440, Maven, Go, RubyGems, NuGet, Cargo, Debian, RPM (T2–T3), signed versioned snapshot and offline update (T4–T6), EPSS and KEV (T5), gate numbers (T3, T7).
- Go and Cargo use the semver comparator (T2 routing table); Debian-family and RPM-family names are registered in T3.
- Names are consistent across tasks: `Advisory`, `AffectedRange`, `Event`, `is_affected`, `SnapshotReader`, `SnapshotWriter`, `verify_snapshot`, `AdvisoryStore`, `AdvisoryMatch`, `SnapshotStatus`.
- Review Focus lines each have a test: pre-release ordering (T2), `introduced 0` and inclusive/exclusive events (T2), duplicate packages (T4), withdrawn (T1, T4), name variants (T1, T4), truncated snapshot (T4).
