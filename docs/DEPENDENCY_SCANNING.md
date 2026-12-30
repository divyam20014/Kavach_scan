# Dependency Scanning (roadmap Phase 2, TBD-125 to TBD-129)

> Code: `backend/app/scanners/repo_scan/` (`dependency_scanner.py`, `advisory_match.py`, `manifest_parsers*.py`), `backend/app/advisory/cvss.py`. Tests: `test_repo_scan_advisory_match.py`, `test_repo_scan_dependencies.py`, `test_manifest_parsers_more.py`, `test_bench_sca.py`.

The dependency engine reads the lockfiles in a repository, takes every package pinned to an exact version, and compares it with the advisory snapshot (`docs/ADVISORY_SNAPSHOT.md`). It runs inside the repository scan and CodeGuard's `dependencies` engine. No network, no subprocess, no external scanner.

## 1. Which data is used

- **A snapshot is installed:** the snapshot is used, alone. The older product-name CVE catalog is not consulted, and a warning says so when one is imported too. The two are never merged, so one vulnerability cannot be reported twice.
- **No snapshot:** the older catalog is used exactly as before (every finding informational). If neither exists, the scan says so and points at `POST /api/advisory-snapshot/import`.

## 2. Supported files

| Ecosystem | Files (exactly pinned versions only) | Checked against the snapshot |
|---|---|---|
| PyPI | `requirements.txt` (`==` pins), `poetry.lock`, `Pipfile.lock`, `uv.lock` | yes |
| npm | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | yes |
| Go | `go.mod` | yes |
| Maven | `pom.xml`, `build.gradle`, `build.gradle.kts` | yes |
| NuGet | `packages.lock.json`, `*.csproj` | yes |
| crates.io | `Cargo.lock` | yes |
| RubyGems | `Gemfile.lock` | yes |
| Hex | `mix.lock` | yes |
| Pub | `pubspec.lock` | yes |
| Packagist | `composer.lock` | **no** (see section 4) |

Path, git and SDK dependencies, and a project's own crates, are skipped (with a warning for dependencies someone might expect to be checked).

## 3. What a finding contains

One finding per advisory, package, version and file. Advisories that share an id or an alias (for example `GHSA-…`, `PYSEC-…` and `CVE-…` for one vulnerability) are one finding. A finding carries the fixed version(s) from the advisory, whether the CVE is in CISA's Known Exploited list, the EPSS probability, CWE ids, and links to read about it.

**Severity** comes only from advisory data: the CVSS v3.0/3.1 base score computed from the advisory's vector; if there is no usable v3 vector (v2, v4 or none), the advisory's own severity label; if neither, informational. It is never invented. Confidence stays `probable` for an exact pin: a version match is never `confirmed`.

## 4. "Not checked" packages

A package is reported as not checked, never as clean, when its ecosystem is unsupported, when the snapshot has no version comparison for the ecosystem (Packagist/Composer: its pre-release and patch-level ordering differs from semver, and a wrong answer is worse than none), when the version is not valid for the ecosystem (`file:../x`, git URLs, `latest`), or when some advisories for it could not be compared. The scan warnings list the count, the reason and the first packages. A repository whose packages are all unchecked therefore does not look clean.

## 5. Staleness

A snapshot older than 30 days (or of unknown age) adds a warning with its age. Matching still runs.

## 6. Benchmark

`python scripts/bench_cli.py --areas sca --tools kavach --advisory-data-dir <data dir>` scores the dependency engine against the answer key (`docs/BENCHMARK.md`). The committed fixture (`tests/bench_data/sca_repo`) scores 100 % recall and 100 % precision: the three vulnerable pins are found and the three already-fixed pins are not reported.

## 7. Performance

Measured 2026-12-30 on a Windows 11 development machine (`pytest -m slow -s tests/test_dependency_perf.py`): 50,000 pinned packages in 30 requirements files against a 50,000-advisory snapshot: 20 s, exactly the 1,000 vulnerable pins found. Before the per-reader shard cache the same scan took 184 s, because every lookup re-read and re-hashed its shard.

## 8. Not covered

- OS packages and container images (dpkg/apk/rpm databases; needs source-package mapping and Alpine and RPM version comparison).
- A Composer version comparator.
- Whether a dependency is direct or transitive, and dev or production.
- License policy, and reachability of the vulnerable code (CodeGuard's reachability work is separate).
- Versions declared as ranges (`>=1.0`): the installed version is unknown from such a file, so it is warned about and skipped.
