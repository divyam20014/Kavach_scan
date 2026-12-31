# Phase 7: adoption kit (`kavach` command) — design

## Intent
The engines are strong but the way in is long: `poetry run python -m app codeguard-ci ...`, no config file,
and the dependency engine is skipped in every pipeline run because the CI command never receives the
advisory snapshot. Phase 7 makes the scanner easy to adopt: one `kavach` command, a config file in the repo,
a pre-commit hook and CI templates, dependency scanning from an offline snapshot, and a package an operator
can build once and install on a machine with no network.

## Goals
1. A `kavach` console command (entry point in `pyproject.toml`) with `scan`, `init`, `rules`, `doctor`.
2. `kavach scan [PATH]` is the existing CI gate (`codeguard.ci.run`: baseline, SARIF, Markdown, JSON, exit
   codes 0/1/2/3, triage) plus: a repo config file, `--advisory-data-dir` (dependency scanning), and
   `--staged` / `--changed-since REF` for hooks.
3. Config in the repo: `.kavach.json` in the scan root (or `--config FILE`).
4. `kavach init` writes a starter config and, on request, CI and pre-commit templates.
5. A build script that assembles an offline install bundle from a wheel and a wheelhouse the operator supplies.
6. Docs and tests; the existing `python -m app codeguard-ci` keeps working unchanged.

## Non-goals and anti-goals
- No network calls, no telemetry, no update check, no fetching of rules or advisories, in the command or in the
  build script (the script takes a wheelhouse directory the operator downloaded; it never downloads).
- No new analysis, no new rules, no change to any finding or fingerprint. A scan through `kavach scan` with the
  same options gives the same findings as `codeguard-ci`.
- No split of the package (the install still includes FastAPI and uvicorn), no IDE plugin, no PyPI publishing,
  no code signing in this phase.
- Anti-goal: a config file that can weaken a gate silently. Anything that lowers strictness is printed.

## Approach (picked: A)
A thin module `backend/app/kavach_cli.py` (plus `backend/app/kavach/` helpers if it grows) on top of
`codeguard.ci.run`. Rejected: only more flags on `codeguard-ci` (no config, no init, long command); a separate
lightweight package (large restructure, risky).

## Design
**Commands**
- `kavach scan [PATH]`: options of `codeguard-ci` (`--baseline`, `--write-baseline`, `--fail-on`,
  `--min-confidence`, `--engines`, `--exclude`, `--allow-incomplete`, `--sarif`, `--markdown`, `--json`,
  `--commit`, `--branch`, `--no-triage`) plus `--config FILE`, `--advisory-data-dir DIR`, `--staged`,
  `--changed-since REF`, `--quiet`. Prints a short human summary to stdout (counts by severity, gate verdict,
  hidden-by-triage count, caveats). Exit codes are those of `codeguard-ci`.
- `kavach init [PATH] [--with ci-github|ci-gitlab|pre-commit]... [--force]`: writes `.kavach.json` with every
  option at its default and a comment-free explanation in the docs; `--with` writes
  `.github/workflows/kavach.yml`, `.gitlab-ci.kavach.yml` or `.kavach/pre-commit-config.yaml`. Never overwrites
  an existing file without `--force`; exit 2 and a message instead.
- `kavach rules [--json]`: lists every rule (CodeGuard rules and rule-engine rules) with id, severity, language
  and title.
- `kavach doctor [--advisory-data-dir DIR] [PATH]`: checks, offline, that the config parses, the tree-sitter
  grammars load, the snapshot (if given) verifies and is not stale, git is present (only needed for
  `--staged`/`--changed-since`), and prints versions. Exit 0 all good, 1 a problem found.
- `kavach --version` prints the app version and the rule catalog version.

**Config (`.kavach.json`)**: keys `fail_on`, `min_confidence`, `engines` (list), `exclude` (list of path
prefixes), `allow_incomplete`, `triage` (bool), `baseline` (path, relative to the scan root),
`advisory_data_dir` (path), `sarif`/`markdown`/`json` (output paths). Unknown keys, wrong types or an
oversize file (more than 64 KiB) are a usage error (exit 2). Precedence: command-line flag, then config, then
default. When the config or a flag makes the gate weaker than the default (a higher `fail_on`, a lower
engine set, `allow_incomplete`, `triage: false` is not a weakening) the summary prints one line saying so.

**Dependency scanning in the CLI**: with `--advisory-data-dir` (or `advisory_data_dir` in config) the CLI opens
the snapshot (`AdvisoryStore`) and passes it to `run_scan`. Without it the dependency engine is skipped with the
existing caveat, now naming the flag. `ci.run` gains an `advisories` parameter; `codeguard-ci` behaviour is
unchanged when it is not given.

**Changed files**: `--staged` uses `git diff --cached --name-only`; `--changed-since REF` uses
`git diff --name-only REF...HEAD` plus uncommitted changes. The whole repository is still analysed (cross-file
analysis needs it); findings are then limited to the changed paths before the gate and the output (`ci.run`
gains `only_paths`). The summary says "limited to N changed file(s)". If git is missing or the path is not a
repository: exit 2 with a message. A deleted file is ignored. Baseline interplay: findings outside the changed
paths are neither new nor fixed; they are left out of the comparison.

**Packaging**: `[project.scripts] kavach = "app.kavach_cli:main"`. `backend/scripts/build_offline_bundle.py
--wheel FILE --wheelhouse DIR --out FILE.zip` builds a zip with the wheel, the wheelhouse wheels,
`SHA256SUMS`, `install.sh` and `install.ps1` (each runs `pip install --no-index --find-links wheelhouse
<wheel>`), and `README.txt`. It refuses a wheelhouse that is missing a wheel needed by the project's pinned
dependencies (checked against `pyproject.toml` names; a missing one is listed), and never calls the network.

## Constraints
No network anywhere in the command or script; no third-party service; a secret value never appears in any
output (the CLI summary prints counts and rule ids, the existing outputs are unchanged); config parsing is
`json.loads` only; paths from the config are resolved inside the scan root unless given on the command line.

## Gates (tests)
- `codeguard-ci` and `kavach scan` give identical findings and exit codes on the same repo and options.
- Config precedence (flag over config over default); unknown key, wrong type, oversize file, malformed JSON all
  exit 2; a weaker-than-default gate prints the notice.
- `--advisory-data-dir` yields dependency findings (the Phase 5 seeded dependency repo and test snapshot);
  without it the dependency engine is skipped and the caveat names the flag.
- `--staged` and `--changed-since` in a temporary git repo: only changed files' findings are reported; no git
  gives exit 2.
- `init` writes the files, refuses to overwrite without `--force`, and the written config loads cleanly;
  templates contain no secrets and reference only `kavach`.
- `rules` lists every shipped rule id; `doctor` passes on a good install and reports a broken config.
- The bundle script builds a zip from a fake wheelhouse, includes valid `SHA256SUMS`, and fails naming a
  missing dependency wheel. No network (socket patched to raise) in any of these.
- Entry point: `pyproject.toml` has the `kavach` script and the module's `main(argv)` returns the exit code.

## Settled after the builder check
- **Bundle check is a resolver test, not a name check.** After assembling, the script runs
  `python -m pip install --dry-run --no-index --find-links <wheelhouse> <wheel>` in the build environment; a
  non-zero exit fails the build and prints pip's own missing-requirement message. The bundle `README.txt`
  records the Python version and platform it was checked for; the wheelhouse must match the target machine.
- **`--write-baseline` with `--staged` or `--changed-since` is refused** (exit 2): a baseline from a filtered
  run would drop every other finding. Filtering does not change `completeness` or the incomplete status.
- **"Weaker than the default" is measured against the built-in defaults** (`fail_on` high, `min_confidence`
  potential, all default engines, `allow_incomplete` false). The summary prints a notice for: a `fail_on`
  above high; an engine set that is a proper subset of the default; `allow_incomplete`; and any `exclude`
  entry ("N path prefix(es) excluded"). A `min_confidence` of `needs_review` is not a weakening (such
  findings never fail the gate anyway); `triage: false` and a missing baseline are not weakenings.
- **`only_paths` filters `result.findings` after the whole scan**, before the gate and the outputs, so the
  triage count in the summary is for the whole scan. `--staged` is `git diff --cached --name-only
  --diff-filter=ACMR`. `--changed-since REF` is committed changes since the merge base with REF plus unstaged
  tracked changes plus untracked files that are not git-ignored (`git ls-files --others --exclude-standard`),
  renames and copies included, deletions excluded.
- **`kavach rules` may use a small registry accessor** added to the codeguard and ruleengine packages.
- **Doctor stale threshold** is the advisory store's own (30 days). A stale snapshot is a warning (exit 0);
  exit 1 is for a bad config, a snapshot that does not verify, or grammars that fail to load.
- **Config paths**: relative paths (`baseline`, `sarif`, `markdown`, `json`, `advisory_data_dir`) resolve
  against the scan root and must stay inside it after resolving symlinks, else exit 2; absolute paths are
  accepted as given. Command-line paths are taken as given.

## What is left to the builder
Wording of the human summary, exact template contents (checked against `CODEGUARD_CI.md` examples), how rule
metadata is gathered for `rules`, and the docs (`docs/CLI.md`, README quick start, `CODEGUARD_CI.md` pointer,
`IMPLEMENTATION_STATUS.md`, `LIMITATIONS.md`, TBD decisions).

## Calls I made (for you to check)
- JSON for the config (the repo already uses `.codeguard-suppressions.json`; no new parser).
- Changed-file scanning filters findings after a whole-repo scan, so it is not faster; correct first.
- The offline bundle needs an operator-supplied wheelhouse; the script never downloads.
- The old `python -m app codeguard-ci` stays and shares the same code.
