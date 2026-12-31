# The `kavach` command (Phase 7)

`kavach` is the command-line front end of the CodeGuard CI gate. It runs offline: no network, no telemetry, no
update check. `python -m app codeguard-ci` still works and uses the same code.

## Install

From a built wheel: `pip install vapt_workbench-<version>-py3-none-any.whl` (the project installs the `kavach`
script). For a machine with no network, build an offline bundle once, on a machine that has the wheels:

```
poetry build
python scripts/build_offline_bundle.py --wheel dist/vapt_workbench-<version>-py3-none-any.whl \
    --wheelhouse <folder of wheels you downloaded> --out kavach-bundle.zip
```

The script never downloads anything. It checks with `pip install --dry-run --no-index` that the wheelhouse can
satisfy the wheel, so a missing dependency fails the build, not the target machine. The bundle holds the wheel,
the wheelhouse, `SHA256SUMS`, `install.sh`, `install.ps1` and a README that records the Python version and
platform it was checked for. The wheelhouse must match the Python version and platform of the install machine.

## Commands

### `kavach scan [PATH]`

The CodeGuard gate: scans a checkout, compares with an optional baseline, writes SARIF, Markdown and JSON, and
exits with the gate result. Exit codes: 0 gate passed, 1 gate failed, 2 usage or config error, 3 scan incomplete.

| Flag | Meaning |
|---|---|
| `--config FILE` | config file (default `.kavach.json` in the scan root) |
| `--baseline FILE` / `--write-baseline FILE` | compare with / write a baseline (see `docs/codeguard/CODEGUARD_CI.md`) |
| `--fail-on LEVEL` | lowest severity that fails the gate (default `high`) |
| `--min-confidence LEVEL` | lowest confidence that counts (default `potential`) |
| `--engines a,b` | engines to run (default all) |
| `--exclude PREFIX` | path prefix to skip (repeatable) |
| `--allow-incomplete` | exit 0 when the gate passes although an engine failed |
| `--no-triage` | report every finding (see `docs/TRIAGE.md`) |
| `--advisory-data-dir DIR` | Kavach data directory with an installed advisory snapshot: enables dependency scanning |
| `--staged` | report only findings in staged files (pre-commit) |
| `--changed-since REF` | report only findings in files changed since REF, including uncommitted and untracked files |
| `--sarif FILE`, `--markdown FILE`, `--json FILE` | write outputs |
| `--commit SHA`, `--branch NAME` | labels recorded in the outputs |
| `--quiet` | print only the verdict line |

Changed-file modes analyse the whole repository (cross-file analysis needs it) and then limit the findings, so
they are correct but not faster. `--write-baseline` is refused with them, because a baseline from a subset would
drop every other finding. Without `--advisory-data-dir` the dependency engine is skipped and the output says so.

### `kavach init [PATH]`

Writes a starter `.kavach.json`. `--with ci-github` writes `.github/workflows/kavach.yml`, `--with ci-gitlab`
writes `.gitlab-ci.kavach.yml`, `--with pre-commit` writes `.kavach/pre-commit-config.yaml` (repeatable). It
never overwrites a file; `--force` does. The templates call only `kavach scan`; the install line is a marked
placeholder for your own package source. They are written, not run in a real pipeline.

### `kavach rules`

Lists every shipped rule (CodeGuard and rule-engine) with id, severity, confidence, languages and title;
`--json` prints the same as JSON.

### `kavach doctor [PATH]`

Offline check of the config, the tree-sitter grammars, git and (with `--advisory-data-dir`) the snapshot. Exit 0
when all is well (a stale snapshot, older than 30 days, is a warning), 1 when something is wrong.

## Config: `.kavach.json`

Keys (all optional): `fail_on`, `min_confidence`, `engines` (list), `exclude` (list), `allow_incomplete`,
`triage` (bool), `baseline`, `advisory_data_dir`, `sarif`, `markdown`, `json` (paths). Precedence: command-line
flag, then config, then the built-in default. An unknown key, a wrong type, a file over 64 KiB, malformed JSON, or
a relative path that leaves the scan root (symlinks included) is an error (exit 2). Absolute paths are accepted.

When the settings make the gate weaker than the defaults (a `fail_on` of `critical`, a subset of the engines,
`allow_incomplete`, or any `exclude`) the summary prints a `note:` line for each.

## Notes on trust and `--staged`

- `--staged` scans the working-tree content of the staged files, not the index. The pre-commit framework stashes unstaged changes first; a raw git hook does not, so unstaged edits to a staged file are scanned too.
- `.kavach.json` is trusted input, like a Makefile: it can relax the gate and name output paths. Review changes to it as you would review CI configuration.
