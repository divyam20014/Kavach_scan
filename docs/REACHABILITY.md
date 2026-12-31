# Correlation and reachability (Phase 5)

Everything here runs offline on the scanned files. Nothing is executed, fetched or sent anywhere.

## One finding per flaw

`correlate.merge_engines` (in `backend/app/codeguard/correlate.py`) joins findings that different engines report for the same flaw. Two findings merge when all of these hold:

* the same file;
* the same primary CWE (or the same `vuln_class` when a finding carries no CWE; a finding with neither is never merged);
* lines at most `MERGE_LINE_TOLERANCE` (2) apart, chained, so three engines reporting lines 10, 11 and 12 become one finding;
* they come from different engines. Two findings of one engine are never joined here; the fingerprint dedupe already handles identical ones.

The strongest finding wins (highest severity, then confidence, then the longest trace). It takes the highest severity of the group (`extra["severity_basis"]` says so when that raised it), keeps the longest trace, and records `extra["also_reported_as"]` (the other rule ids) and `extra["merged_engines"]`. Two different flaws of one CWE a few lines apart (two `os.system` calls) stay two findings as long as one engine reports each; if two engines report different flaws within two lines of each other, they can still be joined, which is the price of not parsing the code again. The count of absorbed findings is added to `duplicates_merged`. Findings reported by one engine only keep their fingerprints.

Inline ignore comments (`# codeguard: ignore KV-R-py-eval-exec`) match rule ids case-insensitively.

## How the code uses a vulnerable dependency

Each dependency finding carries `extra["dep_use"]` (one of five states), `extra["dep_use_evidence"]` (up to three `path:line` places) and `extra["dep_use_reason"]`. This is annotation only: severity is never changed here.

| State | Meaning | Example |
|---|---|---|
| `imported` | non-test code imports the package | `requirements.txt` lists PyYAML and `app.py` has `import yaml` |
| `not_imported_in_scope` | declared directly, import name known for certain, no import of it anywhere in the scanned source, and no computed imports in the project | `left-pad` in `package.json`, never required |
| `transitive` | found only in a lockfile and declared by no manifest in the scan | `qs` in `package-lock.json` only |
| `dev_only` | declared as a development dependency, or imported only from tests, specs, `conftest.py` or `scripts/` | `jest` in `devDependencies`, used in `*.test.js` |
| `unknown` | the analysis cannot tell, and says why in `dep_use_reason` | a Maven or Go package; a guessed Python import name; a project that uses `require(name)` or `importlib.import_module(x)`; a bundled copy of a library; a manifest that does not parse |

What `imported` proves: some non-test file mentions the package's import name. It does not prove the vulnerable function is called; there is no symbol-level claim because the advisory data carries no affected symbols. `not_imported_in_scope` is only reported when the import name is certain (an npm name, or a Python distribution in the alias table), so a wrong claim of "not used" needs an import the scanner cannot see (for example a generated file that is not in the scan).

Import names come from `depuse.import_names(ecosystem, package)`. The table of distribution to import name lives in `backend/app/codeguard/intel/depuse.py` as `PYTHON_ALIASES` (`pyyaml` -> `yaml`, `pillow` -> `PIL`, `beautifulsoup4` -> `bs4`). To add a package, add one entry keyed by the lower-case distribution name with `-` for `_` and `.`. A distribution that is not in the table is assumed to import under its own name with `-` replaced by `_`, and that guess is never certain, so it can produce `imported` but not `not_imported_in_scope`.

## Taint through function calls

See `docs/RULE_ENGINE.md` (section "Cross-function taint"). In short: summaries per function, applied at calls in the same file and across files that import each other, up to four calls deep, names defined once only.

## Not done

Reachability from routes to vulnerable library symbols, severity changes from reachability (Phase 6 triage ranks and hides, but never changes severity: see TRIAGE.md), other languages, resolving transitive dependencies to the direct dependency that pulls them in, reflection and dynamic dispatch.
