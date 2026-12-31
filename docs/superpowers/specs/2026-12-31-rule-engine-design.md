# Phase 4: rule engine (Semgrep parity) — design

Status: approved in conversation (approach A, tree-sitter). Branch: `phase4-rule-engine`.

## Intent
Let an operator write and ship detection rules as data, in a pattern language that looks like the
code being matched, and run the same rule on several languages. Today CodeGuard rules are a regex or a
Python-`ast` call matcher (`codeguard/rules.py`); other languages depend on hand-written taint code
(`taint_lexical.py`). Adding a detection means editing engine code. Phase 4 removes that for the
common cases and gives the benchmark something to score against Semgrep.

## Goals
- A rule file format (YAML) with metavariables (`$X`, `$...ARGS`), ellipsis (`...`), and the combinators
  `pattern`, `patterns` (all), `pattern-either`, `pattern-not`, `pattern-inside`, `pattern-not-inside`,
  `metavariable-regex`, `metavariable-comparison` (equality only).
- A matcher over tree-sitter syntax trees. Python and JavaScript/TypeScript first; the language list is data, so
  Java/Go/PHP are later additions of one grammar wheel plus a small language profile each.
- Intra-file taint mode: `pattern-sources`, `pattern-sinks`, `pattern-sanitizers`, `pattern-propagators` is
  out of scope (see non-goals); sources/sinks/sanitizers are in.
- Rules are loaded with the same gate as built-ins: positive and negative fixtures per rule run through
  the real engine, a time budget per fixture, and refusal of invalid patterns. Findings keep the existing
  `EngineFinding` shape, with ids `KV-R-<id>` so they do not collide with `CG-*`.
- Ship a starter pack of ported built-in rules and prove parity on the benchmark corpus before adding more.
- Benchmark: extend `backend/scripts/bench` with a rule-engine dataset (seeded true/false positives per
  rule) and a speed gate, following the Phase 3 gates.

## Non-goals
- No cross-file or inter-procedural taint (Phase 5 is reachability and correlation).
- No autofix (`fix:`), no rule registry or downloads, no Semgrep rule import (Semgrep's registry rules are
  not redistributable and the syntax would be a promise we cannot keep).
- No replacement of the existing taint engines in this phase; the new engine runs beside them and the
  finding de-duplication in `correlate.py` merges overlaps.

## Anti-goals (a failure even if tests pass)
- Any network access at install time of a scan, at run time, or in the benchmark (grammars are
  bundled in wheels; `tree-sitter-language-pack` is rejected because its parsers can be fetched at run time).
- A pattern that can hang a scan: every match is bounded by node, step and wall-clock budgets, and a
  budget hit is reported as a skipped file, never silently.
- A secret value appearing in a finding: snippets pass through `secretscan.mask`.

## Constraints
- Local-first, loopback-only, filesystem storage, no database. Python 3.12+.
- New dependencies, pinned, offline wheels only: `tree-sitter`, `tree-sitter-python`,
  `tree-sitter-javascript`, `tree-sitter-typescript`. A missing grammar disables that language with a
  visible engine warning; the rest of CodeGuard keeps working.
- Existing rule ids, fingerprints and the 49-corpus expectations must not change (rules run alongside).

## Approaches considered
1. **tree-sitter (chosen).** One engine, many languages, tolerant of syntax errors. Cost: compiled dependency.
2. Python `ast` plus our lexical parsers. No dependency, but structural patterns work well only for Python and
   the lexical path cannot match nested structure reliably. Rejected.
3. Compile patterns to regex. Cheap, but this is what already exists and is the gap. Rejected.

## Design
New package `backend/app/ruleengine/`:
- `grammar.py` — language registry: file extension to tree-sitter language, lazy load, failure becomes a warning.
- `pattern.py` — parses a pattern string with the target language's grammar (metavariables rewritten to
  valid identifiers first) into a pattern tree; rejects patterns that do not parse.
- `match.py` — structural matcher: node-kind equality, metavariable binding with consistency (`$X` twice
  means same text), ellipsis over argument lists and statement blocks, commutative equality for a small
  fixed set (`==`, `and`/`or` operands), budgets.
- `rules.py` — YAML loader (strict: unknown keys are errors), rule model, fixture gate, rule pack
  `rules/*.yaml` shipped in the package.
- `taint.py` — per-function, per-file forward taint: sources bind a node, assignments propagate by name,
  a sanitizer match clears, a sink match with a tainted argument is a finding. Branches merge by union.
- `engine.py` — `run(files) -> findings, stats`, wired into `codeguard/engine.py` as a new engine
  `rules` next to `secrets`, honouring ignore/suppression and the shared inventory.
Docs: `docs/RULE_ENGINE.md`, TBD entries, `LIMITATIONS.md`, benchmark doc.

## Left to the builder
Exact YAML key names beyond those listed, the starter pack's contents (port the highest-value built-ins:
injection, deserialization, weak crypto, hardcoded-credentials-in-calls, SSRF, path traversal, XSS sinks),
budget numbers (start: 200k nodes, 50 ms per pattern per file), and the gate thresholds (recall and
precision at least 0.95 on the seeded set, as in Phase 3).
