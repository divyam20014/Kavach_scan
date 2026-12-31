# Phase 3: Secrets Scanner (Gitleaks parity and beyond) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One secrets-detection core, used by CodeGuard's `secrets` engine, the repository scan's `secrets` engine and git-history analysis, with a Gitleaks-class provider rule set (about 80 rules), entropy and allowlist handling, multi-line keys, decoding of base64/hex/percent-encoded values, offline structural validation, and Gitleaks-compatible ignore files, so that the seeded benchmark reaches at least 95 % recall and 95 % precision and the product's own source scans clean.

**Architecture:** A new package `backend/app/secretscan/` holds the engine: a strict TOML rule format (`rules.toml`, data not code), a keyword prefilter, entropy/stop-word/placeholder gates, PEM block detection, bounded decoding, offline validators, and ignore handling. The two existing engines keep their finding shapes and rule ids and call the core instead of carrying their own pattern lists; git history reuses it. Values are held in memory only and never reach a finding, log or exception, as today.

**Tech Stack:** Python 3.12+, stdlib (`re`, `tomllib`, `base64`, `binascii`, `zlib`, `math`), pytest, hypothesis (already a dev dependency), ruff.

**Spec:** Roadmap Phase 3 ("secrets scanner, Gitleaks parity") as agreed in conversation, under the standing rule that the product has no third-party service dependency and makes no network call. Base: `main` after the Phase 2 merge. Starting point from Phase 0: the seeded benchmark scores recall 80 % (misses the private-key header and an unquoted random `DB_PASSWORD`) and precision 88.9 % (one false positive on the `AKIAXXXXXXXXXXXXXXXX` placeholder).

## Global Constraints

- No network access, no subprocess for detection, no liveness checks ("is this key still valid") of any kind. Validators are offline and structural only.
- A secret value never appears in a finding, log line, exception message, benchmark output or test failure message; findings carry class, location, length and the existing salted fingerprint only.
- Existing public behavior stays: CodeGuard rule ids `CG-SEC-001` to `CG-SEC-018` and the repo-scan ids (`aws-access-key-id` and the rest) keep being emitted for the credential classes they cover; every existing test in `test_codeguard_secrets.py`, `test_repo_scan_secrets.py` and the history tests passes unchanged unless a task rules otherwise in the ledger.
- Rules are data (`rules.toml`) loaded with strict validation; a malformed rule file is a hard error at import time, never a silently shorter rule set. Every rule has an `id`, `description`, `regex`, `keywords` (lowercase substrings, at least one), a `reference` (the provider documentation the format comes from) and at least one positive and two negative test vectors. A rule whose format could not be confirmed offline is marked `confidence = "potential"`.
- Every rule regex must be linear-time in practice: a test runs each rule against hostile 100,000-character lines (repeated characters, near-matches) under a time budget.
- Python 3.12+, type-annotated, `ruff check .` clean at line length 100. One commit per task. Push only when asked. Run the full suite once at the end, not after every edit.

## Review Focus

- A private key as a full PEM block (header, body, footer, also with CRLF line endings and as an indented block inside YAML or a JSON string with `\n` escapes) is one finding on the header line; a header with no body is lower confidence; a public key or certificate block is never a finding.
- Documentation and placeholder values are not findings: AWS's published example key `AKIAIOSFODNN7EXAMPLE`, repeated-character fills such as `AKIAXXXXXXXXXXXXXXXX`, `${TOKEN}`, `<your-token>`, `changeme`, `os.environ[...]`.
- Hostile files finish fast: a 2 MB single-line minified bundle, a 50 MB base64 blob, long lines of `a` and of `=`, binary content, UTF-16 and BOM-prefixed files. Over-long lines are skipped with a warning, not silently.
- A credential inside a Kubernetes `Secret` `data:` block (base64) or a URL-encoded query string is found and reported at the location of the encoded text; decoding depth and size are bounded.
- One credential in many files or commits is one fingerprint with many locations; the same value in a decoy path (tests, docs, fixtures) is downgraded, never dropped silently.
- Ignore handling is narrow: a `.gitleaksignore` entry silences exactly its finding, an inline `kavach:allow` silences only its own line, and a rule-less or malformed ignore line is reported, not treated as "ignore everything".

---

### Task 1: Close the Phase 0 baseline gap

**Files:**
- Modify: `backend/app/codeguard/inventory.py` (text and config file recognition), `backend/app/codeguard/secrets.py` (unquoted assignments, repeated-character placeholders)
- Test: `backend/tests/test_codeguard_secrets.py` (append), `backend/tests/test_bench_datasets.py` if the seed key changes

**Interfaces:** consumes `scan_text(sf)` / `classify(...)`; produces the same functions, now: key and certificate file types (`.pem`, `.key`, `.p12` is binary and stays skipped, `.crt`/`.cer` are read), `KEY=value` assignments without quotes for password/secret/token names when the value has entropy of at least 3.0 and no placeholder shape, and a placeholder test that treats any value made of one repeated character after a short prefix (`AKIAXXXXXXXXXXXXXXXX`, `sk_live_0000000000000000`) as not a secret.

- [ ] **Step 1: Write failing tests**: a `.pem` file containing `-----BEGIN RSA PRIVATE KEY-----` yields a `CG-SEC-007` finding; `.env` line `DB_PASSWORD=Xy7!qL2#mN9^pR4*aB` yields `CG-SEC-014` with confidence `probable`; `DB_PASSWORD=changeme`, `DB_PASSWORD=${DB_PASSWORD}` and `PASSWORD=` yield nothing; `AWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXXXX` and `...AKIA0000000000000000` yield nothing; a `.crt` certificate file yields nothing.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_codeguard_secrets.py -q`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement** the three changes above.
- [ ] **Step 4: Run** the same file plus `tests/test_bench_runners.py tests/test_bench_datasets.py` and `python scripts/bench_cli.py --seed-secrets --areas secrets --tools kavach` (from `backend/`). Expected: all PASS; the scoreboard shows 10 of 10 found and no false positive on the placeholder.
- [ ] **Step 5: Re-record** the baseline with `--update-baseline` and commit `git commit -m "Close the seeded-secrets baseline gap: key files, unquoted passwords, placeholder fills"`.

### Task 2: Rule model, strict loader and rule-test framework

**Files:**
- Create: `backend/app/secretscan/__init__.py`, `backend/app/secretscan/rules.py`, `backend/app/secretscan/rules.toml` (initially three rules)
- Test: `backend/tests/test_secretscan_rules.py`, `backend/tests/secretscan_vectors/` (one JSON file of vectors per provider group)

**Interfaces:**
- Produces: `@dataclass(frozen=True) class Rule` with `id, description, regex: re.Pattern[str], keywords: tuple[str, ...], secret_group: int, entropy: float, path: re.Pattern[str] | None, allow: tuple[re.Pattern[str], ...], stop_words: tuple[str, ...], severity: str, confidence: str, validator: str, legacy_id: str, reference: str`; `load_rules(path: Path | None = None) -> tuple[Rule, ...]` (default: the packaged `rules.toml`); `class RuleFileError(ValueError)` naming the rule id and field; module constant `RULES = load_rules()`.
- Vectors: `{"rule": "<id>", "positive": ["…"], "negative": ["…"]}`; values are synthetic.

- [ ] **Step 1: Write failing tests**: the packaged rules load; a rule without `keywords`, with a duplicate id, an unknown key, a bad regex, a `secret_group` larger than the regex has, severity outside `critical|high|medium|low`, or an unknown `validator` name raises `RuleFileError` naming the rule and field; a parametrized test over all vector files asserts every rule has at least one positive and two negatives, that positives match and yield a non-empty secret group, and that negatives yield no hit through the rule's own regex and entropy gate (the keyword prefilter is covered in Task 4); a ReDoS guard runs every rule regex over 100,000-character hostile lines (`"a"*n`, `"="*n`, the rule's first keyword repeated, a positive vector repeated) and fails above 0.5 s each.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_secretscan_rules.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `Rule`, the loader (`tomllib`, every field validated, regexes compiled once) and the three starter rules `aws-access-key-id`, `github-pat`, `private-key` with vectors.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add the secret rule model, strict TOML loader and rule vector tests"`.

### Task 3: The provider rule set

**Files:**
- Modify: `backend/app/secretscan/rules.toml`
- Create/Modify: `backend/tests/secretscan_vectors/*.json`
- Test: the Task 2 vector and ReDoS tests cover every new rule; add `test_rule_catalog_is_big_enough_and_unique` (at least 80 rules, unique ids, unique descriptions)

**Interfaces:** consumes `Rule`/`load_rules`; produces about 80 rules. Required coverage, each from the provider's public token format and with a `reference`: AWS (access key id including `ASIA`/`AROA`, secret key by context, session token by context), GitHub (classic `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, fine-grained `github_pat_`), GitLab (`glpat-` and the other `gl*-` token prefixes), Slack (bot/user/app/refresh tokens and webhook URLs), Stripe (live secret and restricted keys, webhook `whsec_`), Google (API key, OAuth client secret `GOCSPX-`, service-account JSON `private_key`), Azure (storage account key, SAS token `sig=`, AD client secret by context), Twilio, SendGrid, Mailgun, Mailchimp, Square, Shopify (`shpat_`, `shpss_`, `shpca_`), Atlassian API token, npm (`npm_`), PyPI (`pypi-AgEIcHlwaS5vcmc`), RubyGems (`rubygems_`), Docker Hub (`dckr_pat_`), HashiCorp (`hvs.`, Terraform `.atlasv1.`), DigitalOcean (`dop_v1_`/`doo_v1_`), Heroku, Databricks (`dapi`), Datadog, New Relic (`NRAK-`), Sentry, Okta, Cloudflare, Fastly, Grafana (`glc_`, `glsa_`), Telegram bot token, Discord (bot token, webhook), OpenAI (`sk-…`, `sk-proj-…`), Anthropic (`sk-ant-api03-`), Hugging Face (`hf_`), Linear (`lin_api_`), Postman (`PMAK-`), Notion (`secret_`, `ntn_`), Pulumi (`pul-`), Age (`AGE-SECRET-KEY-1`), PEM private keys (RSA/EC/DSA/OpenSSH/PGP/PKCS8/encrypted, header plus body), JWT, database URLs with passwords, basic-auth URLs, and the generic context rules the CodeGuard engine already has (password, secret, api key, token assignments). Rules that keep an old id carry `legacy_id` (for example `CG-SEC-001`).

- [ ] **Step 1: Write failing tests** `test_rule_catalog_is_big_enough_and_unique` and one vector file per provider group.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_secretscan_rules.py -q`. Expected: FAIL (catalog too small, vectors without rules).
- [ ] **Step 3: Author the rules and vectors.** Positive vectors are synthetic strings built to the documented format, never real credentials. Where the exact format is uncertain, narrow the regex to what is certain and mark `confidence = "potential"`; note it in the ledger.
- [ ] **Step 4: Run** the same command. Expected: PASS including the ReDoS guard for every rule.
- [ ] **Step 5: Commit** `git commit -m "Add the provider secret rule set with vectors"`.

### Task 4: The detection core

**Files:**
- Create: `backend/app/secretscan/detect.py`
- Test: `backend/tests/test_secretscan_detect.py`

**Interfaces:**
- Consumes: `RULES`, `Rule`.
- Produces: `@dataclass(frozen=True) class Hit` with `rule_id, legacy_id, description, line: int, column: int, length: int, severity: str, confidence: str, via: str` (`""`, `"base64"`, `"hex"`, `"url"`), plus `value: str = field(repr=False)` (in memory only; a test asserts `value` never appears in `repr(hit)`); `scan_text(path: str, text: str, rules: Sequence[Rule] = RULES, *, max_line_chars: int = 4000) -> ScanOutcome` where `ScanOutcome` has `hits: list[Hit]` and `skipped_long_lines: int`.

Behavior: lowercase the line once and run a rule's regex only when one of its `keywords` is a substring (a file-level keyword check first); `path` regex restricts a rule; the secret group value must pass the entropy gate, stop words, the rule's `allow` regexes, the existing placeholder test (moved here from `codeguard/secrets.py`, which re-exports it), the published-example list (`AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, the Stripe docs `sk_test_` and `sk_live_` examples) and the repeated-character fill test; PEM private-key rules match across lines (`re.DOTALL` over the file text for the block form), reporting the line of the header, with a header-only match at confidence `potential` and a header-plus-body-plus-footer match at `probable`; tests and fixtures paths are downgraded to `low`/`needs_review` as `classify` does today; lines longer than `max_line_chars` are counted in `skipped_long_lines`.

- [ ] **Step 1: Write failing tests** for: keyword prefilter (a rule is not even tried on text without its keyword: spy on `Pattern.search` via a wrapper rule); entropy gate; stop words; each placeholder and published example from Review Focus; full PEM block with LF and with CRLF; PEM header only; PEM inside a JSON string with `\n` escapes; a public key block yields nothing; test-path downgrade; long-line skip counted; `repr(hit)` contains no secret; and a throughput test (1,000 files of 2,000 lines of ordinary code scan in under 10 s).
- [ ] **Step 2: Run** `python -I -m pytest tests/test_secretscan_detect.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `detect.py` per the behavior above.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add the secret detection core with prefilter, gates and PEM blocks"`.

### Task 5: Decoding and offline validators

**Files:**
- Create: `backend/app/secretscan/decode.py`, `backend/app/secretscan/validators.py`
- Modify: `backend/app/secretscan/detect.py` (call both)
- Test: `backend/tests/test_secretscan_decode.py`, `backend/tests/test_secretscan_validators.py`

**Interfaces:**
- `decode.candidates(line: str) -> list[tuple[str, str, int]]`: `(decoded_text, via, offset_in_line)` for base64 segments of at least 24 characters, hex segments of at least 40, and percent-encoded runs, each decoding to valid UTF-8 text with at least 90 % printable characters; decoded text is itself scanned once more (depth 2 total); at most 20 candidates per line and 64 KiB decoded per file, otherwise a warning counter.
- `validators.check(name: str, value: str) -> str` returning `"valid"`, `"invalid"` or `"unknown"`: `github-checksum` (new-format tokens end in a 6-character base62 CRC32 of the 30-character body), `npm-checksum` (same scheme), `jwt-structure` (three segments, header and payload decode to JSON objects, header has `alg`), `aws-key-id-shape`. An `"invalid"` verdict demotes the hit to `potential`/`needs_review` and never drops it (a validator mistake must not hide a real secret); `"valid"` raises a `potential` hit to `probable`.

- [ ] **Step 1: Write failing tests**: a Kubernetes `Secret` manifest whose `data:` value is the base64 of a GitHub token is found with `via == "base64"` at the line of the encoded value; a hex-encoded token; a URL-encoded `password%3D…` query; nested base64 of base64 is found at depth 2 but not depth 3; a base64 image blob produces no hit and no excessive time (100 KB under 1 s); `validators` accept a token built by the same documented scheme in the test (CRC32 of the body, base62, left-padded to 6) and reject one with a flipped body character; a JWT with non-JSON segments is `invalid`; a hit with an `invalid` verdict still appears, demoted.
- [ ] **Step 2: Run** the two test files. Expected: FAIL.
- [ ] **Step 3: Implement** decoding and validators; wire the rule field `validator` through `detect.scan_text`.
- [ ] **Step 4: Run** both files plus `tests/test_secretscan_detect.py`. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Scan decoded values and add offline structural validators"`.

### Task 6: Ignore files and inline allow

**Files:**
- Create: `backend/app/secretscan/ignore.py`
- Test: `backend/tests/test_secretscan_ignore.py`

**Interfaces:** `IgnoreSet.load(root: Path) -> IgnoreSet` reading `.gitleaksignore` (lines `path:rule-id:line` and `commit:path:rule-id:line`, `#` comments) and `.kavachignore` (the same syntax plus `path:rule-id` for a whole file and `path/**` globs for paths); `IgnoreSet.suppresses(path: str, rule_id: str, line: int, commit: str = "") -> bool`; `IgnoreSet.problems: list[str]` for malformed lines; `inline_allowed(line_text: str) -> bool` true when the line contains `kavach:allow` or `gitleaks:allow`. Suppressed hits are counted and reported in the engine summary (never silent).

- [ ] **Step 1: Write failing tests** per Review Focus: an entry silences only its path, rule and line; a bare `*` or empty rule field is a problem, not "ignore all"; Windows paths and `./` prefixes normalize; inline allow affects only its own line; a commit-scoped entry does not silence the same text at HEAD.
- [ ] **Step 2: Run** `python -I -m pytest tests/test_secretscan_ignore.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `ignore.py`.
- [ ] **Step 4: Run** the same command. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Support .gitleaksignore, .kavachignore and inline allow markers"`.

### Task 7: Wire the core into both engines and git history

**Files:**
- Modify: `backend/app/codeguard/secrets.py`, `backend/app/codeguard/gitlog.py`, `backend/app/scanners/repo_scan/secrets_scanner.py`, `backend/app/scanners/repo_scan/secrets_rules.py`
- Test: existing `tests/test_codeguard_secrets.py`, `tests/test_repo_scan_secrets.py`, the history tests (unchanged and green), plus new `backend/tests/test_secretscan_integration.py`

**Interfaces:** consumes `scan_text`, `IgnoreSet`. `codeguard.secrets.analyze` and `scan_text` produce the same `EngineFinding` shape; rule ids come from `legacy_id` when set, else `KV-<rule id>`; the finding gains `extra["decoded_via"]`, `extra["validator"]`, and the engine summary reports ignored and long-line-skipped counts. The repo-scan engine keeps `SecretFinding` (no value field), `Severity.HIGH`-class mapping and its rule ids for old rules, and gains the new rules. `gitlog.analyze` uses the core for added lines and reports commit, author, date, path, diff line and fingerprint exactly as before, plus `since_ref` (validated against `^[A-Za-z0-9._/@^~-]{1,200}$`, passed through the existing sanctioned process adapter) so a scan can cover only `since_ref..HEAD`.

- [ ] **Step 1: Write failing integration tests**: a repository containing one credential per provider group is scanned through `run_scan(root, ["secrets"])` and through the repo-scan `scan()` and both report it; the old ids are still used for the old classes; a `.gitleaksignore` entry removes one finding and the summary says 1 ignored; a history log text containing a secret added in one commit and deleted in the next reports the commit and marks it `removed_later`; `since_ref` is rejected with `ValueError` when it contains `;`, a space or `--`; an engine-level test that no finding, log record or `repr` contains the secret value (scan the captured text of all of them).
- [ ] **Step 2: Run** `python -I -m pytest tests/test_secretscan_integration.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the adapters; remove the duplicated pattern tables from the two engines (keep their public names as thin re-exports where other modules import them: `PATTERNS`, `TEST_PATH`, `classify`, `fingerprint`).
- [ ] **Step 4: Run** the three existing secrets/history test files and the integration file. Expected: PASS with no edits to the existing assertions (any needed edit is a ledger ruling).
- [ ] **Step 5: Commit** `git commit -m "Use the secret detection core in CodeGuard, the repository scan and git history"`.

### Task 8: Benchmark, false-positive and performance gates

**Files:**
- Modify: `backend/scripts/bench/datasets.py` (extend the seeded generator), `backend/tests/test_bench_datasets.py`
- Create: `backend/tests/test_secretscan_gates.py`

**Interfaces:** `seed_secrets_repo(dest, seed)` now plants about 40 secrets across at least 25 providers built independently of the rule vectors, plus encoded variants (a Kubernetes Secret, a base64 value, a URL-encoded value), a multi-line PEM block, and 25 decoys (documentation examples, placeholders, hashes, UUIDs, base64 images, lockfile integrity hashes), and returns the key.

- [ ] **Step 1: Write failing tests** `test_seeded_secrets_recall_and_precision_gate` (recall ≥ 0.95 and precision ≥ 0.95 for Kavach on seed 1 and seed 2), `test_own_source_scans_clean` (CodeGuard's secrets engine over `backend/app` and `frontend/src` reports zero findings above `low` confidence `needs_review`; fixture paths excluded), and a slow `test_secret_scan_speed` (200 MB across 50,000 synthetic files scanned in under 120 s; `-m slow`).
- [ ] **Step 2: Run** `python -I -m pytest tests/test_secretscan_gates.py -q`. Expected: FAIL until the generator is extended; the own-source test may expose false positives to fix first (add allow patterns or tighten rules, each with a negative vector).
- [ ] **Step 3: Extend** the generator and fix what the gates expose.
- [ ] **Step 4: Run** the gates, then `python scripts/bench_cli.py --seed-secrets --areas secrets --tools kavach` and the slow test with `-m slow -s`; record numbers.
- [ ] **Step 5: Re-record** `tests/bench_baseline.json` and commit `git commit -m "Extend the seeded secrets benchmark and add false-positive and speed gates"`.

### Task 9: Documentation and decisions

**Files:**
- Create: `docs/SECRET_SCANNING.md`
- Modify: `TBD_DECISIONS.md`, `docs/LIMITATIONS.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/BENCHMARK.md`

- [ ] **Step 1: Write `docs/SECRET_SCANNING.md`**: the rule file format with an example and how to add a rule (and its vectors), the provider list, entropy/placeholder behavior, decoding limits, the validators and why a bad checksum demotes rather than drops, ignore files and inline allow, history options, what is never done (no liveness verification, no value storage), measured numbers (benchmark, own-source scan, speed).
- [ ] **Step 2: Record decisions** in `TBD_DECISIONS.md`: one shared core (no more duplicate pattern tables); rules as strict TOML data; no liveness verification ever, offline validators only and demote-not-drop; Gitleaks-compatible ignore syntax; operator-supplied rule files deferred (a data-dir rules file needs its own security review); archive (zip/tar) scanning deferred.
- [ ] **Step 3: Update** `docs/LIMITATIONS.md`, `docs/IMPLEMENTATION_STATUS.md` and `docs/BENCHMARK.md` (new baseline numbers, extended dataset).
- [ ] **Step 4: Commit** `git commit -m "Document secret scanning and record the Phase 3 decisions"`.

---

## Closing checks (run after Task 9, before the review package)

- `poetry run ruff check .` exits 0 (check the exit status directly).
- Full suite once in the background without a timeout wrapper: expected 0 failed.
- The 49-corpus check if `CODEGUARD_CORPORA` is available; otherwise say it was not run.

## Exit gate

Seeded benchmark recall and precision both at least 95 % (seeds 1 and 2); the product's own source scans clean; every rule has vectors and passes the ReDoS guard; existing secrets and history tests pass unchanged; no secret value in any output.

## Deliberately not in this phase

Liveness verification of credentials (needs network; never), archive (zip/tar/jar) scanning, operator-supplied rule files, secret scanning of binary formats, and a UI for ignore management.
