# Rule engine

The `rules` engine of CodeGuard runs pattern rules written as code. A rule is data in a YAML file: it names a code shape with placeholders, and the engine finds that shape in Python, JavaScript and TypeScript files by matching it on a real syntax tree (tree-sitter), not on text. Findings carry the id `KV-R-<rule id>` and run beside the other engines; nothing is replaced.

There is no network access anywhere in this engine: the grammars come from the installed `tree-sitter-*` wheels, rules are read from disk, and no rule or parser is ever downloaded. Tests assert this.

## Rule file format

A file has one key, `rules`, a list. Unknown keys are errors that name the file, the rule and the key.

```yaml
rules:
  - id: py-weak-hash
    message: MD5 or SHA-1 is not collision resistant.
    severity: medium            # critical | high | medium | low | informational
    confidence: probable        # probable | potential (never "confirmed")
    languages: [python]         # python | javascript | typescript
    patterns:
      - pattern: hashlib.$A(...)
      - metavariable-regex:
          metavariable: $A
          regex: ^(md5|sha1)$
    metadata:
      cwe: [327]
      owasp: ["A02:2021-Cryptographic Failures"]
      category: cryptography
      remediation: Use SHA-256 or stronger.
    fixtures:
      positive: ["hashlib.md5(data)"]
      negative: ["hashlib.sha256(data)"]
```

Rule keys: `id`, `message`, `severity`, `confidence`, `languages`, `pattern`, `patterns`, `pattern-either`, `mode`, `pattern-sources`, `pattern-sinks`, `pattern-sanitizers`, `metadata`, `paths`, `fixtures`. Give exactly one of `pattern`, `patterns`, `pattern-either` (or `mode: taint` with sources and sinks). `metadata` keys: `cwe` (numbers or `CWE-n`), `owasp`, `category`, `remediation`. `paths` keys: `include` and `exclude` (globs on the relative path; `**/dir/**` also matches `dir/...`).

`fixtures` are required: at least one `positive` example the rule must match and one `negative` example it must not. A fixture is a string (in the rule's first language) or `{language, code}`. A rule whose examples fail is refused when the pack loads, and the shipped pack is checked by a test.

A rule for `javascript` also runs on TypeScript and TSX files; a `typescript` rule runs on TSX.

## Pattern language

A pattern is code in the rule's language.

* `$NAME` matches any one expression or name and remembers its text. The same name twice must match the same text (`$X = $X`).
* `...` matches any run of arguments, parameters, statements or properties, including none. `$...ARGS` does the same and remembers the text.
* Whitespace, line breaks and comments do not matter. Operators do (`==` is not `!=`).
* A JavaScript object literal is written in parentheses, `({..., a: $X, ...})`; the parentheses are not part of the match.
* A pattern must be exactly one statement or expression and must parse in the language.

Combinators, inside `patterns` (all must hold for the same code range):

* `pattern` and `pattern-either` (any of the listed patterns); both can be nested.
* `pattern-not`: drop a match when this pattern matches exactly the same range.
* `pattern-inside` / `pattern-not-inside`: keep or drop a match by whether it lies inside code matching the pattern.
* `metavariable-regex` (`metavariable`, `regex`): the remembered text must match. Regexes with nested or stacked quantifiers are refused.
* `metavariable-comparison` (`metavariable`, `comparison`): only `$X == "text"` or `$X != "text"` (quotes around the matched text are ignored).

A `metavariable-*` clause must name a metavariable that a positive pattern of the same rule binds.

## Taint mode

`mode: taint` with `pattern-sources`, `pattern-sinks` and optional `pattern-sanitizers`. The analysis is per function and once for the file's top level, forward, in statement order:

* An assignment from an expression that contains a source or a tainted variable taints the target (names, `a.b` paths, destructuring, subscripted targets taint their base).
* Operators, string formatting, calls and method calls pass taint from their operands to their result.
* A sanitizer match clears the expression it wraps; assigning an untainted value clears a variable.
* `if`/`switch` branches merge by union; loops run twice.
* A sink match is a finding when one of its bound metavariables (or, with none, any part of it) is tainted. A parametrised call such as `cursor.execute(sql, (user,))` is clean because only the first bound argument is checked.
* The finding's trace lists the source line, each assignment on the way and the sink.

Not supported: flow between functions or files, propagator patterns, field-sensitive tracking, and `autofix`.

## Limits and safety

* Each rule/file pair has 200,000 node-or-step budget and 0.5 s; a file as a whole gets 2 s of rule time. A file over 1 MiB is not parsed. Everything skipped is listed in the engine's warnings, never dropped silently.
* The matcher and taint walk are iterative, so very deep or very wide code cannot overflow the stack.
* A file with syntax errors is still matched on the parts that parse. A BOM and CRLF line endings are handled.
* A credential that appears in a matched line, anchor or trace is shown as `[REDACTED]`.
* Findings can be silenced with the existing `.kavach` suppressions file (applied after correlation). The inline `kavach:allow` marker belongs to the secrets engine and does not apply here.

## Adding a language

Add the grammar wheel to `pyproject.toml`, add the file extensions and a loader to `app/ruleengine/grammar.py`, list the language in `RULE_LANGUAGES`/`APPLIES_TO` in `app/ruleengine/rules.py`, and add rules whose fixtures use it. A grammar that cannot be loaded disables only that language, with a warning.

## Shipped rules

The pack lives in `backend/app/ruleengine/rules/*.yaml` and is checked against its own examples, against its own source tree (no high or critical finding on this repository) and by the seeded benchmark (`docs/BENCHMARK.md`, `tests/test_ruleengine_gates.py`).

| Rule | Language | Kind | Severity | CWE | What it finds |
|---|---|---|---|---|---|
| `js-sql-injection` | javascript | taint | high | CWE-89 | Request data reaches a query call as text |
| `js-command-injection` | javascript | taint | critical | CWE-78 | Request data reaches a shell command |
| `js-dom-xss` | javascript | taint | high | CWE-79 | Untrusted data is written into the page as HTML |
| `js-ssrf` | javascript | taint | high | CWE-918 | Request data decides the URL of an outgoing request (SSRF) |
| `js-path-traversal` | javascript | taint | high | CWE-22 | Request data is used as a file path (path traversal) |
| `js-open-redirect` | javascript | taint | medium | CWE-601 | Request data decides a redirect target (open redirect) |
| `js-nosql-injection` | javascript | taint | high | CWE-943 | Request data is placed in a database query object (operator injection) |
| `js-eval` | javascript | pattern | high | CWE-95 | eval of a non-literal value runs arbitrary code |
| `js-new-function` | javascript | pattern | medium | CWE-95 | new Function compiles a string into code |
| `js-react-dangerous-html` | javascript | pattern | medium | CWE-79 | dangerouslySetInnerHTML with a non-literal value can inject script |
| `js-weak-hash` | javascript | pattern | medium | CWE-327 | MD5 or SHA-1 is not collision resistant |
| `js-tls-verification-disabled` | javascript | pattern | high | CWE-295 | TLS certificate verification is turned off |
| `js-insecure-random-secret` | javascript | pattern | medium | CWE-338 | Math.random is not cryptographically secure; do not use it for secrets |
| `js-jwt-weak-options` | javascript | pattern | high | CWE-347 | JWT signing allows 'none' or verification ignores expiry |
| `js-cors-wildcard` | javascript | pattern | medium | CWE-942 | CORS allows every origin |
| `js-hardcoded-credential-in-call` | javascript | pattern | high | CWE-798 | A literal password is passed to a connection call |
| `js-postmessage-wildcard` | javascript | pattern | low | CWE-345 | postMessage to any origin can leak data to other windows |
| `py-sql-injection` | python | taint | high | CWE-89 | SQL built from request data reaches a query call |
| `py-command-injection` | python | taint | critical | CWE-78 | Request data reaches a shell command |
| `py-ssrf` | python | taint | high | CWE-918 | Request data decides the URL of an outgoing request (SSRF) |
| `py-path-traversal` | python | taint | high | CWE-22 | Request data is used as a file path (path traversal) |
| `py-open-redirect` | python | taint | medium | CWE-601 | Request data decides a redirect target (open redirect) |
| `py-xss-unescaped` | python | taint | high | CWE-79 | Request data is marked safe or rendered as a template (XSS/SSTI) |
| `py-eval-exec` | python | pattern | high | CWE-95 | eval or exec of a non-literal value runs arbitrary code |
| `py-unsafe-deserialization` | python | pattern | high | CWE-502 | Deserializing with pickle or marshal can execute code |
| `py-yaml-unsafe-load` | python | pattern | high | CWE-502 | yaml.load without a safe loader can construct arbitrary objects |
| `py-weak-hash` | python | pattern | medium | CWE-327 | MD5 or SHA-1 is not collision resistant |
| `py-insecure-random-secret` | python | pattern | medium | CWE-338 | random is not cryptographically secure; do not use it for secrets |
| `py-tls-verification-disabled` | python | pattern | high | CWE-295 | TLS certificate verification is turned off |
| `py-debug-enabled` | python | pattern | medium | CWE-489 | Debug mode exposes an interactive console and stack traces |
| `py-hardcoded-credential-in-call` | python | pattern | high | CWE-798 | A literal password is passed to a connection call |
| `py-jwt-signature-not-verified` | python | pattern | high | CWE-347 | JWT is decoded without checking its signature |
| `py-insecure-temp-file` | python | pattern | medium | CWE-377 | tempfile.mktemp is racy and predictable |
| `py-subprocess-shell-true` | python | pattern | medium | CWE-78 | A subprocess runs through the shell |
