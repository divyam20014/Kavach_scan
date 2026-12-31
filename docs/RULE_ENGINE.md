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
* Whitespace, line breaks and comments do not matter, and neither does the quote style of a plain string (`"a"` matches `'a'`). Operators do (`==` is not `!=`).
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

* An assignment from an expression that contains a source or a tainted variable taints the target (names, `a.b` paths, destructuring, subscripted targets taint their base). A write to one key (`data['x'] = 1`) does not clear the rest of the container; the name after a dot or a keyword-argument name is not a variable.
* Operators, string formatting, calls and method calls pass taint from their operands to their result.
* A sanitizer match clears the expression it wraps; assigning an untainted value clears a variable.
* `if`/`switch` branches merge by union; `try` merges the exception path (a handler may run after any statement of the body); loops run twice.
* A function defined inside another starts with the variables that were tainted where it is defined, so a callback sees its caller's tainted values.
* Code nested more than 200 blocks deep is not analysed for taint; the file is reported as skipped for that rule.
* A sink match is a finding when one of its bound metavariables (or, with none, any part of it) is tainted, looking only at the call's arguments or the assigned value, never at the receiver. A parametrised call such as `cursor.execute(sql, (user,))` is clean because only the first bound argument is checked.
* The finding's trace lists the source line, each assignment on the way and the sink.

Not supported: propagator patterns, field-sensitive tracking, and `autofix`.

## Cross-function taint

`analyze(files, rules, checkpoint, cross_function=True)` runs in two passes. Pass 1 summarises every function of every taint rule: which parameters reach a sink inside it, which flow to its return value, and whether it returns a source's value whatever it is given. Pass 2 matches as before, and a call to a summarised function carries taint as its summary says: a tainted argument at a sink parameter is a finding at the call, with the callee's steps appended (a step in another file carries that file's path). `cross_function=False` gives the Phase 4 behaviour exactly.

What is resolved: a bare name defined once in the same file; `self.method(...)`/`this.method(...)` to `Class.method`; a name bound by an import that points at a file in the scan (`from pkg.mod import f`, `import pkg.mod as m` then `m.f()`, `from . import mod`, JavaScript `import { f } from './x'`, `const { f } = require('./x')`, `import * as m`), found by module path, trying `.py`, `__init__.py`, `.js`, `.ts`, `.tsx`, `.jsx` and `index.*`. Arguments map by position (stopping at a starred argument or parameter) and by keyword.

What is not: a name defined more than once in a file (ambiguous: no call resolves to it), a name that exists only in an unrelated file, a package `__init__` re-export, default imports, a module outside the scan, callbacks passed as arguments, class hierarchies and dynamic dispatch (`obj.method()` on an unknown object), and calls through more than `MAX_CALL_DEPTH` (4) functions. A sanitizer inside a helper clears the value, as it does inline.

Limits: summaries are computed only for files that could hold a source or sink of the rule, the files they import (up to four levels) and the files that import them; at most 20,000 summaries per scan, 12 parameters per function; a function nested over 200 blocks is skipped. The engine adds a warning line `N function summaries; M files not summarised (...)` and says when the limit was reached. Fingerprints of findings that go through a call include the call steps, so two callee sinks on one line stay distinct.

## Limits and safety

* Each rule/file pair has a budget of 1,000,000 steps and 2 s; a file as a whole gets 20 s of rule time (summaries and rules together) and 5 s of parsing. A file over 1 MiB is not parsed. The syntax tree is indexed once per file, so a rule only visits nodes of its own pattern's type. Everything skipped is counted in the engine's warnings (with the reason) and listed in the run result, never dropped silently. An unexpected error in one rule loses only that rule's results for that file.
* The matcher walks the tree iteratively, so very deep or very wide expressions cannot overflow the stack; the taint pass limits block nesting to 200 levels.
* A file with syntax errors is still matched on the parts that parse. A BOM and CRLF line endings are handled.
* A credential that appears in a matched line, anchor or trace is shown as `[REDACTED]`; text is masked in full before it is shortened, and a line of 8,000 characters or more is not shown at all.
* The fingerprint of a finding includes the enclosing function or class and a counter for identical statements inside it, so two different flaws with the same text stay separate findings.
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
| `ts-insecure-random-secret` | typescript | pattern | medium | CWE-338 | Math.random is not cryptographically secure; do not use it for secrets |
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
