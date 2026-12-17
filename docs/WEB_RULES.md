# Web Scanner Rule Catalog — `vapt-web-rules` 1.4.0

> Source of truth: `backend/app/scanners/webapp/rules.py` (`CATALOG_VERSION = "1.4.0"`). This document describes it; a change to rule semantics must bump the catalog version and this file.
>
> **1.4.0** added `WEB-API-001` to `WEB-API-009` for the checklist's API, access-control, rate-limit, IP and upload points (TBD-120). They run only in a checklist scan, against URLs the operator enters.
>
> **1.3.0** added 5 rules for the security checklist (`WEB-TLS-007`, `WEB-METHOD-002`, `WEB-HOST-001`, `WEB-JS-001`, `WEB-JS-002`; TBD-119). They run only in a checklist scan.
>
> **1.2.0** turned `WEB-FILE-001` into a real check, run only by a security checklist scan (TBD-118).
>
> **1.1.0** added 5 rules (`WEB-MIXED-001`, `WEB-SRI-001`, `WEB-FORM-001`, `WEB-INFO-005`, `WEB-METHOD-001`) to widen passive/probe detection depth toward OWASP ZAP's passive-scan rule set, at the user's request — still no active injection/exploitation input (TBD-049/050 unchanged).

## Outcomes

Every check returns exactly one outcome per evaluated subject, always with a rationale:

| Outcome | Meaning |
|---|---|
| `pass` | The control was observed and is in place (e.g. "control present in 12 response(s) examined"). |
| `observation` | Noteworthy, not a weakness on its own (detected component, wildcard CORS on a public resource, escaped reflection, TLS tool protocol list). |
| `finding` | A weakness with evidence. Becomes a canonical `Finding` with sanitized evidence. |
| `skipped` | The check could not run: disabled, not in scope, tool missing, no applicable subject, or **not built in**. |
| `error` | The check tried and failed (timeout, unparseable tool output). **An error is never a pass.** |

Every rule appears in the scan's `coverage.json`; a rule with no applicable subject is listed as `skipped` with that reason.

## Safe mode by default (TBD-049, TBD-050) — active injection confirmation is opt-in (TBD-115)

- **No injection test input is sent unless explicitly opted in.** By default, SQL injection / XSS coverage comes from *passive* indicators (`WEB-REFL-001`, `WEB-DBERR-001`) and from importing a dedicated tool's results (Phase 08). A project can opt in per probe type via `ScanPolicy.active_probes.sqli_error_differential`/`xss_reflection` (both `false` by default); when on, `WEB-SQLI-001`/`WEB-XSS-001` send a small bounded number of confirmation requests per already-crawled query parameter (and, with `form_post_probes`, per non-login POST form field, never CSRF-token-like or password fields) — never a payload-fuzzing loop, never blind/time-based injection, and gated by a separate, tighter `max_active_probe_requests_per_target` budget on top of the usual scope gate. See TBD_DECISIONS.md.
- **No sensitive-file probing in an ordinary scan.** `WEB-FILE-001` is `skipped` unless the scan has `checklist: true` (TBD-118), which requests a fixed list of paths per origin and also sends the other checklist probes (`HEAD`, `TRACE`, a CORS preflight, an unknown `.invalid` Host, weak-cipher hellos). `POST`/`PUT`/`DELETE` need `checklist_write_methods: true` as well. Directory listings, debug pages and default pages are detected on pages the crawler reaches in either case.

## Rules

OWASP column: OWASP Top 10:2025 category the rule *relates to* (mapping confidence "probable"; not a 1:1 claim). Kind: `passive` = uses crawl responses only; `probe` = a few bounded benign extra requests; `tool` = external tool / catalog.

| Rule | Title | Kind | Default severity / confidence | CWE | OWASP |
|---|---|---|---|---|---|
| WEB-TLS-001 | HTTPS is not available | probe | medium / confirmed | 319 | A04 |
| WEB-TLS-002 | HTTP does not redirect to HTTPS | probe | low / confirmed | 319 | A04 |
| WEB-TLS-003 | TLS certificate is not valid for this host (expired, not yet valid, untrusted, hostname mismatch) | probe | medium / confirmed | 295 | A04 |
| WEB-TLS-004 | TLS certificate expires within 30 days | probe | low / confirmed | 298 | A04 |
| WEB-TLS-005 | Legacy TLS protocol versions offered (built-in pure-Python prober) | tool | medium / confirmed | 327 | A04 |
| WEB-TLS-006 | TLS protocol coverage (built-in prober; skipped only when there is no HTTPS origin) | tool | informational | — | A04 |
| WEB-HDR-001 | Strict-Transport-Security missing or max-age < 180 days (HTTPS only) | passive | low / confirmed | 319 | A02 |
| WEB-HDR-002 | Content-Security-Policy missing or weak (`unsafe-inline` without nonce/hash, `unsafe-eval`, wildcard/scheme-only script sources, unrestricted `object-src`) — basic check, not full CSP validation | passive | low / confirmed | 693 | A02 |
| WEB-HDR-003 | X-Content-Type-Options: nosniff missing | passive | low / confirmed | 693 | A02 |
| WEB-HDR-004 | No clickjacking protection (no CSP `frame-ancestors`, no XFO DENY/SAMEORIGIN) | passive | low / confirmed | 1021 | A02 |
| WEB-HDR-005 | Referrer-Policy missing | passive | informational | 200 | A02 |
| WEB-HDR-006 | Permissions-Policy missing | passive | informational | — | A02 |
| WEB-HDR-007 | Obsolete header in use (X-XSS-Protection enabled, Expect-CT, Public-Key-Pins) | passive | informational | — | — |
| WEB-HDR-008 | Duplicate/conflicting security headers | passive | low / confirmed | 693 | A02 |
| WEB-COOKIE-001 | Cookie set over HTTPS without Secure | passive | low / confirmed | 614 | A02 |
| WEB-COOKIE-002 | Session-like cookie without HttpOnly | passive | low / probable | 1004 | A02 |
| WEB-COOKIE-003 | Cookie without SameSite, or SameSite=None without Secure | passive | low / confirmed | 1275 | A01 |
| WEB-INFO-001 | Server/framework version disclosed in headers | passive | low / confirmed | 200 | A02 |
| WEB-INFO-002 | Debug output or stack trace (Python, Werkzeug, Django, Laravel, ASP.NET, Java, PHP, Rails signatures) | passive | medium / probable | 209 | A10 |
| WEB-INFO-003 | Default installation page (Apache, nginx, IIS, Tomcat) | passive | low / probable | 1188 | A02 |
| WEB-INFO-004 | Directory listing enabled | passive | medium / confirmed | 548 | A02 |
| WEB-FILE-001 | Sensitive file is publicly readable (content signature match) — **checklist scans only** | probe | high / confirmed | 538 | A02 |
| WEB-TLS-007 | Weak TLS cipher suites accepted (NULL, export, DES, 3DES, RC4, anonymous) — **checklist scans only** | probe | medium / confirmed | 327 | A04 |
| WEB-METHOD-002 | POST/PUT/DELETE to a nonexistent path answered with 2xx — **checklist scans with the method test on** | probe | medium / probable | 650 | A02 |
| WEB-HOST-001 | Server answers for an unknown Host name — **checklist scans only** | probe | low / confirmed | 16 | A02 |
| WEB-JS-001 | Provider-format credential in served JavaScript or HTML — **checklist scans only** | probe | high / probable | 798 | A02 |
| WEB-JS-002 | Public source map containing original source — **checklist scans only** | probe | medium / confirmed | 540 | A02 |
| WEB-API-001 | Listed API endpoint answers with no login or a made-up token — **checklist scans only** | probe | high / probable | 306 | A01 |
| WEB-API-002 | Malformed query value causes a 5xx or internal details — **checklist scans only** | probe | medium / probable | 20 | A10 |
| WEB-API-003 | User B receives user A's record or privileged response — **checklist scans only** | probe | high / probable | 639 | A01 |
| WEB-API-004 | Private response without `private`/`no-store` — **checklist scans only** | probe | medium / probable | 525 | A02 |
| WEB-API-005 | `Allow` advertises unexpected PUT/PATCH/DELETE — **checklist scans only** | probe | low / potential | 650 | A02 |
| WEB-API-006 | No rate limit observed during a burst — **checklist scans with the rate test on** | probe | medium / probable | 770 | A02 |
| WEB-API-007 | Repeated wrong passwords meet no limit or lockout — **checklist scans with the login test on** | probe | high / probable | 307 | A02 |
| WEB-API-008 | Site answers an address that should be blocked — **checklist scans only** | probe | high / probable | 284 | A01 |
| WEB-API-009 | Upload accepted without login, as `.php`, or over the size limit — **checklist scans with the upload test on** | probe | high / probable | 434 | A01 |
| WEB-REDIR-001 | Possible open redirect: a URL-valued parameter observed in a redirect to another host (destination never requested) | passive | low / potential | 601 | A01 |
| WEB-CORS-001 | Untrusted Origin reflected (with credentials: medium; without: low); `*` is an observation | probe | medium / confirmed | 942 | A02 |
| WEB-CACHE-001 | Sensitive-looking response (sets cookies / password form) without `no-store`/`private` — heuristic | passive | low / potential | 525 | A02 |
| WEB-COMP-001 | Technology component detected (headers, generator meta, asset paths, cookie names) — observation | passive | informational / per detection | — | A03 |
| WEB-COMP-002 | CVE matching against a locally imported catalog — skipped without one; never invents CVEs | tool | needs review | 1104 | A03 |
| WEB-REFL-001 | Parameter value (already present in a crawled link) reflected with unencoded `< > " '` — passive indicator, not confirmed XSS | passive | low / potential | 79 | A05 |
| WEB-DBERR-001 | Database error signature in a normally crawled response (MySQL, PostgreSQL, SQL Server, Oracle, SQLite, PDO) | passive | medium / probable | 209 | A10 |
| WEB-MIXED-001 | HTTPS page loads a script/stylesheet/image over plain HTTP | passive | low / confirmed | 319 | A04 |
| WEB-SRI-001 | Third-party `<script>`/stylesheet `<link>` has no `integrity` attribute | passive | low / probable | 353 | A03 |
| WEB-FORM-001 | A password field does not disable autocomplete (form- or field-level) | passive | low / probable | 522 | A02 |
| WEB-INFO-005 | Sensitive content in an HTML comment (private key block, internal/private IP, or a developer note referencing a credential/secret) | passive | low / probable | 615 | A02 |
| WEB-METHOD-001 | One `OPTIONS` probe per origin: TRACE/TRACK advertised is a finding (medium); PUT/DELETE/CONNECT advertised is an observation | probe | medium / confirmed | 650 | A02 |
| WEB-SQLI-001 | SQL injection confirmed by an error-differential probe (a quote, then a double quote; the error must be absent from the unmodified response) — **opt-in**, disabled by default | active | high / confirmed | 89 | A05 |
| WEB-SQLI-002 | SQL injection suggested by a boolean differential: a true condition matches the normal page, a false one changes it, and the true one is repeated — **opt-in** (`sqli_boolean_differential`) | active | high / probable | 89 | A05 |
| WEB-XSS-001 | Reflected XSS confirmed by a non-executing marker probe, classified by HTML context (text, comment, script, style, quoted/unquoted attribute) and reported only when the characters needed to break out of that context come back unencoded — **opt-in**, disabled by default | active | high / confirmed | 79 | A05 |
| WEB-REDIR-001 | Open redirect: a redirect-style parameter sent a reserved `.invalid` URL produces a 3xx `Location` or meta refresh to it; the redirect is never followed — **opt-in** (`open_redirect`) | active | medium / confirmed | 601 | A01 |

## Aggregation and deduplication

- Configuration-wide rules (headers, cookies, version disclosure, caching, transport) produce **one finding per origin (+ parameter, e.g. cookie or header name)** listing up to 20 affected URLs and the total count.
- Location-specific rules (debug page, default page, directory listing, reflection, DB error, redirect) produce one finding per URL (+ parameter).
- Fingerprint = SHA-256 of `project | rule | subject | parameter`. A later scan that observes the same fingerprint **re-observes** the existing finding (adds a source and a `reobserved` dedup event, keeps the analyst status) instead of creating a duplicate.

## Evidence

- HTTP evidence: request line + redacted request headers; response status + headers (cookie **values never stored**: `Set-Cookie (sanitized): name=[value omitted]; attributes`), and at most a 600-character body window around the matched signature. Redacted twice (scanner + storage), capped at 8 KiB per excerpt, with SHA-256 of the observed body and a truncation flag.
- TLS evidence: what the client observed (verified flag, protocol, cipher, subject/issuer CN, SAN, validity window, verification error).
- Tool evidence: tool name + captured version + parsed protocol list; the raw tool output is stored as a scan output file.

## Component detection and the CVE contract

`ComponentDetector` reports name, version (only from explicit strings), confidence, sources and evidence. `CveCatalog` (`app/scanners/webapp/components.py`) is the adapter contract a locally imported catalog implements (`catalog_id`, `catalog_version`, `updated_at`, `available`, `match(product, version) -> CveMatch[]` with `exact`/`range` match logic and the catalog's affected range). With no catalog (`NoCveCatalog`) the check is skipped; components without a version are skipped as "matching would not be defensible".
