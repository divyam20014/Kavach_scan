# CodeGuard — gaps and pending work

Written 2026-12-13, after the corpus rounds that ran from the DRF validation to the C/C++, Swift, Objective-C and Kotlin passes.
It replaces the "next gap" lists scattered through CODEGUARD_PROGRESS.md and CODEGUARD_LIMITATIONS.md as the single place to
look; those files keep the detail and the evidence. **Gap** means something the scanner should find (or should stop reporting)
and does not. **Pending** means planned product work that has not been started or is only partly built.

## 1. Closed in this stretch (for reference)

DRF serializer analysis (CG-DRF-001/002), vendored JavaScript libraries matched against the advisory catalog, bundled and minified
code skipped, mass assignment in six languages and then graded by the bound model (CG-MASS-001), NodeGoat and two NestJS apps
(handler joins, guards written below the verb, request DTOs CG-NEST-001, injected-service resolution, spawn/doT/XPath/`@Redirect`
sinks), stored XSS for JS/TS and server-side templates, escape-aware stored XSS, Rust (warp, iron, Rocket, sockets, XPath, validator
guards, CORS) and Scala (Play, Ebean, XPath, helper functions that return request data, `match` binding), JWT `none` acceptance
(CG-JWT-001), hard-coded cryptographic keys (CG-CRYPTO-010), catalog product-name aliases, a C/C++ buffer-overflow class
(CG-LX-BOF), file-sourced taint for literal paths in Rust, Kotlin false positives, test-file routes and CocoaPods/Carthage skipped.
Later the same day: 49-corpus regression check, C/C++ memory safety (format string, integer overflow, out of bounds, use-after-free, double free, zip-slip) and hand-written server routes, model-aware mass assignment, iOS rules and URL-handler taint, JS/TS prototype pollution / ReDoS / e-mail header injection, vendored-tree and example-directory handling, and a 13x faster call-summary pass.

## 2. Gaps: detection

| Area | Gap | Evidence |
| --- | --- | --- |
| C / C++ | Memory safety is covered for the patterns that are visible in one function (unbounded copies, format strings, input-sized allocations, input lengths and indexes, use-after-free and double free). Not covered: use-after-free across threads or through stored pointers (a function that frees its parameter is followed), type confusion, an out-of-bounds read of a fixed record, heap overflows caused by a size estimator that disagrees with the code that fills the buffer, races (`/tmp` files, TOCTOU), and `new`/`delete` ownership through smart-pointer misuse. Zip-slip is found for miniz, minizip, libarchive, kuba--/zip and libzip. | damn-vulnerable-web-server: 7 of the 14 planted bugs reported (see LIMITATIONS). |
| C / C++ | Route inventory covers cpp-httplib, Crow, Drogon, Pistache, Oat++ and hand-written `strcmp` dispatchers and function-pointer tables; libmicrohttpd, mongoose (`mg_http_match_uri`), CivetWeb, Wt and routers that dispatch on an `std::map<std::string, handler>` filled at run time are not read; dispatcher routes carry no HTTP method. | DVWS has 11 entry points, mongoose 0. |
| Swift / Objective-C | iOS categories are covered by rules (UserDefaults secrets, keychain accessibility, ATS, certificate validation, UIWebView, WKWebView file access, local-authentication result, pasteboard, weak CommonCrypto, file protection, cleartext URLs, URL-scheme handlers). Not covered: jailbreak and anti-debug checks, binary protections, certificate pinning bypasses, secrets left in memory or snapshots, anything only visible at run time; a UserDefaults write is judged by names only. | DVIA 1 to 13 findings, DVIA-v2 5 to 14, iGoat-Swift 11 to 19. |
| Swift (Vapor) | Recall was measured on one fixture written for the purpose (19 planted bugs, all reported); no independent vulnerable Vapor application exists to confirm it, and Leaf templates are only checked by one rule (CG-SAST-014, unescaped output); route groups registered through `register(collection:)` are followed, groups built by other means are not. | `backend/tests/codeguard_fixtures/vapor_shop`. |
| Kotlin | Recall was measured on two fixtures written for the purpose (a Ktor and a Spring-Kotlin shop, 39 planted bugs, all reported, no safe twin reported) but not on a backend written by someone else; coroutine data flow across helpers is not followed (Spring Data derived queries take bound parameters, so there is no injection to find in them). | `backend/tests/codeguard_fixtures/`. |
| Rust | Hard-coded `age` and `camellia` keys (4 of the benchmark's 10 key programs); file reads other than a literal path are not sources; SQL built in one function and run in another is found only when the callee name is unique. | `rust-benchmark1` suite. |
| JS / TS | Stored taint matches fields by name across the repository; ORM calls that take the whole body (`Model.create(req.body)`) name no field and are not recorded; escapes applied in an unresolved helper are not seen. | NodeGoat memos found; design limits listed in CODEGUARD_LIMITATIONS. |
| JS / TS | Prototype pollution, ReDoS and e-mail header injection are covered (CG-LX-PROTO, CG-INJ-004, CG-LX-REDOS, CG-DOS-002, CG-LX-MAIL). Not covered: patterns held in a database or configuration, header injection through a raw `headers` map, LDAP injection through query strings built for another service, CSRF tied to application logic. | BrokenCrystals documented issues. |
| JS / TS (browser) | DOM XSS, client-side redirects and `eval` from URL, storage and postMessage sources are covered for Angular and React (Juice Shop 9 sites, BrokenCrystals 2). React props are followed from `<Comp attr={expr} />` into the component (single-parameter function components, by unique name). Not covered: Angular values shared through services and `model()` signals, Context, wrapped components (`memo`, `forwardRef`), class components, `{...rest}` spreads, CSS injection, Vue single-file components, framework stores, taint through component fields across lifecycle hooks. | Juice Shop frontend, BrokenCrystals client. |
| NestJS | `PartialType`/`OmitType`/`PickType` composition, DTOs from packages and `any` bodies are not read; a global guard that is itself a no-op, or skipped by a custom decorator, is not modelled. | CG-NEST-001 limits. |
| Mass assignment | Rails `attr_accessible`, Eloquent `$casts`/`$hidden`, Django model forms outside DRF, Spring `@InitBinder` allow-lists and a controller that overwrites the attribute after binding are not read; the privileged-name list does not know domain fields (`isPremium`, `discount`). | CG-MASS-001 limits. |
| Scala | Helpers returning anything other than a string-like value are not sources; Scala XXE on a request body (`DocumentBuilder.parse`) is not detected; Play routes only from `conf/routes`. | HelloShiftLeft. |
| JWT | Covered: `none`, disabled verification, disabled expiry/audience/issuer checks, decode without verify, mixed algorithm families, guessable and fallback secrets, header-selected keys, Go method pinning, `kid` into SQL (JS/TS). Not covered: `kid` into a file path or command outside JS/TS, a decode in a file that also verifies, missing `exp` at signing time, long-lived tokens, refresh-token reuse. | BrokenCrystals, Juice Shop, damn-vulnerable-nestjs. |
| Crypto | Keys defined in another file, assembled from literals or read from a checked-in file are not seen; only constructor-level literals. | CG-CRYPTO-010 limits. |
| Dependencies | Catalog matching is by product name; a catalog that uses CPE strings or vendor display names does not match; no bundled advisory data (operator import only). | Matcher design. |
| Business logic | Auto-generated REST endpoints are not modelled. Flows split across helpers are followed only through calls that resolve to one repository function (2026-12-14); a check and an update in two different callees, or linked only through a queue, event or the database, are not seen. | M24 notes. |
| Interprocedural | Calls through objects, interfaces, overrides, callbacks and closures stored in variables are not followed; four call levels at most for the lexical languages. | `call_graph` limitations. |
| Go | Routes through struct-field handlers and slice-literal route tables are joined (2026-12-14); tables built with `append`, tables reached through another package's alias and wrapped handlers in tables are not. | Go validation notes. |
| PHP | Script-per-URL pages, includes and self-guards are routes; Blade raw output of controller variables, request-filled attributes and the request is reported. Not covered: front-controller routing by `$_GET['page']`, `.htaccess` conditions and access rules (rewrites are read), WordPress hooks, `@include`/`@extends` data flow, view composers, Livewire/Inertia, `{{ }}` inside `<script>`. | DVWA 0 to 47 entry points; Laravel CTF 2 stored XSS. |
| Android | Follow-ups from the Android passes (component export analysis beyond the manifest, WebView bridges in Kotlin). | PROGRESS.md. |

## 3. Gaps: precision (things reported that should not be, or are over-graded)

- NoSQL injection on `findOne({ email })` for a string parameter is reported on ORMs where the value is almost always a scalar
  (3 findings on BrokenCrystals); it is plausible with a JSON body but low confidence.
- Declaration-level findings (CG-MASS-001, CG-NEST-001, CG-DRF-001/002) do not follow the service: a service that overwrites the
  attribute is still reported.
- Vendored trees under `third_party/`, `extern/`, `contrib/` and similar names are skipped, but a vendored copy under another name (`lib/`, `deps/`, a renamed fork) still produces findings in library code.
- Unbounded `sscanf("%[^...]")` is reported in mature libraries (mongoose SSI), where the surrounding buffer sizes make it benign.
- Routes in directories named `example(s)`, `sample(s)`, `demo(s)`, `benchmark(s)` and the like (top level or one level down) are inventoried but not reported for missing authentication; a real application kept in such a directory loses those findings, and a sample whose directory has another name is still reported.

## 4. Validation status by language and framework

| Language / framework | Corpora run | State |
| --- | --- | --- |
| Python (Flask, Django, DRF) | PyGoat, django.nV, SecureBank, VVDA | validated |
| JavaScript / TypeScript (Express, NestJS) | Juice Shop (14/15 key), NodeGoat, BrokenCrystals, damn-vulnerable-nestjs | validated |
| Java (Spring, servlets) | WebGoat, VulnerableApp, Hello-Java-Sec, Javulna, Vulnado, JavaCoffeeShop, Terracotta Bank | validated (second pass 2026-12-14, five independent applications) |
| C# (ASP.NET) | WebGoat.NET, dvcsa, vcoreapp | validated (small apps) |
| PHP (Laravel, plain) | Laravel CTF, DVWA | validated; Blade and script-per-URL partial |
| Ruby (Rails) | RailsGoat | validated (one app) |
| Go | vuLnDAP, go-test-bench | validated (small) |
| Rust | 17 repositories incl. a 24-program benchmark | validated; gaps in section 2 |
| Scala (Play) | HelloShiftLeft, play-webgoat, Play samples | validated; gaps in section 2 |
| Kotlin (Android) | Goatlin, InsecureShop | validated |
| Kotlin (Spring, Ktor) | Ktor samples, PetClinic, two written fixtures | precision on real code, recall on fixtures only |
| C / C++ | DVWS, CGI login, buffer-overflow demo, mongoose, cpp-httplib | second pass; single-function memory-safety classes and dispatcher routes done, cross-function lifetime bugs missing |
| Swift / Objective-C | DVIA, DVIA-v2, iGoat-Swift, Swift.nV, Vapor template | second pass; iOS rules and URL-handler taint done, no injection-class corpus, run-time categories missing |

## 5. Pending (planned, not built or partly built)

1. Image-layer scanning (container engine reads Dockerfiles only).
2. Licence policy checks on the SBOM.
3. Git-host connectors (GitHub, GitLab, Bitbucket): pull-request comments and status checks, scheduled and incremental scans.
4. 7z and rar uploads.
5. Patches beyond the five existing fixers.
6. Performance measurement on a genuinely idle host (earlier runs were taken with Docker Desktop, an editor and a browser open).
7. Corpus regression check in CI: the workflow exists (`.github/workflows/codeguard-corpus.yml`, weekly and on demand, GitHub Actions) but has not run yet; the first run will show whether the runner's time limit (120 minutes) and the cache are enough for the 49 corpora, and the baseline was recorded on Windows, so a different line-ending or path handling on Linux may show up as differences to investigate.
8. An independently written vulnerable Kotlin Spring/Ktor backend, Swift/Vapor server and Objective-C server-side example for
   recall measurement; none was found, so the fixtures under `backend/tests/codeguard_fixtures/` stand in for them.
9. Validation of route reachability on further non-Express repositories (Rust, Scala, C/C++ route inventories are shallow).

## 6. Corpus regression check (built 2026-12-13)

`backend/scripts/codeguard_corpus_check.py` scans the pinned corpora with the full engine and compares the result with
`backend/tests/codeguard_corpus/baseline.json` (findings in total and per rule, entry points, attack paths, failed engines, and
the Juice Shop injection key, which must stay at 14 of 15). `manifest.json` pins each of the 65 corpora to a URL and a full commit
and lists `must_find` items, known true positives that must never disappear (for example the NodeGoat memo stored XSS, the
BrokenCrystals `none` validators, the RailsGoat `permit(:admin)`, the Rust XPath lab). Any difference is printed and the exit
status is 1; `--update` accepts a deliberate change and refuses to while a `must_find` item is missing. `--fetch` clones missing
corpora at the pinned commit (a shallow fetch; the code is never built or run). The check is opt-in: set `CODEGUARD_CORPORA` to
the folder of corpora, otherwise the pytest wrapper is skipped. Run it before and after any change to a taint spec, a route
reader or a rule.

    python -I scripts/codeguard_corpus_check.py --corpora D:/corpora          # compare
    python -I scripts/codeguard_corpus_check.py --corpora D:/corpora --update # accept
