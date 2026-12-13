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

## 2. Gaps: detection

| Area | Gap | Evidence |
| --- | --- | --- |
| C / C++ | Memory safety is covered for the patterns that are visible in one function (unbounded copies, format strings, input-sized allocations, input lengths and indexes, use-after-free and double free). Not covered: use-after-free across functions or threads, type confusion, an out-of-bounds read of a fixed record, heap overflows caused by a size estimator that disagrees with the code that fills the buffer, zip-slip in C (archive entry names are not sources), races (`/tmp` files, TOCTOU), and `new`/`delete` ownership through smart-pointer misuse. | damn-vulnerable-web-server: 6 of the 14 planted bugs reported (see LIMITATIONS). |
| C / C++ | Route inventory covers cpp-httplib, Crow, Drogon, Pistache, Oat++ and hand-written `strcmp` dispatchers and function-pointer tables; libmicrohttpd, mongoose (`mg_http_match_uri`), CivetWeb, Wt and routers that dispatch on an `std::map<std::string, handler>` filled at run time are not read; dispatcher routes carry no HTTP method. | DVWS has 11 entry points, mongoose 0. |
| Swift / Objective-C | No iOS-specific categories: secrets in `NSUserDefaults`/plist, `UIPasteboard`, URL-scheme and universal-link handlers, ATS exceptions, keychain accessibility, WKWebView bridges, weak biometric checks. | DVIA, DVIA-v2, iGoat-Swift, Swift.nV yield secrets-engine findings only. |
| Swift (Vapor) | Taint engine and routes are unvalidated on a vulnerable server: no deliberately vulnerable Vapor application was found. | Only a clean Vapor template was scanned. |
| Kotlin | No deliberately vulnerable Spring/Ktor backend was found, so recall is unmeasured; precision was checked on the Ktor samples and PetClinic. | Two false positives fixed. |
| Rust | Hard-coded `age` and `camellia` keys (4 of the benchmark's 10 key programs); file reads other than a literal path are not sources; SQL built in one function and run in another is found only when the callee name is unique. | `rust-benchmark1` suite. |
| JS / TS | Stored taint matches fields by name across the repository; ORM calls that take the whole body (`Model.create(req.body)`) name no field and are not recorded; escapes applied in an unresolved helper are not seen. | NodeGoat memos found; design limits listed in CODEGUARD_LIMITATIONS. |
| JS / TS | Prototype pollution, ReDoS, e-mail header injection, LDAP injection through query strings built for another service, and CSRF tied to application logic are not found. | BrokenCrystals documented issues. |
| NestJS | `PartialType`/`OmitType`/`PickType` composition, DTOs from packages and `any` bodies are not read; a global guard that is itself a no-op, or skipped by a custom decorator, is not modelled. | CG-NEST-001 limits. |
| Mass assignment | Rails `attr_accessible`, Eloquent `$casts`/`$hidden`, Django model forms outside DRF, Spring `@InitBinder` allow-lists and a controller that overwrites the attribute after binding are not read; the privileged-name list does not know domain fields (`isPremium`, `discount`). | CG-MASS-001 limits. |
| Scala | Helpers returning anything other than a string-like value are not sources; Scala XXE on a request body (`DocumentBuilder.parse`) is not detected; Play routes only from `conf/routes`. | HelloShiftLeft. |
| Crypto | Keys defined in another file, assembled from literals or read from a checked-in file are not seen; only constructor-level literals. | CG-CRYPTO-010 limits. |
| Dependencies | Catalog matching is by product name; a catalog that uses CPE strings or vendor display names does not match; no bundled advisory data (operator import only). | Matcher design. |
| Business logic | Flows split across helpers and services (check in one function, write in another) and auto-generated REST endpoints are not modelled. | M24 notes. |
| Interprocedural | Calls through objects, interfaces, overrides, callbacks and closures stored in variables are not followed; four call levels at most for the lexical languages. | `call_graph` limitations. |
| Go | Handlers stored in struct fields are not joined to routes. | Go validation notes. |
| PHP / Blade | No Blade taint (only the `{!! !!}` rule); no route inventory for script-per-URL PHP (DVWA-style). | DVWA, Laravel CTF. |
| Android | Follow-ups from the Android passes (component export analysis beyond the manifest, WebView bridges in Kotlin). | PROGRESS.md. |

## 3. Gaps: precision (things reported that should not be, or are over-graded)

- NoSQL injection on `findOne({ email })` for a string parameter is reported on ORMs where the value is almost always a scalar
  (3 findings on BrokenCrystals); it is plausible with a JSON body but low confidence.
- Declaration-level findings (CG-MASS-001, CG-NEST-001, CG-DRF-001/002) do not follow the service: a service that overwrites the
  attribute is still reported.
- `Pods`/`Carthage`/`.build` are skipped, but other vendored trees (`third_party/`, `vendor/` outside the known names, copied
  single-file libraries) still produce findings in library code.
- Unbounded `sscanf("%[^...]")` is reported in mature libraries (mongoose SSI), where the surrounding buffer sizes make it benign.
- Missing-authentication findings on example servers and sample apps are accurate but not actionable; there is no "this is a demo
  directory" heuristic beyond test folders.

## 4. Validation status by language and framework

| Language / framework | Corpora run | State |
| --- | --- | --- |
| Python (Flask, Django, DRF) | PyGoat, django.nV, SecureBank, VVDA | validated |
| JavaScript / TypeScript (Express, NestJS) | Juice Shop (14/15 key), NodeGoat, BrokenCrystals, damn-vulnerable-nestjs | validated |
| Java (Spring) | WebGoat | validated |
| C# (ASP.NET) | WebGoat.NET, dvcsa, vcoreapp | validated (small apps) |
| PHP (Laravel, plain) | Laravel CTF, DVWA | validated; Blade and script-per-URL partial |
| Ruby (Rails) | RailsGoat | validated (one app) |
| Go | vuLnDAP, go-test-bench | validated (small) |
| Rust | 17 repositories incl. a 24-program benchmark | validated; gaps in section 2 |
| Scala (Play) | HelloShiftLeft, play-webgoat, Play samples | validated; gaps in section 2 |
| Kotlin (Android) | Goatlin, InsecureShop | validated |
| Kotlin (Spring, Ktor) | Ktor samples, PetClinic | precision only, no vulnerable backend |
| C / C++ | DVWS, CGI login, buffer-overflow demo, mongoose, cpp-httplib | second pass; single-function memory-safety classes and dispatcher routes done, cross-function lifetime bugs missing |
| Swift / Objective-C | DVIA, DVIA-v2, iGoat-Swift, Swift.nV, Vapor template | first pass; no injection-class corpus, iOS categories missing |

## 5. Pending (planned, not built or partly built)

1. Image-layer scanning (container engine reads Dockerfiles only).
2. Licence policy checks on the SBOM.
3. Git-host connectors (GitHub, GitLab, Bitbucket): pull-request comments and status checks, scheduled and incremental scans.
4. 7z and rar uploads.
5. Patches beyond the five existing fixers.
6. Performance measurement on a genuinely idle host (earlier runs were taken with Docker Desktop, an editor and a browser open).
7. Corpus regression check in CI: the harness exists (section 6) but nothing runs it automatically, because the 49 corpora are
   third-party clones (1.3 GB on disk, including the 49 corpora and their git metadata, shallow) that CI would have to fetch with `--fetch`; a scheduled job is the open item. The baseline
   also stores counts only for the corpora present when it was recorded.
8. A vulnerable Kotlin Spring/Ktor backend, a vulnerable Swift/Vapor server and an Objective-C server-side example for recall
   measurement; none was found.
9. Validation of route reachability on further non-Express repositories (Rust, Scala, C/C++ route inventories are shallow).

## 6. Corpus regression check (built 2026-12-13)

`backend/scripts/codeguard_corpus_check.py` scans the pinned corpora with the full engine and compares the result with
`backend/tests/codeguard_corpus/baseline.json` (findings in total and per rule, entry points, attack paths, failed engines, and
the Juice Shop injection key, which must stay at 14 of 15). `manifest.json` pins each of the 49 corpora to a URL and a full commit
and lists `must_find` items, known true positives that must never disappear (for example the NodeGoat memo stored XSS, the
BrokenCrystals `none` validators, the RailsGoat `permit(:admin)`, the Rust XPath lab). Any difference is printed and the exit
status is 1; `--update` accepts a deliberate change and refuses to while a `must_find` item is missing. `--fetch` clones missing
corpora at the pinned commit (a shallow fetch; the code is never built or run). The check is opt-in: set `CODEGUARD_CORPORA` to
the folder of corpora, otherwise the pytest wrapper is skipped. Run it before and after any change to a taint spec, a route
reader or a rule.

    python -I scripts/codeguard_corpus_check.py --corpora D:/corpora          # compare
    python -I scripts/codeguard_corpus_check.py --corpora D:/corpora --update # accept
