# CodeGuard — Limitations

* Repository sources: local path, https clone (branch, tag or full 40-character commit id; a host that refuses to serve a bare commit id fails the scan), or an uploaded .zip. Abbreviated commit ids are treated as names. A ref cannot be applied to a local path (the checkout is never switched). Uploaded archives skip files over 10 MB and names Windows cannot create; both are listed. Uploaded sources are not included in project backups.
* Static analysis only. Nothing is executed. Findings are evidence-backed leads; confidence is never "confirmed".
* Interprocedural taint: Python only; calls resolve by unique name, `self.method`, or imported name. Ambiguous names are left unresolved.
* JS/TS, Java, C#, PHP: lexical, intraprocedural analysis; confidence capped at "potential".
* Authn/authz: only controls visible in the repository are seen. Gateway/proxy/ORM row-level policies are invisible; the verdict is
  "none-detected", never "absent". "No local decorator" is not treated as proof.
* Tenant isolation, session fixation and one-time-code handling: heuristic rules only (catalog 2026.12.1). They flag a tenant id read from the request, an unscoped object lookup by request id, a login that stores identity in the session without rotating it, and a code check with no visible expiry or attempt limit. They infer a missing control from absent code, can miss controls implemented elsewhere (middleware, base classes, gateways) and can flag code that is protected elsewhere, so they are `needs_review`. Not detected: actual cross-tenant data access, OTP replay, business-logic flaws, reflection-driven routing.
* Languages not analysed: Go, Ruby, Rust, Kotlin, Swift, C/C++, Scala (listed in coverage).
* Dependencies: depends on the locally imported advisory catalog. Parsed: requirements.txt, poetry.lock, Pipfile.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, go.mod, composer.lock, pom.xml, Gradle scripts, .csproj, NuGet lock. Only exact versions are used. Advisory matching is by catalog product name, so Maven/NuGet/Composer matches need the catalog to use the same identifiers. Parent-POM/BOM-managed versions, Gradle version catalogs and Gradle variable versions are reported as skipped.
* History: shallow clones expose only fetched commits.
* Single-operator, loopback tool: no RBAC or tenant model.
* Rule count (70 + Python taint families; earlier docs said 38, the catalog held 43) is below the 100-rule target. Custom rules are regex or Python-call matchers only; patterns with nested quantifiers are refused because Python's `re` has no timeout, and the check is a shape heuristic, not a proof.
