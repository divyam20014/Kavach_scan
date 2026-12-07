# CodeGuard — Limitations

* Static analysis only. Nothing is executed. Findings are evidence-backed leads; confidence is never "confirmed".
* Interprocedural taint: Python only; calls resolve by unique name, `self.method`, or imported name. Ambiguous names are left unresolved.
* JS/TS, Java, C#, PHP: lexical, intraprocedural analysis; confidence capped at "potential".
* Authn/authz: only controls visible in the repository are seen. Gateway/proxy/ORM row-level policies are invisible; the verdict is
  "none-detected", never "absent". "No local decorator" is not treated as proof.
* Not detected: tenant isolation, session fixation, OTP expiry/replay, business-logic flaws, reflection-driven routing.
* Languages not analysed: Go, Ruby, Rust, Kotlin, Swift, C/C++, Scala (listed in coverage).
* Dependencies: depends on the locally imported advisory catalog. Parsed: requirements.txt, poetry.lock, Pipfile.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, go.mod, composer.lock, pom.xml, Gradle scripts, .csproj, NuGet lock. Only exact versions are used. Advisory matching is by catalog product name, so Maven/NuGet/Composer matches need the catalog to use the same identifiers. Parent-POM/BOM-managed versions, Gradle version catalogs and Gradle variable versions are reported as skipped.
* History: shallow clones expose only fetched commits.
* Single-operator, loopback tool: no RBAC or tenant model.
* Rule count (38 + Python taint families) is below the 100-rule target. Custom rules are regex or Python-call matchers only; patterns with nested quantifiers are refused because Python's `re` has no timeout, and the check is a shape heuristic, not a proof.
