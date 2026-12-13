# CodeGuard fixture applications

Small intentionally vulnerable server applications in Kotlin (Ktor, Spring) and Swift (Vapor). They exist to measure how well
the scanner finds the bug classes it claims to find in idiomatic code for frameworks where no public vulnerable-by-design
application could be found. They are inert source files: nothing here is built, run or imported, and they are not part of the
product. Every vulnerable line carries a `PLANT: <class>` comment and every deliberately safe twin a `SAFE: <class>` comment;
`tests/test_codeguard_fixture_apps.py` scans each application and requires a finding for every PLANT and none for any SAFE.

They were written by the scanner's author, so they measure the engines on code shaped like the frameworks' documentation, not
on code written by someone else: the real-corpus check (`scripts/codeguard_corpus_check.py`) remains the independent measure.
