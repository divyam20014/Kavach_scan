from app.codeguard import correlate
from app.codeguard.model import EngineFinding, SourceFile, TraceStep


def mk(
    rule, engine, path="a.py", line=10, cwe=(89,), sev="high", conf="probable", trace=0, **extra
):
    return EngineFinding(
        rule_id=rule, engine=engine, title=rule, message=rule, severity=sev, confidence=conf,
        path=path, line=line, cwe=list(cwe), code=f"x{line}", anchor=f"{rule}|{line}",
        trace=[TraceStep(path, line, "note", "n") for _ in range(trace)], extra=dict(extra),
    )  # fmt: skip


def test_same_flaw_from_two_engines_merges() -> None:
    a = mk("CG-INJ-001", "injection", line=10, sev="high", trace=1)
    b = mk("KV-R-py-sql-injection", "rules", line=11, sev="critical", conf="probable", trace=3)
    out, n = correlate.merge_engines([a, b])
    assert n == 1 and len(out) == 1
    w = out[0]
    assert w.severity == "critical" and len(w.trace) == 3
    assert "CG-INJ-001" in w.extra["also_reported_as"] or w.rule_id == "CG-INJ-001"
    assert set(w.extra["merged_engines"].split(",")) == {"injection", "rules"}


def test_two_flaws_stay_separate() -> None:
    out, n = correlate.merge_engines([mk("A", "injection", line=10), mk("B", "rules", line=20)])
    assert n == 0 and len(out) == 2


def test_different_cwe_and_file_stay_separate() -> None:
    assert len(correlate.merge_engines([mk("A", "injection"), mk("B", "rules", cwe=(78,))])[0]) == 2
    assert (
        len(correlate.merge_engines([mk("A", "injection"), mk("B", "rules", path="b.py")])[0]) == 2
    )


def test_same_engine_pairs_are_not_merged_here() -> None:
    out, n = correlate.merge_engines([mk("A", "rules", line=10), mk("B", "rules", line=11)])
    assert n == 0 and len(out) == 2


def test_chain_of_three_engines_merges_into_one() -> None:
    out, n = correlate.merge_engines(
        [mk("A", "injection", line=10), mk("B", "rules", line=11), mk("C", "sast", line=12)]
    )
    assert n == 2 and len(out) == 1
    assert set(out[0].extra["merged_engines"].split(",")) == {"injection", "rules", "sast"}


def test_lone_finding_is_untouched() -> None:
    f = mk("A", "rules")
    fp = f.fingerprint
    out, n = correlate.merge_engines([f])
    assert n == 0 and out == [f] and f.fingerprint == fp and "also_reported_as" not in f.extra


def test_findings_without_a_class_are_never_merged() -> None:
    out, _ = correlate.merge_engines([mk("A", "x", cwe=()), mk("B", "y", cwe=())])
    assert len(out) == 2


def test_correlate_counts_merged_duplicates() -> None:
    res = correlate.correlate([mk("A", "injection"), mk("B", "rules", line=11)], [], [])
    assert len(res.findings) == 1 and res.duplicates_merged == 1


def test_inline_ignore_ids_are_case_insensitive() -> None:
    sf = SourceFile(
        "a.py", "python", "# codeguard: ignore kv-r-py-eval-exec -- reviewed\neval(x)\n", 60
    )
    f = mk("KV-R-py-eval-exec", "rules", line=2, cwe=(95,))
    res = correlate.correlate([f], [], [sf])
    assert res.findings == [] and len(res.suppressed) == 1
