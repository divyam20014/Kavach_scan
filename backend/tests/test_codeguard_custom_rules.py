"""Persistent CodeGuard custom rules: validation, versioning, rollback, audit, import/export, scanning."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.codeguard import custom_rules as cr
from app.core.settings import RuntimeSettings
from app.models.codeguard_rules import CustomRuleDefinition, CustomRuleStore
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import make_project_for, run_job

URL = "/api/codeguard/custom-rules"


def definition(rule_id: str = "CG-CUS-001", **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": rule_id,
        "name": "Internal debug token",
        "category": "information_disclosure",
        "severity": "medium",
        "kind": "regex",
        "pattern": r"\bdebug_token\s*=\s*['\"]\w+['\"]",
        "cwe": [798],
        "owasp": ["A07:2021-Identification and Authentication Failures"],
        "remediation": "Load it from the environment.",
        "fixtures": [
            {"filename": "a.py", "code": "debug_token = 'abc123'\n", "expect": True},
            {"filename": "a.py", "code": "debug_token = os.environ['T']\n", "expect": False},
        ],
    }
    return {**base, **over}


def model(**over: Any) -> CustomRuleDefinition:
    return CustomRuleDefinition.model_validate(definition(**over))


# ------------------------------------------------------------------ validation


def test_valid_definition_has_no_problems() -> None:
    assert cr.validate_definition(model()) == []


@pytest.mark.parametrize(
    ("over", "needle"),
    [
        ({"pattern": r"(a+)+$"}, "catastrophic"),
        ({"pattern": "(unclosed"}, "does not compile"),
        ({"pattern": "x*"}, "empty string"),
        ({"pattern": ""}, "needs a pattern"),
        ({"pattern": r"never_matches_anything_zzz"}, "fixture"),
        ({"unless": r"(a|b)+*"}, ""),
        ({"kind": "pycall", "call": "", "pattern": ""}, "needs a call pattern"),
        ({"kind": "pycall", "call": r"eval", "languages": ["java"]}, "Python only"),
    ],
)
def test_bad_definitions_are_rejected(over: dict[str, Any], needle: str) -> None:
    try:
        d = model(**over)
    except ValidationError:  # invalid at the schema level is also a rejection
        return
    problems = cr.validate_definition(d)
    assert problems and any(needle in p for p in problems), problems


def test_fixture_that_contradicts_the_rule_is_rejected() -> None:
    d = model(
        fixtures=[
            {"filename": "a.py", "code": "debug_token = 'abc'\n", "expect": True},
            {
                "filename": "a.py",
                "code": "debug_token = 'abc'\n",
                "expect": False,
            },  # same code must not both match and not match
        ]
    )
    assert any(
        "fixture" in p or "negative" in p or "expected" in p for p in cr.validate_definition(d)
    )


def test_rule_ids_must_use_the_custom_namespace() -> None:
    with pytest.raises(ValueError):
        model(rule_id="CG-SAST-001")  # cannot shadow a built-in rule


def test_a_valid_pycall_rule_works() -> None:
    d = model(
        rule_id="CG-CUS-002",
        kind="pycall",
        pattern="",
        call=r"legacy\.unsafe_load",
        category="deserialization",
        languages=["python"],
        fixtures=[
            {
                "filename": "a.py",
                "code": "import legacy\nlegacy.unsafe_load(data)\n",
                "expect": True,
            },
            {
                "filename": "a.py",
                "code": "import legacy\nlegacy.safe_load(data)\n",
                "expect": False,
            },
        ],
    )
    assert cr.validate_definition(d) == []


# ------------------------------------------------------------------ store mutations


def test_versions_rollback_delete_and_tombstone() -> None:
    store = CustomRuleStore()
    v1 = cr.upsert(store, model())
    v2 = cr.upsert(store, model(name="Renamed"), note="rename")
    assert (v1.version, v1.operation, v2.version, v2.operation) == (1, "create", 2, "update")
    v3 = cr.rollback(store, "CG-CUS-001", 1)
    assert (
        v3.version == 3
        and v3.operation == "rollback"
        and store.current("CG-CUS-001").definition.name == "Internal debug token"
    )  # type: ignore[union-attr]
    assert [v.version for v in store.rules["CG-CUS-001"]] == [1, 2, 3], "history is append-only"
    cr.set_enabled(store, "CG-CUS-001", False)
    assert cr.live_rules(store) == () and len(cr.live_rules(store, include_disabled=True)) == 1
    cr.delete(store, "CG-CUS-001")
    assert store.current("CG-CUS-001") is None and store.live() == []
    with pytest.raises(cr.RuleNotFound):
        cr.set_enabled(store, "CG-CUS-001", True)
    with pytest.raises(cr.RuleProblems):
        cr.rollback(store, "CG-CUS-001", 99)


def test_version_history_is_bounded() -> None:
    store = CustomRuleStore()
    for i in range(30):
        cr.upsert(store, model(name=f"n{i}"))
    h = store.rules["CG-CUS-001"]
    assert len(h) == 20 and h[-1].version == 30 and h[0].version == 11


def test_import_is_all_or_nothing() -> None:
    store = CustomRuleStore()
    good, bad = model(), model(rule_id="CG-CUS-002", pattern=r"(a+)+$")
    with pytest.raises(cr.RuleProblems) as exc:
        cr.import_rules(store, [good, bad], replace=False)
    assert "CG-CUS-002" in str(exc.value) and store.rules == {}
    cr.import_rules(store, [good], replace=False)
    with pytest.raises(cr.RuleProblems, match="already exists"):
        cr.import_rules(store, [good], replace=False)
    cr.import_rules(store, [good], replace=True)
    assert store.current("CG-CUS-001").version == 2  # type: ignore[union-attr]
    with pytest.raises(cr.RuleProblems, match="duplicate"):
        cr.import_rules(store, [good, good], replace=True)


def test_capacity_limit() -> None:
    store = CustomRuleStore()
    for i in range(100):
        cr.upsert(store, model(rule_id=f"CG-CUS-{i:03d}"))
    with pytest.raises(cr.RuleProblems, match="at most 100"):
        cr.upsert(store, model(rule_id="CG-CUS-999"))
    cr.upsert(store, model(rule_id="CG-CUS-005", name="existing rules can still be edited"))


# ------------------------------------------------------------------ HTTP API


def put(client: TestClient, d: dict[str, Any], **extra: Any):
    return client.put(f"{URL}/{d['id']}", json={"definition": d, **extra})


def test_api_save_list_get_and_persistence(client: TestClient, repo: StorageRepository) -> None:
    assert client.get(URL).json() == {"revision": 0, "limit": 100, "items": []}
    r = put(client, definition(), note="first")
    assert r.status_code == 200 and r.json()["version"] == 1 and r.json()["revision"] == 1
    listing = client.get(URL).json()
    assert [i["id"] for i in listing["items"]] == ["CG-CUS-001"] and listing["revision"] == 1
    detail = client.get(f"{URL}/CG-CUS-001").json()
    assert detail["current"]["definition"]["pattern"] and detail["history"][0]["note"] == "first"
    # survives a fresh repository handle over the same data directory
    assert [v.definition.id for v in repo.get_codeguard_rules().live()] == ["CG-CUS-001"]
    # appears in the shared rule browser, labelled as custom, and in the lab
    rule = client.get("/api/codeguard/rules/CG-CUS-001").json()
    assert rule["source"] == "custom" and rule["author"] == "custom"
    assert client.get("/api/codeguard/rules/CG-TLS-001").json()["source"] == "builtin"
    assert (
        client.post("/api/codeguard/rules/lab", json={"rule_id": "CG-CUS-001"}).json()["passed"]
        is True
    )


def test_api_rejections_are_422_with_details_and_store_untouched(
    client: TestClient, repo: StorageRepository
) -> None:
    r = put(client, definition(pattern=r"(a+)+$"))
    assert r.status_code == 422 and "catastrophic" in json.dumps(r.json())
    assert (
        put(
            client, definition(fixtures=[{"filename": "a.py", "code": "x", "expect": True}])
        ).status_code
        == 422
    )
    assert (
        client.put(f"{URL}/CG-CUS-002", json={"definition": definition()}).status_code == 422
    )  # id mismatch
    assert client.get(f"{URL}/CG-SAST-001").status_code == 422  # not a custom id
    assert client.get(f"{URL}/CG-CUS-404").status_code == 404
    assert repo.get_codeguard_rules().revision == 0
    failures = [e for e in repo.audit.list().items if e.action == "codeguard_rule_changed"]
    assert failures and all(e.outcome == "failure" for e in failures)


def test_api_validate_is_a_dry_run(client: TestClient, repo: StorageRepository) -> None:
    ok = client.post(f"{URL}/validate", json={"definition": definition()}).json()
    bad = client.post(f"{URL}/validate", json={"definition": definition(pattern="x*")}).json()
    assert ok == {"valid": True, "problems": []} and bad["valid"] is False and bad["problems"]
    assert repo.get_codeguard_rules().revision == 0


def test_api_enable_rollback_delete_and_audit(client: TestClient, repo: StorageRepository) -> None:
    put(client, definition())
    put(client, definition(name="v2 name"))
    assert (
        client.post(f"{URL}/CG-CUS-001/enabled", json={"enabled": False, "note": "noisy"}).json()[
            "enabled"
        ]
        is False
    )
    rb = client.post(f"{URL}/CG-CUS-001/rollback", json={"version": 1}).json()
    assert rb["version"] == 4 and rb["name"] == "Internal debug token"
    assert client.post(f"{URL}/CG-CUS-001/rollback", json={"version": 42}).status_code == 422
    assert (
        client.delete(f"{URL}/CG-CUS-001", params={"note": "obsolete"}).json()["deleted"]
        == "CG-CUS-001"
    )
    assert client.get(URL).json()["items"] == []
    gone = client.get(f"{URL}/CG-CUS-001").json()
    assert gone["deleted"] is True and gone["current"] is None and len(gone["history"]) == 5
    assert client.delete(f"{URL}/CG-CUS-001").status_code == 404
    events = [e for e in reversed(repo.audit.list().items) if e.action == "codeguard_rule_changed"]
    assert [e.metadata["operation"] for e in events if e.outcome == "success"] == [
        "create",
        "update",
        "disable",
        "rollback",
        "delete",
    ]
    assert [e.metadata["operation"] for e in events if e.outcome == "failure"] == ["rollback"], (
        "the rejected rollback is audited too"
    )
    assert all(
        e.target_ids == ["CG-CUS-001"]
        for e in repo.audit.list().items
        if e.action == "codeguard_rule_changed"
    )


def test_api_optimistic_concurrency(client: TestClient) -> None:
    rev = put(client, definition()).json()["revision"]
    assert put(client, definition(name="other editor"), expected_revision=rev).status_code == 200
    stale = put(client, definition(name="stale"), expected_revision=rev)
    assert stale.status_code == 409
    assert client.delete(f"{URL}/CG-CUS-001", params={"expected_revision": rev}).status_code == 409


def test_api_export_import_round_trip(client: TestClient) -> None:
    put(client, definition())
    put(client, definition("CG-CUS-002", name="Second"))
    export = client.get(f"{URL}/export").json()
    assert export["format"] == "kavach-codeguard-rules/1" and len(export["rules"]) == 2
    client.delete(f"{URL}/CG-CUS-001")
    client.delete(f"{URL}/CG-CUS-002")
    res = client.post(
        f"{URL}/import", json={"rules": export["rules"], "format": export["format"]}
    ).json()
    assert len(res["imported"]) == 2 and {i["id"] for i in client.get(URL).json()["items"]} == {
        "CG-CUS-001",
        "CG-CUS-002",
    }
    assert (
        client.post(f"{URL}/import", json={"rules": export["rules"]}).status_code == 422
    )  # exists, no replace
    assert (
        client.post(f"{URL}/import", json={"rules": export["rules"], "replace": True}).status_code
        == 200
    )
    assert (
        client.post(
            f"{URL}/import", json={"rules": export["rules"], "format": "other/9"}
        ).status_code
        == 422
    )
    bad = [*export["rules"], definition("CG-CUS-009", pattern=r"(a+)+$")]
    before = client.get(URL).json()["revision"]
    assert client.post(f"{URL}/import", json={"rules": bad, "replace": True}).status_code == 422
    assert client.get(URL).json()["revision"] == before, "a rejected import changes nothing"


def test_unknown_fields_and_oversized_bodies_are_rejected(client: TestClient) -> None:
    assert put(client, {**definition(), "exec": "import os"}).status_code == 422
    assert put(client, definition(pattern="x" * 700)).status_code == 422
    assert (
        put(
            client, definition(fixtures=[{"filename": "../x", "code": "x", "expect": True}] * 2)
        ).status_code
        == 422
    )


def test_corrupt_store_is_an_error_not_an_empty_list(
    client: TestClient, repo: StorageRepository
) -> None:
    put(client, definition())
    (repo.root / "control" / "codeguard_rules.json").write_text("{not json", encoding="utf-8")
    assert client.get(URL).status_code >= 400
    assert client.get("/api/codeguard/rules").status_code >= 400


# ------------------------------------------------------------------ scanning


def test_enabled_custom_rule_fires_in_a_scan_and_is_recorded(
    client: TestClient, repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path
) -> None:
    put(client, definition())
    put(
        client,
        definition(
            "CG-CUS-002",
            name="Disabled one",
            pattern=r"\bother_token\b",
            fixtures=[
                {"filename": "a.py", "code": "other_token = 1\n", "expect": True},
                {"filename": "a.py", "code": "x = 1\n", "expect": False},
            ],
        ),
        enabled=False,
    )
    (tmp_path / "app.py").write_text("debug_token = 'abc123'\nother_token = 2\n", encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["sast"]})
    assert scan.state.value in ("completed", "completed_with_warnings"), scan.errors
    summary = json.loads(
        repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_summary.json")
    )
    assert (
        summary["custom_rules"] == [{"id": "CG-CUS-001", "version": 1}]
        and summary["custom_rules_error"] == ""
    )
    found = json.loads(
        repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_findings.json")
    )["findings"]
    assert {f["rule_id"] for f in found} == {"CG-CUS-001"}, "only the enabled custom rule runs"


def test_disabled_rules_parameter_can_name_a_custom_rule(
    client: TestClient, repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path
) -> None:
    put(client, definition())
    (tmp_path / "app.py").write_text("debug_token = 'abc123'\n", encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["sast"], "disabled_rules": ["CG-CUS-001"]})
    found = json.loads(
        repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_findings.json")
    )["findings"]
    assert found == []


def test_unreadable_store_makes_the_scan_partial_and_says_so(
    client: TestClient, repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path
) -> None:
    put(client, definition())
    (repo.root / "control" / "codeguard_rules.json").write_text("{broken", encoding="utf-8")
    (tmp_path / "app.py").write_text("debug_token = 'abc123'\n", encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["sast"]})
    summary = json.loads(
        repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_summary.json")
    )
    assert summary["completeness"] == "partial" and "NOT applied" in summary["custom_rules_error"]
    assert any("NOT applied" in w for w in scan.warnings)


# ------------------------------------------------------------------ absent rules


def absent(**over: Any) -> CustomRuleDefinition:
    base: dict[str, Any] = dict(
        rule_id="CG-CUS-003",
        name="Compose file lacks a restart policy",
        category="configuration",
        kind="absent",
        pattern=r"(?m)^\s*restart:\s*\S+",
        files=r"(^|/)docker-compose\.ya?ml$",
        languages=["config"],
        fixtures=[
            {"filename": "docker-compose.yml", "code": "services:\n  a:\n    image: x\n", "expect": True},
            {
                "filename": "docker-compose.yml",
                "code": "services:\n  a:\n    image: x\n    restart: always\n",
                "expect": False,
            },
        ],
    )
    return model(**{**base, **over})


def test_a_valid_absent_rule_passes_validation_and_fires_once_per_file() -> None:
    d = absent()
    assert cr.validate_definition(d) == []
    from app.codeguard.rules import scan_snippet

    rule = cr.to_rule(d)
    hits = scan_snippet("docker-compose.yml", "services:\n  a:\n    image: x\n", (rule,))
    assert [h.rule_id for h in hits] == ["CG-CUS-003"]
    assert scan_snippet("other.yml", "services:\n  a:\n    image: x\n", (rule,)) == []  # outside `files`


@pytest.mark.parametrize(
    ("over", "needle"),
    [
        ({"files": ""}, "files path pattern"),
        ({"pattern": ""}, "needs a pattern"),
        ({"unless": "x"}, "unless"),
        ({"pattern": r"(a+)+$"}, "catastrophic"),
        ({"files": r"(a+)+$"}, "catastrophic"),
        ({"files": "(unclosed"}, "does not compile"),
    ],
)
def test_bad_absent_rules_are_rejected(over: dict[str, Any], needle: str) -> None:
    try:
        d = absent(**over)
    except ValidationError:
        return
    problems = cr.validate_definition(d)
    assert problems and any(needle in p for p in problems), problems


def test_absent_rules_run_through_the_rule_engine_over_a_real_tree(tmp_path: Path) -> None:
    from app.codeguard.inventory import build_inventory
    from app.codeguard.rules import run_rules

    (tmp_path / "docker-compose.yml").write_text("services:\n  a:\n    image: x\n", encoding="utf-8")
    rule = cr.to_rule(absent())
    inv = build_inventory(tmp_path)
    findings, per_rule = run_rules(inv.files + inv.config_files, (rule,))
    assert [f.rule_id for f in findings] == ["CG-CUS-003"] and per_rule["CG-CUS-003"] == 1
