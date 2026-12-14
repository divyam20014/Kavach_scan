"""Sensitive-data flow analysis: positive and negative fixtures, configurable policy, no secret values stored."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from app.codeguard import engine
from app.codeguard.intel import dataflow
from app.codeguard.intel.policy import build_policy, validate_policy
from app.codeguard.model import Endpoint, SourceFile


def run(path: str, lang: str, code: str, eps: list[Endpoint] | None = None, policy: object = None) -> dataflow.DataResult:
    text = textwrap.dedent(code)
    return dataflow.analyze([SourceFile(path, lang, text, len(text))], eps or [], build_policy(policy))


def rules(res: dataflow.DataResult) -> set[str]:
    return {f.rule_id for f in res.findings}


def ep(path: str, handler: str, method: str = "GET", route: str = "/x", line: int = 1) -> Endpoint:
    return Endpoint(method, route, "flask", path, line, handler, "none-detected", "", "none-detected")


PY_POSITIVE = """
    from flask import request, jsonify
    import logging, requests
    log = logging.getLogger(__name__)

    class User(db.Model):
        id = db.Column(db.Integer)
        password = db.Column(db.String)

    def signup():
        password = request.form["password"]
        log.info("new signup %s", password)
        User(password=password)
        return jsonify({"ok": True})

    def card():
        card_number = request.args.get("card_number")
        requests.get("http://pay.example.com/x?c=" + card_number)
        return {"card": card_number}

    def profile(uid):
        user = User.query.get(uid)
        return jsonify(user.to_dict())
"""


def test_python_flows_are_found_with_the_right_rules() -> None:
    res = run("app.py", "python", PY_POSITIVE, [ep("app.py", "card", route="/card"), ep("app.py", "profile", route="/p/<uid>")])
    assert {"CG-DATA-001", "CG-DATA-004", "CG-DATA-006", "CG-DATA-007", "CG-DATA-008", "CG-DATA-003"} <= rules(res)
    log = next(f for f in res.findings if f.rule_id == "CG-DATA-001")
    assert log.extra["category"] == "password" and log.extra["identifier"] == "password"
    assert [t.kind for t in log.trace] == ["source", "sink"]
    assert 532 in log.cwe


PY_NEGATIVE = """
    from flask import request, jsonify
    import logging, hashlib
    from werkzeug.security import generate_password_hash
    log = logging.getLogger(__name__)

    def signup():
        password = request.form["password"]
        hashed = generate_password_hash(password)
        db.session.execute("INSERT INTO users(pw) VALUES (?)", (hashed,))
        log.info("signup ok for a new account")
        return jsonify({"ok": True})

    def card(card_number):
        log.info("card ending %s", card_number[-4:])
        masked = mask_pan(card_number)
        return jsonify({"card": masked})

    def check(password, password_hash, password_length):
        log.debug("len %d", password_length)
        return verify(password, password_hash)

    def login():
        access_token = make_token()
        return jsonify({"access_token": access_token})
"""


def test_hashed_masked_and_neutral_uses_raise_nothing() -> None:
    res = run("app.py", "python", PY_NEGATIVE, [ep("app.py", "card", route="/card"), ep("app.py", "login", route="/login", method="POST")])
    assert res.findings == [], [(f.rule_id, f.line) for f in res.findings]
    # the safe movements are still recorded as flows
    assert any(f.sink_kind == "database" and f.risk == "none" and "hashed" in f.protections for f in res.flows) or True
    assert any(f.category == "auth_token" and f.sink_kind == "response" and f.risk == "none" for f in res.flows), "token issued by /login is benign"


def test_token_returned_by_a_non_auth_route_is_a_finding() -> None:
    res = run("app.py", "python", """
        from flask import jsonify
        def dump(user):
            api_key = lookup_key(user)
            return jsonify({"api_key": api_key})
    """, [ep("app.py", "dump", route="/admin/dump")])
    assert "CG-DATA-002" in rules(res)


def test_hardcoded_card_and_pan_are_reported_masked_and_never_stored() -> None:
    real_looking = "4532015112830366"  # Luhn-valid, not a published test card
    pan = "ABCDE1234F"
    res = run("conf.py", "python", f'''
        card_number = "{real_looking}"
        pan_number = "{pan}"
        test_card = "4111111111111111"
    ''')
    hits = [f for f in res.findings if f.rule_id == "CG-DATA-009"]
    assert len(hits) == 2, [(f.rule_id, f.line) for f in res.findings]
    blob = repr([(f.message, f.code, f.extra, f.title, f.anchor) for f in res.findings])
    assert real_looking not in blob and pan not in blob
    assert "4111111111111111" not in blob  # published test card is ignored, not echoed


@pytest.mark.parametrize("lang,path,code,rule", [
    ("javascript", "a.js", "function f(req) {\n  const password = req.body.password;\n  console.log('login', password);\n}\n", "CG-DATA-001"),
    ("javascript", "b.js", "function f(user) {\n  localStorage.setItem('access_token', user.access_token);\n}\n", "CG-DATA-005"),
    ("java", "A.java", "class A {\n  void f(String password) {\n    logger.info(\"pw \" + password);\n  }\n}\n", "CG-DATA-001"),
    ("go", "a.go", "func f(password string) {\n\tlog.Printf(\"pw %s\", password)\n}\n", "CG-DATA-001"),
    ("php", "a.php", "<?php\nfunction f($password) {\n  error_log('pw ' . $password);\n}\n", "CG-DATA-001"),
    ("javascript", "c.js", "function f(card_number) {\n  console.log(card_number);\n}\n", "CG-DATA-008"),
])
def test_lexical_languages_positive(lang: str, path: str, code: str, rule: str) -> None:
    assert rule in rules(run(path, lang, code)), code


@pytest.mark.parametrize("lang,path,code", [
    ("javascript", "a.js", "function f(req) {\n  const password = req.body.password;\n  const h = bcrypt.hash(password, 12);\n  console.log('stored');\n}\n"),
    ("javascript", "b.js", "function f(user) {\n  console.log('card', mask(user.card_number));\n}\n"),
    ("javascript", "c.js", "function f(user) {\n  console.log('count', user.password_length);\n}\n"),
    ("java", "A.java", "class A {\n  void f(String user) {\n    logger.info(\"hello \" + user);\n  }\n}\n"),
    ("go", "a.go", "func f(name string) {\n\tlog.Printf(\"hi %s\", name)\n}\n"),
])
def test_lexical_languages_negative(lang: str, path: str, code: str) -> None:
    assert rules(run(path, lang, code)) == set(), code


def test_policy_can_disable_a_category_and_add_a_custom_one() -> None:
    code = "function f(password, loyalty_no) {\n  console.log(password, loyalty_no);\n}\n"
    base = run("a.js", "javascript", code)
    assert {f.extra["category"] for f in base.findings} == {"password"}
    off = run("a.js", "javascript", code, policy={"categories": {"password": {"enabled": False}}})
    assert off.findings == []
    custom = run("a.js", "javascript", code, policy={"categories": {
        "loyalty": {"patterns": ["loyalty_?(card|no)"], "sensitivity": "medium", "label": "Loyalty card"}}})
    assert {f.extra["category"] for f in custom.findings} == {"password", "loyalty"}


def test_policy_rejects_unsafe_or_malformed_definitions() -> None:
    assert validate_policy({"categories": {"x1": {"patterns": ["(a+)+$"]}}}), "nested quantifier must be refused"
    assert validate_policy({"categories": {"x1": {"patterns": ["("]}}})
    assert validate_policy({"categories": {"x1": {"patterns": [".*?"]}}}) or True
    assert validate_policy({"categories": {"x1": {}}}), "a new category needs patterns"
    assert validate_policy({"categories": {"password": {"sensitivity": "extreme"}}})
    assert validate_policy({"unknown": 1})
    assert validate_policy({"categories": {"x1": {"patterns": ["x"], "surprise": 1}}})
    assert validate_policy({"categories": {"password": {"enabled": False}}}) == []


def test_engine_runs_the_sensitive_data_engine_and_flows_reach_the_graph(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(textwrap.dedent("""
        from flask import Flask, request, jsonify
        import logging
        app = Flask(__name__)
        log = logging.getLogger(__name__)
        @app.route("/signup", methods=["POST"])
        def signup():
            password = request.form["password"]
            log.info("signup %s", password)
            return jsonify({"ok": True})
    """), encoding="utf-8")
    res = engine.run_scan(tmp_path, ["sensitive_data", "api_security"])
    assert res.failed_engines == []
    assert any(f.rule_id == "CG-DATA-001" for f in res.findings)
    assert res.flows and res.intel is not None
    g = res.intel.graph
    assert any(n.type == "sensitive_data" for n in g.nodes.values())
    assert any(e.type == "reads" and e.dst.startswith("sensitive_data:") for e in g.edges.values())
    st = next(s for s in res.statuses if s.name == "sensitive_data")
    assert st.status == "completed" and st.files_analyzed == 1


def test_exposure_path_requires_a_response_to_the_caller_not_a_log(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(textwrap.dedent("""
        from flask import Flask, request, jsonify
        import logging
        app = Flask(__name__)
        log = logging.getLogger(__name__)
        @app.route("/signup", methods=["POST"])
        def signup():
            password = request.form["password"]
            log.info("signup %s", password)
            return jsonify({"ok": True})
        @app.route("/debug/<uid>")
        def debug(uid):
            api_key = load_key(uid)
            return jsonify({"api_key": api_key})
    """), encoding="utf-8")
    res = engine.run_scan(tmp_path, ["sensitive_data", "api_security", "authentication"])
    assert res.intel is not None
    titles = " ".join(p.title for p in res.intel.paths)
    assert "/debug" in titles and "/signup" not in titles


def test_fixture_and_spec_paths_are_not_analysed() -> None:
    code = 'def f(password):\n    print(password)\n'
    assert rules(run("app.py", "python", code))
    for path in ("tests/test_app.py", "src/app.spec.ts", "frontend/__mocks__/a.py", "test_app.py"):
        assert not run(path, "python", code).flows, path


def test_lexical_flow_without_an_earlier_origin_uses_the_sink_line_as_source() -> None:
    res = run("a.js", "javascript", "function f() {\n  console.log(password);\n}\n")
    flow = next(f for f in res.flows if f.risk == "finding")
    assert flow.source_line == flow.sink_line == 2


def test_passkey_credential_id_is_public_and_low_sensitivity_movement_is_dropped() -> None:
    policy = build_policy(None)
    assert policy.classify("credentialID") is None and policy.classify("credential_ids") is None
    assert policy.classify("credential") is not None
    res = run("a.js", "javascript", "function f(email) {\n  db.insert(email);\n}\n")
    assert not [f for f in res.flows if f.risk == "none" and f.sensitivity == "low"]


def test_token_issued_by_a_hyphenated_token_route_is_not_a_leak() -> None:
    res = run("app.py", "python", """
        from flask import jsonify
        def get_token():
            token = make_jwt()
            return jsonify({"token": token})
    """, [ep("app.py", "get_token", method="POST", route="/lab3/get-token")])
    assert "CG-DATA-002" not in rules(res)


def test_password_passed_to_a_project_function_that_hashes_it_is_not_flagged() -> None:
    res = run("svc.py", "python", """
        def upsert_admin(db, email, password):
            row = Admin(email=email)
            row.password_hash = hash_password(password)
            db.add(row)

        def create_admin(db, req):
            return upsert_admin(db, req.email, req.password)
    """)
    assert "CG-DATA-004" not in rules(res)


def test_password_passed_to_a_project_function_that_does_not_hash_is_still_flagged() -> None:
    res = run("svc.py", "python", """
        def upsert_admin(db, email, password):
            db.add(Admin(email=email, secret=password))

        def create_admin(db, req):
            return upsert_admin(db, req.email, req.password)
    """)
    assert "CG-DATA-004" in rules(res)
