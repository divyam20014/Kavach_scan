"""API contract engine: contract-only rules, drift against inventoried routes, parser safety, and the job/API path.
Each rule has a flagged and a clean twin; drift uses synthetic Endpoint records so the spec side is tested in isolation."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.codeguard import contract
from app.codeguard.contract import reader
from app.codeguard.model import Endpoint, SourceFile
from app.models.common import ScanState
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import make_project_for, run_job


def sf(path: str, text: str) -> SourceFile:
    text = textwrap.dedent(text).lstrip("\n")
    return SourceFile(path, "config", text, len(text))


def spec_doc(paths: str, *, security: str = "", servers: str = "servers:\n  - url: https://api.example.com/v1", schemes: bool = True) -> str:
    comp = ("components:\n  securitySchemes:\n    bearer:\n      type: http\n      scheme: bearer\n" if schemes else "")
    head = f"openapi: 3.0.3\ninfo:\n  title: Demo\n  version: '1'\n{servers}\n{security}\n{comp}paths:\n"
    return head + textwrap.indent(textwrap.dedent(paths).strip("\n"), "  ") + "\n"


def run(text: str, endpoints: list[Endpoint] | None = None, name: str = "openapi.yaml") -> contract.ContractResult:
    return contract.analyze([sf(name, text)], endpoints)


def ids(res: contract.ContractResult) -> list[str]:
    return sorted(f.rule_id for f in res.findings)


def ep(method: str, path: str, auth: str = "required", file: str = "app/main.py", line: int = 10) -> Endpoint:
    return Endpoint(method, path, "fastapi", file, line, "handler", auth, "Depends(get_user)" if auth == "required" else "", "none-detected")


# ----------------------------------------------------------------------------------- contract-only rules

def test_mutating_operation_without_security_is_flagged_but_secured_twin_is_not() -> None:
    body = """
        /orders:
          post:
            responses: {'200': {description: ok}}
    """
    flagged = run(spec_doc(body))
    assert ids(flagged) == ["CG-OAS-001"] and flagged.findings[0].confidence == "potential"
    assert not run(spec_doc(body, security="security:\n  - bearer: []")).findings


def test_explicit_empty_security_is_needs_review_and_login_is_exempt() -> None:
    explicit = run(spec_doc("""
        /orders:
          post:
            security: []
            responses: {'200': {description: ok}}
        /auth/login:
          post:
            responses: {'200': {description: ok}}
    """))
    assert [(f.rule_id, f.confidence) for f in explicit.findings] == [("CG-OAS-001", "needs_review")]
    assert "orders" in explicit.findings[0].title


def test_document_with_no_schemes_gives_one_finding_not_one_per_operation() -> None:
    res = run(spec_doc("""
        /a:
          post: {responses: {'200': {description: ok}}}
        /b:
          delete: {responses: {'200': {description: ok}}}
    """, schemes=False))
    assert ids(res) == ["CG-OAS-008"] and res.findings[0].confidence == "needs_review"


def test_weak_security_schemes() -> None:
    text = """
        openapi: 3.0.3
        info: {title: t, version: '1'}
        servers: [{url: 'https://x.example.com'}]
        security: [{k: []}]
        components:
          securitySchemes:
            k: {type: apiKey, in: query, name: key}
            b: {type: http, scheme: basic}
            o: {type: oauth2, flows: {implicit: {authorizationUrl: 'https://a', scopes: {}}}}
            good: {type: apiKey, in: header, name: X-Key}
        paths: {}
    """
    res = run(text)
    assert ids(res) == ["CG-OAS-002"] * 3
    assert {f.extra["resource"] for f in res.findings} == {"scheme k", "scheme b", "scheme o"}


def test_cleartext_server_flagged_but_localhost_is_not() -> None:
    bad = run(spec_doc("/a: {get: {security: [{bearer: []}], responses: {'200': {description: ok}}}}", servers="servers:\n  - url: http://api.example.com"))
    assert "CG-OAS-003" in ids(bad)
    ok = run(spec_doc("/a: {get: {security: [{bearer: []}], responses: {'200': {description: ok}}}}", servers="servers:\n  - url: http://localhost:8000"))
    assert "CG-OAS-003" not in ids(ok)


def test_collection_without_pagination_vs_with_limit() -> None:
    arr = "responses:\n  '200':\n    description: ok\n    content:\n      application/json:\n        schema: {type: array, items: {type: string}}"
    flagged = run(spec_doc(f"/things:\n  get:\n    security: [{{bearer: []}}]\n    {arr.replace(chr(10), chr(10) + '    ')}"))
    assert ids(flagged) == ["CG-OAS-004"]
    paged = run(spec_doc(f"/things:\n  get:\n    security: [{{bearer: []}}]\n    parameters: [{{name: limit, in: query, schema: {{type: integer}}}}]\n    {arr.replace(chr(10), chr(10) + '    ')}"))
    assert not paged.findings


def test_privileged_request_property_follows_ref_and_respects_readonly() -> None:
    text = spec_doc("""
        /users:
          post:
            security: [{bearer: []}]
            requestBody:
              content:
                application/json:
                  schema: {$ref: '#/components/schemas/New'}
            responses: {'200': {description: ok}}
    """) + """  schemas:
"""
    text = text.replace("components:\n", "components:\n  schemas:\n    New:\n      type: object\n      properties:\n        name: {type: string}\n        role: {type: string}\n        is_admin: {type: boolean, readOnly: true}\n", 1)
    res = run(text)
    assert ids(res) == ["CG-OAS-005"] and res.findings[0].extra["property"] == "role"


def test_sensitive_response_property_and_writeonly_twin() -> None:
    def doc(extra: str) -> str:
        t = spec_doc("""
            /me:
              get:
                security: [{bearer: []}]
                responses:
                  '200':
                    description: ok
                    content:
                      application/json:
                        schema: {$ref: '#/components/schemas/Me'}
        """)
        return t.replace("components:\n", f"components:\n  schemas:\n    Me:\n      type: object\n      properties:\n        name: {{type: string}}\n        password_hash: {{type: string{extra}}}\n", 1)
    assert ids(run(doc(""))) == ["CG-OAS-006"]
    assert not run(doc(", writeOnly: true")).findings


def test_unbounded_request_array_vs_bounded() -> None:
    def doc(bound: str) -> str:
        return spec_doc(f"""
            /bulk:
              post:
                security: [{{bearer: []}}]
                requestBody:
                  content:
                    application/json:
                      schema: {{type: array, items: {{type: string}}{bound}}}
                responses: {{'200': {{description: ok}}}}
        """)
    assert ids(run(doc(""))) == ["CG-OAS-007"]
    assert not run(doc(", maxItems: 100")).findings


def test_swagger2_document_is_read() -> None:
    text = """
        swagger: '2.0'
        info: {title: old, version: '1'}
        host: api.example.com
        basePath: /v1
        schemes: [http]
        securityDefinitions:
          key: {type: apiKey, in: query, name: k}
        paths:
          /pets:
            post:
              responses: {'200': {description: ok}}
    """
    res = run(text, name="swagger.yaml")
    assert {"CG-OAS-001", "CG-OAS-002", "CG-OAS-003"} <= set(ids(res))
    assert res.specs[0]["kind"] == "swagger2" and res.specs[0]["operations"] == 1


def test_json_document_and_line_numbers() -> None:
    text = json.dumps({"openapi": "3.0.0", "info": {"title": "j", "version": "1"},
                       "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
                       "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}, "/y": {"post": {"responses": {"200": {"description": "ok"}}}}}}, indent=2)
    res = run(text, name="api/openapi.json")
    f = res.findings[0]
    assert f.rule_id == "CG-OAS-001" and "/y" in f.title
    assert f.line == next(i for i, ln in enumerate(text.splitlines(), 1) if '"post"' in ln)


# ------------------------------------------------------------------------------------------ parser safety

def test_non_spec_files_and_unreadable_specs_are_handled() -> None:
    other = sf("package.json", '{"name": "x", "version": "1.0.0"}')
    cfg = sf("conf.yaml", "swagger_ui: true\nname: x\n")
    broken = sf("broken.yaml", "openapi: 3.0.3\ninfo: [unclosed\npaths: {}\n")
    old = sf("v1.yaml", "openapi: 2.5.0\npaths: {}\n")
    res = contract.analyze([other, cfg, broken, old], [])
    assert res.specs == []
    notes = {u.path: u.note for u in res.units}
    assert set(notes) == {"broken.yaml", "v1.yaml"} and all(u.parsed is False for u in res.units)
    assert "invalid YAML" in notes["broken.yaml"] and "unsupported OpenAPI version" in notes["v1.yaml"]
    assert res.summary()["files_not_analysed"] and res.warnings


def test_yaml_python_tags_are_never_constructed() -> None:
    res = run("openapi: 3.0.3\ninfo: {title: t, version: '1'}\nx: !!python/object/apply:os.system ['echo pwned']\npaths: {}\n")
    assert res.specs == [] and res.units[0].parsed is False


def test_cyclic_and_remote_refs_terminate_without_fetching() -> None:
    text = spec_doc("""
        /n:
          post:
            security: [{bearer: []}]
            requestBody:
              content:
                application/json:
                  schema: {$ref: '#/components/schemas/Node'}
            responses:
              '200':
                description: ok
                content:
                  application/json:
                    schema: {$ref: 'https://evil.example.com/schema.json#/X'}
    """).replace("components:\n", "components:\n  schemas:\n    Node:\n      type: object\n      properties:\n        child: {$ref: '#/components/schemas/Node'}\n        role: {type: string}\n", 1)
    res = run(text)
    assert ids(res) == ["CG-OAS-005"]
    assert "remote $ref" in res.units[0].note


def test_reference_amplification_is_bounded() -> None:
    n = 40
    schemas = "".join(f"    L{i}:\n      type: object\n      properties:\n        a: {{$ref: '#/components/schemas/L{i + 1}'}}\n        b: {{$ref: '#/components/schemas/L{i + 1}'}}\n" for i in range(n))
    text = spec_doc("""
        /x:
          post:
            security: [{bearer: []}]
            requestBody:
              content:
                application/json:
                  schema: {$ref: '#/components/schemas/L0'}
            responses: {'200': {description: ok}}
    """).replace("components:\n", "components:\n  schemas:\n" + schemas + f"    L{n}: {{type: string}}\n", 1)
    res = run(text)  # must return promptly; 2**40 expansion would never finish
    assert res.specs and not res.findings


def test_normalise_path_unifies_framework_notations() -> None:
    n = reader.normalise_path
    assert n("/u/{id}") == n("/u/:id") == n("/u/<int:id>") == n("/u/[id]/") == "/u/{}"
    assert n("//a//b?x=1") == "/a/b"


# ----------------------------------------------------------------------------------------------- drift

def drift_spec() -> str:
    return spec_doc("""
        /pets:
          get:
            security: [{bearer: []}]
            parameters: [{name: limit, in: query, schema: {type: integer}}]
            responses: {'200': {description: ok}}
        /pets/{id}:
          delete:
            security: [{bearer: []}]
            responses: {'200': {description: ok}}
        /legacy:
          get:
            security: [{bearer: []}]
            responses: {'200': {description: ok}}
        /ping:
          get:
            security: []
            responses: {'200': {description: ok}}
    """)


def test_drift_reports_each_kind_of_difference_once() -> None:
    eps = [ep("GET", "/v1/pets"), ep("DELETE", "/v1/pets/<int:pet_id>", auth="none-detected", file="app/pets.py", line=22),
           ep("POST", "/v1/pets", file="app/pets.py", line=30), ep("GET", "/v1/ping", auth="required", file="app/health.py", line=3)]
    files = [sf("openapi.yaml", drift_spec()), sf("app/main.py", "x\n" * 20), sf("app/pets.py", "x\n" * 40), sf("app/health.py", "x\n" * 5)]
    res = contract.analyze(files, eps)
    by_rule = {r: [f for f in res.findings if f.rule_id == r] for r in ("CG-OAS-101", "CG-OAS-102", "CG-OAS-103", "CG-OAS-104")}
    assert [f.title for f in by_rule["CG-OAS-101"]] == ["Route in code is missing from the API contract: POST /v1/pets"]
    assert "documented for GET only" in by_rule["CG-OAS-101"][0].message
    assert [f.extra["resource"] for f in by_rule["CG-OAS-102"]] == ["GET /legacy"]
    d103 = by_rule["CG-OAS-103"]
    assert len(d103) == 1 and d103[0].path == "app/pets.py" and d103[0].line == 22 and d103[0].confidence == "potential"
    assert d103[0].extra["spec_file"] == "openapi.yaml"
    d104 = by_rule["CG-OAS-104"]
    assert len(d104) == 1 and d104[0].path == "openapi.yaml" and d104[0].confidence == "needs_review"
    assert res.drift_assessed and res.summary()["matched"] == 3 and res.summary()["documented_not_found"] == 1
    assert res.undocumented == [{"method": "POST", "path": "/v1/pets", "file": "app/pets.py", "line": 30, "handler": "handler",
                                 "auth": "required", "path_documented_for": ["GET"]}]
    assert all(f.confidence != "confirmed" for f in res.findings)


def test_agreeing_contract_and_code_produce_no_drift_findings() -> None:
    eps = [ep("GET", "/v1/pets"), ep("DELETE", "/v1/pets/{id}"), ep("GET", "/v1/legacy"), ep("GET", "/v1/ping", auth="public")]
    res = contract.analyze([sf("openapi.yaml", drift_spec())], eps)
    assert res.drift_assessed and not res.findings and res.undocumented == []


def test_spec_matching_no_route_is_treated_as_another_service() -> None:
    eps = [ep("GET", "/totally/different"), ep("POST", "/other")]
    res = contract.analyze([sf("openapi.yaml", drift_spec())], eps)
    assert not res.drift_assessed and res.undocumented == []
    assert not [f for f in res.findings if f.rule_id.startswith("CG-OAS-1")]
    assert any("assumed to describe another service" in w for w in res.warnings)
    assert {o["state"] for o in res.operations} == {"not_assessed"}


def test_no_routes_found_means_drift_is_not_assessed_without_a_noisy_warning() -> None:
    res = contract.analyze([sf("openapi.yaml", drift_spec())], [])
    assert not res.drift_assessed and not [f for f in res.findings if f.rule_id.startswith("CG-OAS-1")]


def test_docs_routes_and_head_options_are_not_reported_undocumented() -> None:
    eps = [ep("GET", "/v1/pets"), ep("GET", "/openapi.json"), ep("GET", "/docs"), ep("OPTIONS", "/v1/pets"), ep("HEAD", "/v1/pets")]
    res = contract.analyze([sf("openapi.yaml", drift_spec())], eps)
    assert res.undocumented == []


def test_wildcard_method_route_counts_as_documented() -> None:
    res = contract.analyze([sf("openapi.yaml", drift_spec())], [ep("ANY", "/v1/pets"), ep("GET", "/v1/ping", auth="public")])
    assert not [f for f in res.findings if f.rule_id == "CG-OAS-101"]


# ----------------------------------------------------------------------- inventory prerequisite

def test_routers_with_the_same_variable_name_keep_their_own_prefix_and_dependencies() -> None:
    """Every module names its router `router`; a prefix or auth dependency declared in one file must not leak into another."""
    from app.codeguard import api_security

    a = sf("api/a.py", """
        from fastapi import APIRouter
        router = APIRouter(prefix="/alpha")

        @router.get("/items")
        def items():
            return []
    """)
    b = sf("api/b.py", """
        from fastapi import APIRouter, Depends
        def require_user():
            ...
        router = APIRouter(prefix="/beta/deep", dependencies=[Depends(require_user)])

        @router.get("/things")
        def things():
            return []
    """)
    c = sf("api/c.py", """
        from fastapi import APIRouter
        router = APIRouter()

        @router.get("/plain")
        def plain():
            return []
    """)
    eps, _ = api_security.analyze([SourceFile(x.path, "python", x.text, x.size) for x in (a, b, c)])
    got = {e.file: (e.path, e.auth) for e in eps}
    assert got["api/a.py"][0] == "/alpha/items"
    assert got["api/b.py"] == ("/beta/deep/things", "required")
    assert got["api/c.py"][0] == "/plain" and got["api/c.py"][1] != "required"


# --------------------------------------------------------------------------------------- job and API

APP = '''
from fastapi import FastAPI, Depends
app = FastAPI()

def get_user():
    ...

@app.get("/v1/pets")
def list_pets(user=Depends(get_user)):
    return []

@app.post("/v1/pets")
def create_pet(body: dict):
    return body

@app.get("/v1/secret-admin")
def secret():
    return 1
'''

OAS = """
openapi: 3.0.3
info: {title: Pets, version: '1'}
servers: [{url: 'https://api.example.com'}]
security: [{bearer: []}]
components:
  securitySchemes:
    bearer: {type: http, scheme: bearer}
paths:
  /v1/pets:
    get:
      parameters: [{name: limit, in: query, schema: {type: integer}}]
      responses: {'200': {description: ok}}
    post:
      responses: {'200': {description: ok}}
  /v1/gone:
    get:
      responses: {'200': {description: ok}}
"""


def test_job_runs_the_contract_engine_and_serves_the_inventory(client: TestClient, repo: StorageRepository, settings: Any, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(textwrap.dedent(APP).lstrip("\n"), encoding="utf-8")
    (tmp_path / "openapi.yaml").write_text(textwrap.dedent(OAS).lstrip("\n"), encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["contract"]})
    assert scan.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), (scan.errors, scan.warnings)
    stored = json.loads(repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_findings.json"))
    rules = {f["rule_id"] for f in stored["findings"]} if isinstance(stored, dict) else {f["rule_id"] for f in stored}
    assert {"CG-OAS-101", "CG-OAS-102"} <= rules
    r = client.get(f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/contract")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["spec_files"] == 1 and body["summary"]["matched"] == 2 and body["summary"]["documented_not_found"] == 1
    assert [u["path"] for u in body["undocumented"]] == ["/v1/secret-admin"]
    assert body["limitations"] and "claim" in body["limitations"][0]
    only = client.get(f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/contract?state=not_found_in_code").json()
    assert [o["path"] for o in only["operations"]] == ["/v1/gone"]


def test_contract_inventory_is_scoped_to_its_project(client: TestClient, repo: StorageRepository, settings: Any, tmp_path: Path) -> None:
    (tmp_path / "openapi.yaml").write_text(textwrap.dedent(OAS).lstrip("\n"), encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["contract"]})
    other = "prj_" + "e" * 32
    assert client.get(f"/api/projects/{other}/scans/{scan.scan_id}/codeguard/contract").status_code == 404
