"""Container engine: Dockerfile stages and Compose services read structurally. Insecure/secure twins per rule,
credentials never stored, no overlap with the regex rules, and unreadable files reported."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.codeguard import container
from app.codeguard.container import dockerfile
from app.codeguard.model import SourceFile
from app.models.common import ScanState
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import make_project_for, run_job

SECRET = "Sup3r-Secret-Value-12345"  # noqa: S105 - synthetic test value


def sf(path: str, text: str) -> SourceFile:
    text = textwrap.dedent(text).lstrip("\n")
    return SourceFile(path, "config", text, len(text))


def run(*files: SourceFile, root: Path | None = None) -> container.ContainerResult:
    return container.analyze(list(files), root)


def ids(res: container.ContainerResult) -> list[str]:
    return sorted(f.rule_id for f in res.findings)


def blob(res: container.ContainerResult) -> str:
    return json.dumps([f.__dict__ for f in res.findings], default=str)


# --------------------------------------------------------------------------- parser

def test_instructions_handle_continuations_comments_and_heredocs() -> None:
    ins = dockerfile.parse_instructions(textwrap.dedent("""\
        # syntax=docker/dockerfile:1
        FROM alpine:3.20 AS base
        RUN apk add --no-cache \\
            # a comment inside a continued instruction
            curl \\
            git
        RUN <<EOF
        echo hi
        EOF
        ENV A=1
        """))
    assert [i.cmd for i in ins] == ["FROM", "RUN", "RUN", "ENV"]
    assert "curl" in ins[1].args and "git" in ins[1].args and "comment" not in ins[1].args
    assert "echo hi" in ins[2].args and ins[1].line == 3 and ins[3].line == 10


def test_stage_user_inheritance_and_scratch() -> None:
    stages = dockerfile.split_stages(dockerfile.parse_instructions(
        "FROM python:3.12 AS build\nUSER app\nFROM build AS final\nFROM scratch\nCOPY x /x\n"))
    assert [s.user for s in stages] == ["app", "app", "scratch"] and stages[1].base_is_stage


def test_image_parts_and_eol_snapshot() -> None:
    assert dockerfile.image_parts("registry.example.com:5000/team/app:1.2@sha256:abc") == ("registry.example.com:5000/team/app", "1.2", True)
    assert dockerfile.is_eol("ubuntu:18.04") and dockerfile.is_eol("debian:buster-slim") and dockerfile.is_eol("python:3.7-slim")
    assert dockerfile.is_eol("node:16") and dockerfile.is_eol("centos:7") and dockerfile.is_eol("alpine:3.12")
    assert not dockerfile.is_eol("ubuntu:24.04") and not dockerfile.is_eol("python:3.12") and not dockerfile.is_eol("node:22-alpine")
    assert not dockerfile.is_eol("centos:stream9") and not dockerfile.is_eol("ubuntu") and not dockerfile.is_eol("ubuntu:${V}")


# --------------------------------------------------------------------------- dockerfile

BAD = f"""
    FROM ubuntu:18.04 AS build
    RUN useradd -m builder
    USER builder
    FROM node:16
    ARG NPM_TOKEN={SECRET}
    ENV DB_PASSWORD={SECRET} LOG_LEVEL=debug
    ENV REGISTRY=https://deploy:{SECRET}@registry.example.com
    COPY .env /app/.env
    COPY ./keys/id_rsa /root/.ssh/id_rsa
    COPY .env.example /app/
    COPY --from=build /out /app
    COPY . /app
    RUN curl -k https://example.com/x.tar | tar x && chmod u+s /usr/bin/helper
    RUN mysql -uroot -p --password={SECRET} -e 'select 1'
    RUN apt-get install -y openssh-server
    EXPOSE 22 8080
    USER root
"""
GOOD = """
    FROM node:22.4-alpine AS build
    WORKDIR /src
    COPY package*.json ./
    RUN npm ci
    COPY src ./src
    RUN npm run build
    FROM node:22.4-alpine
    ARG BUILD_ID
    ENV NODE_ENV=production
    COPY --from=build /src/dist /app
    RUN --mount=type=secret,id=npmrc npm ci --omit=dev
    USER 10001
    EXPOSE 8080
    HEALTHCHECK CMD wget -qO- http://localhost:8080/health
"""


def test_dockerfile_insecure_and_secure_twin() -> None:
    bad = run(sf("svc/Dockerfile", BAD))
    assert set(ids(bad)) == {f"CG-CTR-{n:03d}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 9)}, ids(bad)
    by: dict[str, list[Any]] = {}
    for f in bad.findings:
        by.setdefault(f.rule_id, []).append(f)
    assert {f.extra["credential_name"] for f in by["CG-CTR-002"]} == {"NPM_TOKEN", "DB_PASSWORD", "REGISTRY"}
    assert [f.severity for f in by["CG-CTR-002"] if f.extra["credential_name"] == "NPM_TOKEN"] == ["medium"]   # ARG, not ENV
    assert {f.extra["file"] for f in by["CG-CTR-003"]} == {".env", "./keys/id_rsa"}                              # .env.example is fine
    assert len(by["CG-CTR-008"]) == 1 and len(by["CG-CTR-004"]) == 1 and by["CG-CTR-004"][0].confidence == "potential"
    assert any("18.04" in f.message for f in by["CG-CTR-005"]) and any("node:16" in f.message for f in by["CG-CTR-005"])
    assert by["CG-CTR-001"][0].line == 17                                                                          # the final USER root
    good = run(sf("svc/Dockerfile", GOOD))
    assert good.findings == [], [(f.rule_id, f.message) for f in good.findings]
    assert good.images[-1]["final"] and good.images[-1]["user"] == "10001" and good.images[-1]["healthcheck"]


def test_credentials_in_dockerfiles_are_never_stored() -> None:
    res = run(sf("Dockerfile", BAD))
    assert SECRET not in blob(res)
    codes = {f.code for f in res.findings if f.rule_id in ("CG-CTR-002", "CG-CTR-008")}
    assert codes == {"ARG:NPM_TOKEN = <redacted>", "ENV:DB_PASSWORD = <redacted>", "ENV:REGISTRY:url = <redacted>", "cmd14 = <redacted>"}


def test_final_stage_root_hidden_by_an_earlier_stage_is_found_but_plain_root_is_left_to_the_regex_rule() -> None:
    hidden = run(sf("Dockerfile", "FROM golang:1.22 AS b\nRUN useradd x\nUSER x\nFROM debian:12\nCOPY --from=b /x /x\nCMD [\"/x\"]\n"))
    assert ids(hidden) == ["CG-CTR-001"] and "never sets USER" in hidden.findings[0].message
    plain = run(sf("Dockerfile", "FROM debian:12\nCOPY . /app\nCMD [\"/app\"]\n"))
    assert "CG-CTR-001" not in ids(plain)                       # no USER anywhere: CG-CFG-003 reports that
    inherited = run(sf("Dockerfile", "FROM debian:12 AS b\nUSER app\nFROM b\nCMD [\"x\"]\n"))
    assert inherited.findings == []                             # USER is inherited through FROM <stage>
    scratch = run(sf("Dockerfile", "FROM debian:12 AS b\nUSER app\nFROM scratch\nCOPY --from=b /x /x\n"))
    assert scratch.findings == []


def test_regex_rule_territory_is_not_repeated() -> None:
    res = run(sf("Dockerfile", "FROM python:latest\nADD https://example.com/a.tar /a\nRUN curl https://x.sh | sh\nRUN chmod 777 /app\n"))
    assert res.findings == []        # CG-CFG-004 / 017 / 022 own these


def test_dockerignore_decides_the_build_context_finding(tmp_path: Path) -> None:
    d = sf("app/Dockerfile", "FROM node:22.4-alpine\nCOPY . /app\nUSER node\n")
    assert ids(run(d, root=tmp_path)) == ["CG-CTR-004"]                           # no .dockerignore
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / ".dockerignore").write_text(".git\nnode_modules\n", encoding="utf-8")
    partial = run(d, root=tmp_path)
    assert ids(partial) == ["CG-CTR-004"] and ".env" in partial.findings[0].message and ".git" not in partial.findings[0].message
    (tmp_path / "app" / ".dockerignore").write_text(".git\n.env*\n", encoding="utf-8")
    assert run(d, root=tmp_path).findings == []
    assert ids(run(d, root=None)) == ["CG-CTR-004"]                               # unknown context is "not ignored", marked potential


def test_symlinked_dockerignore_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path.parent / (tmp_path.name + "_outside.txt")
    outside.write_text(".git\n.env\n", encoding="utf-8")
    link = tmp_path / ".dockerignore"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        return                                                                    # symlinks unavailable on this host
    assert ids(run(sf("Dockerfile", "FROM node:22.4-alpine\nCOPY . /app\nUSER node\n"), root=tmp_path)) == ["CG-CTR-004"]


def test_templated_and_empty_dockerfiles_are_reported() -> None:
    res = run(sf("a/Dockerfile.tmpl", "FROM {{ .Base }}\n"), sf("b/Dockerfile", "# nothing\n"))
    notes = {u.path: u.note for u in res.units if not u.parsed}
    assert "template syntax" in notes["a/Dockerfile.tmpl"] and "no FROM" in notes["b/Dockerfile"] and res.warnings


# --------------------------------------------------------------------------- compose

COMPOSE_BAD = f"""
    services:
      web:
        image: nginx
        user: root
        pid: host
        cap_add: [SYS_ADMIN, NET_BIND_SERVICE]
        security_opt: ["seccomp=unconfined"]
        environment:
          DB_PASSWORD: {SECRET}
          MODE: prod
        volumes:
          - /etc:/host-etc:ro
          - ./data:/data
      db:
        image: postgres:16
        environment:
          - POSTGRES_PASSWORD={SECRET}
          - POSTGRES_DB=app
"""
COMPOSE_GOOD = """
    services:
      web:
        image: nginx:1.27@sha256:0123456789abcdef
        user: "10001"
        cap_drop: [ALL]
        environment:
          DB_PASSWORD: ${DB_PASSWORD}
          MODE: prod
        volumes:
          - ./data:/data
          - appdata:/var/lib/app
      db:
        build: ./db
        env_file: .env
    volumes:
      appdata: {}
"""


def test_compose_insecure_and_secure_twin() -> None:
    bad = run(sf("docker-compose.yml", COMPOSE_BAD))
    assert set(ids(bad)) == {f"CG-CTR-{n}" for n in (101, 102, 103, 104, 105, 106)}, ids(bad)
    assert sorted(f.extra["credential_name"] for f in bad.findings if f.rule_id == "CG-CTR-101") == ["DB_PASSWORD", "POSTGRES_PASSWORD"]
    assert SECRET not in blob(bad)
    good = run(sf("docker-compose.yml", COMPOSE_GOOD))
    assert good.findings == [], [(f.rule_id, f.message) for f in good.findings]
    assert {s["service"] for s in good.services} == {"web", "db"} and good.services[1]["build"] is True


def test_compose_privileged_socket_and_database_ports_stay_with_the_regex_rules() -> None:
    res = run(sf("compose.yaml", """
        services:
          a:
            image: x:1
            privileged: true
            network_mode: host
            volumes: ["/var/run/docker.sock:/var/run/docker.sock"]
            ports: ["5432:5432"]
        """))
    assert res.findings == []


def test_non_compose_yaml_is_ignored() -> None:
    res = run(sf("deploy/values.yaml", "services:\n  - name: a\n"), sf("config/app.yaml", "services:\n  api: {port: 80}\n"))
    assert res.units == []


# --------------------------------------------------------------------------- end to end

def test_job_runs_the_container_engine_and_serves_the_inventory(client: TestClient, repo: StorageRepository, settings: Any, tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(textwrap.dedent(BAD).lstrip("\n"), encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text(textwrap.dedent(COMPOSE_BAD).lstrip("\n"), encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["container"]})
    assert scan.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), (scan.errors, scan.warnings)
    stored = repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_findings.json").decode()
    assert "CG-CTR-001" in stored and "CG-CTR-101" in stored and SECRET not in stored
    assert SECRET not in json.dumps(client.get(f"/api/projects/{project.project_id}/findings?limit=200").json())
    r = client.get(f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/containers")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["dockerfiles"] == 1 and body["summary"]["compose_services"] == 2 and body["summary"]["final_images_running_as_root"] == 1
    assert [i["stage"] for i in body["images"]] == ["build", "1"] and body["limitations"]
    assert "NOT detected" in body["limitations"][0]
    assert SECRET not in json.dumps(body)
