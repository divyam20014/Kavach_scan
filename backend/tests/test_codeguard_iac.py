"""Infrastructure-as-code engine: Kubernetes, Terraform and CloudFormation read structurally. Each rule has an insecure
and a secure twin; credentials must never appear in stored output; files that cannot be analysed must be reported."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.codeguard import iac
from app.codeguard.iac import hcl, lyaml
from app.codeguard.model import SourceFile
from app.models.common import ScanState
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import make_project_for, run_job

SECRET = "Sup3r-Secret-Value-12345"  # noqa: S105 - synthetic test value


def sf(path: str, text: str) -> SourceFile:
    text = textwrap.dedent(text).lstrip("\n")
    return SourceFile(path, "config", text, len(text))


def run(*files: SourceFile) -> iac.IacResult:
    return iac.analyze(list(files))


def ids(res: iac.IacResult) -> list[str]:
    return sorted(f.rule_id for f in res.findings)


# ------------------------------------------------------------------------------------ readers

def test_hcl_reader_handles_blocks_nesting_heredocs_and_comments() -> None:
    m = hcl.parse(textwrap.dedent('''
        # comment
        resource "aws_x" "a" {
          name = "n-${var.env}"   // trailing
          tags = { A = "b" }
          policy = <<EOT
        {"Action": "*"}
        EOT
          ingress {
            cidr_blocks = ["0.0.0.0/0"]
          }
          /* block
             comment */
          flag = true
        }
        '''))
    assert m.ok, m.error
    b = m.blocks[0]
    assert b.labels == ["aws_x", "a"] and b.attrs["flag"].boolean is True and b.attrs["name"].is_reference
    assert b.attrs["name"].literal is None and "Action" in b.attrs["policy"].raw
    assert b.child("ingress")[0].attrs["cidr_blocks"].raw == '["0.0.0.0/0"]'
    assert b.attrs["flag"].line == 14


def test_hcl_reader_reports_instead_of_raising() -> None:
    for bad in ['resource "a" "b" {', 'x = "unterminated\n', "}", 'resource "a" "b" { x = [1, 2 }']:
        m = hcl.parse(bad)
        assert not m.ok and m.error


def test_yaml_reader_keeps_lines_tags_and_survives_alias_bombs() -> None:
    docs, err = lyaml.load_all("a: !Ref X\nb:\n  - c: 1\n---\nk: v\n")
    assert not err and docs[0].klines["b"] == 2 and isinstance(docs[0]["a"], lyaml.Tagged) and docs[1]["k"] == "v"
    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\n" + "".join(f"{c}: &{c} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n"
                                                         for p, c in zip("abcdefghij", "bcdefghijk", strict=True))
    docs, err = lyaml.load_all(bomb)
    assert err and "too large" in err                      # budgeted, not expanded forever
    assert lyaml.load_all("a: [1, 2\n")[1]                 # broken YAML is an error string, not an exception


# ------------------------------------------------------------------------------------ kubernetes

K8S_BAD = """
    apiVersion: apps/v1
    kind: Deployment
    metadata: {name: web, namespace: prod}
    spec:
      template:
        spec:
          volumes:
            - name: sock
              hostPath: {path: /var/run/docker.sock}
            - name: data
              hostPath: {path: /srv/data}
          containers:
            - name: app
              image: nginx
              env:
                - {name: DB_PASSWORD, value: %s}
                - {name: LOG_LEVEL, value: debug}
                - name: API_TOKEN
                  valueFrom: {secretKeyRef: {name: s, key: t}}
              securityContext:
                capabilities: {add: [SYS_ADMIN, NET_BIND_SERVICE]}
"""
K8S_GOOD = """
    apiVersion: apps/v1
    kind: Deployment
    metadata: {name: web}
    spec:
      template:
        spec:
          securityContext: {runAsNonRoot: true}
          containers:
            - name: app
              image: registry.example/app:1.4.2
              resources: {limits: {cpu: 500m, memory: 256Mi}}
              securityContext:
                allowPrivilegeEscalation: false
                capabilities: {drop: [ALL]}
"""


def test_kubernetes_insecure_workload_and_its_secure_twin() -> None:
    bad = run(sf("k8s/web.yaml", K8S_BAD % SECRET))
    assert set(ids(bad)) == {"CG-IAC-001", "CG-IAC-002", "CG-IAC-003", "CG-IAC-004", "CG-IAC-005", "CG-IAC-006", "CG-IAC-007"}
    by = {f.rule_id: f for f in bad.findings}
    assert by["CG-IAC-004"].extra["resource"].startswith("Deployment/web container app")
    assert sum(1 for f in bad.findings if f.rule_id == "CG-IAC-003") == 2
    sock = next(f for f in bad.findings if f.rule_id == "CG-IAC-003" and "docker.sock" in f.message)
    assert sock.severity == "high" and sock.line == 9
    assert [f.extra["credential_name"] for f in bad.findings if f.rule_id == "CG-IAC-007"] == ["DB_PASSWORD"]  # valueFrom and LOG_LEVEL ignored
    assert run(sf("k8s/web.yaml", K8S_GOOD)).findings == []
    assert bad.resources[0].type == "Deployment" and bad.resources[0].name == "prod/web" and bad.resources[0].findings >= 6


def test_credentials_are_never_stored() -> None:
    res = run(sf("k8s/web.yaml", K8S_BAD % SECRET))
    blob = json.dumps([f.__dict__ for f in res.findings], default=str)
    assert SECRET not in blob
    f = next(f for f in res.findings if f.rule_id == "CG-IAC-007")
    assert f.code == "DB_PASSWORD = <redacted>"


def test_kubernetes_secret_manifest_rbac_ingress_and_binding() -> None:
    res = run(sf("k8s/misc.yaml", f"""
        apiVersion: v1
        kind: Secret
        metadata: {{name: creds}}
        stringData: {{password: {SECRET}}}
        ---
        apiVersion: v1
        kind: Secret
        metadata: {{name: template}}
        stringData: {{password: "REPLACE_ME"}}
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: ClusterRole
        metadata: {{name: root}}
        rules:
          - {{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}}
          - {{apiGroups: [""], resources: ["secrets"], verbs: ["get", "list"]}}
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: ClusterRoleBinding
        metadata: {{name: b}}
        roleRef: {{kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io}}
        subjects:
          - {{kind: User, name: alice}}
          - {{kind: Group, name: "system:masters"}}
        ---
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata: {{name: ing}}
        spec: {{rules: [{{host: a.example}}]}}
        """))
    got = [(f.rule_id, f.severity) for f in res.findings]
    assert ("CG-IAC-007", "high") in got and ("CG-IAC-008", "critical") in got and ("CG-IAC-008", "medium") in got
    assert sum(1 for f in res.findings if f.rule_id == "CG-IAC-009") == 1 and "alice" in next(f for f in res.findings if f.rule_id == "CG-IAC-009").message
    assert sum(1 for f in res.findings if f.rule_id == "CG-IAC-007") == 1                 # a placeholder Secret is not a credential
    assert any(f.rule_id == "CG-IAC-010" for f in res.findings)
    assert SECRET not in json.dumps([f.__dict__ for f in res.findings], default=str)


def test_helm_templates_and_broken_files_are_reported_not_skipped_silently() -> None:
    res = run(sf("chart/templates/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: {{ .Values.n }}\n"),
              sf("bad/x.yaml", "apiVersion: v1\nkind: Pod\nspec: [unclosed\n"),
              sf("values.yaml", "replicas: 2\n"), sf("package.json", '{"name": "x"}'))
    notes = {u.path: u.note for u in res.units if not u.parsed}
    assert "template syntax" in notes["chart/templates/deploy.yaml"] and "could not parse" in notes["bad/x.yaml"]
    assert len(res.units) == 2 and res.findings == [] and res.warnings
    assert res.summary()["files_parsed"] == 0 and len(res.summary()["files_not_analysed"]) == 2


def test_regex_rule_territory_is_not_duplicated() -> None:
    res = run(sf("k8s/p.yaml", """
        apiVersion: v1
        kind: Pod
        metadata: {name: p}
        spec:
          hostNetwork: true
          containers:
            - name: c
              image: app:1.0
              resources: {limits: {cpu: 1, memory: 1Gi}}
              securityContext: {privileged: true, runAsUser: 0, allowPrivilegeEscalation: true}
        """))
    assert res.findings == []        # privileged / hostNetwork / explicit escalation / uid 0 belong to CG-CFG-005 and CG-CFG-024


# ------------------------------------------------------------------------------------ terraform

TF_BAD = f"""
    provider "aws" {{
      region     = "eu-west-1"
      access_key = "AKIAEXAMPLE{SECRET}"
    }}
    variable "db_password" {{
      default = "{SECRET}"
    }}
    variable "region" {{
      default = "eu-west-1"
    }}
    resource "aws_security_group" "open" {{
      ingress {{
        from_port   = 0
        to_port     = 0
        protocol    = "-1"
        cidr_blocks = ["0.0.0.0/0"]
      }}
    }}
    resource "aws_iam_policy" "admin" {{
      policy = jsonencode({{
        Version = "2012-10-17"
        Statement = [{{ "Effect" = "Allow", "Action" = "*", "Resource" = "*" }}]
      }})
    }}
    resource "aws_db_instance" "db" {{
      engine   = "postgres"
      password = "{SECRET}"
    }}
    resource "aws_ebs_volume" "v" {{
      size = 10
    }}
    resource "aws_s3_bucket" "logs" {{
      bucket = "logs"
    }}
    resource "aws_instance" "vm" {{
      ami = "ami-1"
    }}
    resource "aws_lb_listener" "http" {{
      protocol = "HTTP"
      default_action {{
        type = "forward"
      }}
    }}
    data "aws_iam_policy_document" "d" {{
      statement {{
        actions   = ["*"]
        resources = ["*"]
      }}
    }}
"""
TF_GOOD = """
    provider "aws" {
      region = var.region
    }
    variable "db_password" {
      type = string
    }
    resource "aws_security_group" "web" {
      ingress {
        from_port   = 443
        to_port     = 443
        protocol    = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    resource "aws_iam_policy" "ro" {
      policy = jsonencode({ Statement = [{ "Effect" = "Allow", "Action" = ["s3:GetObject"], "Resource" = "arn:aws:s3:::b/*" }] })
    }
    resource "aws_db_instance" "db" {
      engine            = "postgres"
      password          = var.db_password
      storage_encrypted = true
    }
    resource "aws_ebs_volume" "v" {
      size      = 10
      encrypted = true
    }
    resource "aws_s3_bucket" "logs" {
      bucket = "logs"
    }
    resource "aws_s3_bucket_public_access_block" "logs" {
      bucket                  = aws_s3_bucket.logs.id
      block_public_acls       = true
      block_public_policy     = true
      ignore_public_acls      = true
      restrict_public_buckets = true
    }
    resource "aws_instance" "vm" {
      ami = "ami-1"
      metadata_options {
        http_tokens = "required"
      }
    }
    resource "aws_lb_listener" "http" {
      protocol = "HTTP"
      default_action {
        type = "redirect"
      }
    }
    data "aws_iam_policy_document" "d" {
      statement {
        actions   = ["s3:GetObject"]
        resources = ["arn:aws:s3:::b/*"]
      }
    }
"""


def test_terraform_insecure_configuration_and_its_secure_twin() -> None:
    bad = run(sf("infra/main.tf", TF_BAD))
    assert set(ids(bad)) == {f"CG-IAC-{n:03d}" for n in (7, 11, 12, 13, 14, 15, 16)}
    assert sum(1 for f in bad.findings if f.rule_id == "CG-IAC-007") == 3        # provider key, variable default, db password
    assert sum(1 for f in bad.findings if f.rule_id == "CG-IAC-012") == 2        # inline JSON policy and policy document
    assert sum(1 for f in bad.findings if f.rule_id == "CG-IAC-013") == 2        # db and volume
    assert SECRET not in json.dumps([f.__dict__ for f in bad.findings], default=str)
    good = run(sf("infra/main.tf", TF_GOOD))
    assert good.findings == [], [(f.rule_id, f.message) for f in good.findings]


def test_s3_public_access_block_is_matched_across_files_of_the_same_directory_only() -> None:
    bucket = sf("a/bucket.tf", 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n')
    block = sf("a/pab.tf", 'resource "aws_s3_bucket_public_access_block" "b" {\n  bucket = aws_s3_bucket.b.id\n}\n')
    assert run(bucket, block).findings == []
    other_dir = sf("c/pab.tf", block.text)
    res = run(bucket, other_dir)
    assert [f.rule_id for f in res.findings] == ["CG-IAC-014"] and res.findings[0].confidence == "needs_review"


def test_terraform_unknown_values_are_not_treated_as_findings() -> None:
    res = run(sf("m.tf", """
        resource "aws_db_instance" "a" {
          storage_encrypted = var.encrypt
          password          = var.pw
        }
        resource "aws_db_instance" "restored" {
          snapshot_identifier = "snap"
        }
        resource "aws_instance" "vm" {
          metadata_options {
            http_tokens = var.tokens
          }
        }
        resource "aws_security_group" "g" {
          dynamic "ingress" {
            for_each = var.rules
            content {
              cidr_blocks = ["0.0.0.0/0"]
            }
          }
        }
        """))
    assert res.findings == []


def test_terraform_syntax_the_reader_cannot_handle_is_listed() -> None:
    res = run(sf("broken.tf", 'resource "a" "b" {\n  x = [1,\n'), sf("x.tf.json", "{}"))
    assert len(res.units) == 2 and all(not u.parsed for u in res.units) and res.warnings


# ------------------------------------------------------------------------------------ cloudformation

CFN_BAD = f"""
    AWSTemplateFormatVersion: '2010-09-09'
    Resources:
      Bucket:
        Type: AWS::S3::Bucket
        Properties: {{AccessControl: PublicRead}}
      Bucket2:
        Type: AWS::S3::Bucket
      SG:
        Type: AWS::EC2::SecurityGroup
        Properties:
          SecurityGroupIngress:
            - {{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}}
            - {{IpProtocol: "-1", CidrIp: 0.0.0.0/0}}
            - {{IpProtocol: tcp, FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0}}
      DB:
        Type: AWS::RDS::DBInstance
        Properties: {{Engine: mysql, MasterUserPassword: {SECRET}}}
      Vol:
        Type: AWS::EC2::Volume
        Properties: {{Size: 10, Encrypted: false}}
      Pol:
        Type: AWS::IAM::ManagedPolicy
        Properties:
          PolicyDocument:
            Statement:
              - {{Effect: Allow, Action: "*", Resource: "*"}}
"""
CFN_GOOD = """
    AWSTemplateFormatVersion: '2010-09-09'
    Parameters:
      Pw: {Type: String, NoEcho: true}
    Resources:
      Bucket:
        Type: AWS::S3::Bucket
        Properties:
          PublicAccessBlockConfiguration: {BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true}
      SG:
        Type: AWS::EC2::SecurityGroup
        Properties:
          SecurityGroupIngress:
            - {IpProtocol: tcp, FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0}
            - {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 10.0.0.0/8}
      DB:
        Type: AWS::RDS::DBInstance
        Properties: {Engine: mysql, StorageEncrypted: true, MasterUserPassword: !Ref Pw}
      Vol:
        Type: AWS::EC2::Volume
        Properties: {Size: 10, Encrypted: true}
      Pol:
        Type: AWS::IAM::ManagedPolicy
        Properties:
          PolicyDocument:
            Statement:
              - {Effect: Allow, Action: "s3:GetObject", Resource: !Sub "arn:aws:s3:::${B}/*"}
"""


def test_cloudformation_insecure_template_and_its_secure_twin() -> None:
    bad = run(sf("cfn/t.yaml", CFN_BAD))
    got = [(f.rule_id, f.extra["resource"].split(" ")[0]) for f in bad.findings]
    assert got.count(("CG-IAC-014", "Bucket")) == 1 and ("CG-IAC-014", "Bucket2") in got
    assert sum(1 for g in got if g[0] == "CG-IAC-011") == 2                      # port 22 and all-protocol; 443 is fine
    assert {"CG-IAC-007", "CG-IAC-012"} <= {g[0] for g in got} and ("CG-IAC-013", "DB") in got and ("CG-IAC-013", "Vol") in got
    assert next(f for f in bad.findings if f.rule_id == "CG-IAC-014" and f.extra["resource"].startswith("Bucket ")).severity == "high"
    assert SECRET not in json.dumps([f.__dict__ for f in bad.findings], default=str)
    good = run(sf("cfn/t.yaml", CFN_GOOD))
    assert good.findings == [], [(f.rule_id, f.message) for f in good.findings]
    assert {r.type for r in good.resources} >= {"AWS::S3::Bucket", "AWS::RDS::DBInstance"}


def test_cloudformation_json_is_read_too() -> None:
    doc = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"V": {"Type": "AWS::EC2::Volume", "Properties": {"Size": 1}}}}
    res = run(sf("t.json", json.dumps(doc, indent=2)))
    assert [f.rule_id for f in res.findings] == ["CG-IAC-013"]


# ------------------------------------------------------------------------------------ end to end

def test_job_runs_the_iac_engine_and_exposes_inventory_through_the_api(client: TestClient, repo: StorageRepository, settings: Any, tmp_path: Path) -> None:
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "web.yaml").write_text(textwrap.dedent(K8S_BAD % SECRET).lstrip("\n"), encoding="utf-8")
    (tmp_path / "main.tf").write_text(textwrap.dedent(TF_GOOD).lstrip("\n"), encoding="utf-8")
    (tmp_path / "chart").mkdir()
    (tmp_path / "chart" / "t.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Values.n }}\n", encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["iac"]})
    assert scan.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), (scan.errors, scan.warnings)
    stored = repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_findings.json").decode()
    assert "CG-IAC-003" in stored and SECRET not in stored
    findings = client.get(f"/api/projects/{project.project_id}/findings?limit=200").json()
    assert SECRET not in json.dumps(findings)
    base = f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/iac"
    r = client.get(base)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["resources"]["kubernetes"] == 1 and body["summary"]["resources"]["terraform"] >= 1
    assert any("template syntax" in f["note"] for f in body["files"] if not f["parsed"])
    assert body["limitations"] and client.get(base + "?kind=terraform").json()["total"] == body["summary"]["resources"]["terraform"]
    other = client.get(f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/iac?kind=cloudformation").json()
    assert other["total"] == 0
