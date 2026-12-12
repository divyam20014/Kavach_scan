"""End-to-end CodeGuard engine tests over deliberately vulnerable repositories and secure twins."""

from __future__ import annotations

import os
import textwrap
from pathlib import Path

import pytest

from app.codeguard import correlate, engine, gitlog
from app.codeguard.model import Endpoint, EngineFinding
from app.codeguard.secrets import fingerprint

AWS = "AKIA" + "IOSFODNN7EXAMPLQ"


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    return root


VULN = {
    "py/app.py": """
        from fastapi import FastAPI
        import subprocess, hashlib, requests, yaml
        app = FastAPI()
        @app.get("/netcheck")
        def ping(host: str):
            subprocess.run("ping -c1 " + host, shell=True)
        @app.get("/orders/{order_id}")
        def order(order_id: int, db=None):
            return db.query(Order).filter_by(id=order_id).first()
        @app.get("/fetch")
        def fetch(url: str):
            return requests.get(url, verify=False).text
        def store(password):
            return hashlib.md5(password.encode()).hexdigest()
    """,
    "py/service.py": """
        from fastapi import FastAPI
        from py.repo import find
        app = FastAPI()
        @app.get("/search")
        def search(q: str):
            return find(q)
    """,
    "py/repo.py": """
        def find(term, db=None):
            return db.execute("SELECT * FROM t WHERE name = '%s'" % term)
    """,
    "js/server.js": """
        const express = require('express');
        const app = express();
        app.get('/user', (req, res) => {
          const id = req.query.id;
          db.query(`SELECT * FROM users WHERE id = ${id}`);
        });
        app.use(cors({ origin: true, credentials: true }));
    """,
    "java/UserController.java": """
        @RestController
        public class UserController {
          @DeleteMapping("/users/{id}")
          public void delete(@PathVariable Long id) { repo.deleteById(id); }
        }
    """,
    "cs/OrdersController.cs": """
        [ApiController]
        public class OrdersController : ControllerBase {
          public void Run(string a) { var f = new BinaryFormatter(); }
        }
    """,
    "php/index.php": """
        <?php
        $id = $_GET['id'];
        mysqli_query($c, "SELECT * FROM u WHERE id = $id");
    """,
    "Dockerfile": "FROM python:latest\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n",
    "config/settings.py": "DEBUG = True\nALLOWED_HOSTS = ['*']\n",
    ".github/workflows/ci.yml": "on: [push]\njobs:\n  b:\n    steps:\n      - run: echo ${{ github.event.pull_request.title }}\n",
    "secrets/conf.py": f'aws_access_key_id = "{AWS}"\nDB_PASSWORD = "Tr0ub4dor&3xyz"\n',
    "sw/main.dart": "fn main() {}\n",
}

SECURE = {
    "py/app.py": """
        from fastapi import FastAPI, Depends, HTTPException
        import subprocess, hashlib, requests
        app = FastAPI()
        def get_current_user():
            raise HTTPException(status_code=401)
        @app.get("/netcheck")
        def ping(host: str, user=Depends(get_current_user)):
            subprocess.run(["ping", "-c1", host], check=True)
        @app.get("/orders/{order_id}")
        def order(order_id: int, user=Depends(get_current_user), db=None):
            return db.query(Order).filter_by(id=order_id, owner_id=user.id).first()
        @app.get("/health")
        def health():
            return "ok"
        def store(password):
            import bcrypt
            return bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    """,
    "py/repo.py": """
        def find(term, db=None):
            return db.execute("SELECT * FROM t WHERE name = %s", (term,))
    """,
    "js/server.js": """
        const express = require('express');
        const app = express();
        app.use(helmet());
        app.use(rateLimit({ windowMs: 60000, max: 100 }));
        app.get('/user', authenticate, (req, res) => {
          const id = parseInt(req.query.id, 10);
          db.query('SELECT * FROM users WHERE id = ?', [id]);
        });
        app.use(cors({ origin: 'https://app.example.com', credentials: true }));
    """,
    "Dockerfile": "FROM python:3.12-slim\nUSER app\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n",
    ".dockerignore": ".git\n.env*\n",
    "config/settings.py": "import os\nDEBUG = os.environ.get('DEBUG') == '1'\nALLOWED_HOSTS = ['app.example.com']\n",
    "secrets/conf.py": 'import os\naws_access_key_id = os.environ["AWS_ACCESS_KEY_ID"]\nDB_PASSWORD = os.environ["DB_PASSWORD"]\n',
}


def rules_found(res: engine.ScanResult) -> set[str]:
    return {f.rule_id for f in res.findings}


def test_vulnerable_repo_detection_recall(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, VULN))
    found = rules_found(res)
    expected = {
        "CG-PY-CMDI",  # command injection via request param
        "CG-PY-SQLI",  # interprocedural SQLi (service -> repo)
        "CG-PY-SSRF", "CG-TLS-001", "CG-CRYPTO-001",
        "CG-LX-SQLI",  # JS + PHP lexical
        "CG-AUTHN-001", "CG-AUTHZ-002", "CG-API-001",
        "CG-SAST-007",  # BinaryFormatter
        "CG-CFG-001", "CG-CFG-002", "CG-CFG-003", "CG-CFG-004", "CG-CFG-007",
        "CG-SEC-001", "CG-SEC-014",
    }
    missing = expected - found
    assert not missing, f"missed: {sorted(missing)}"
    assert res.failed_engines == []
    cov = res.inventory.coverage()
    assert set(cov["languages"]) >= {"python", "javascript", "java", "csharp", "php"}  # type: ignore[arg-type]
    assert cov["unsupported_source_files"] == {"dart": 1}
    # interprocedural path really spans files
    inter = next(f for f in res.findings if f.rule_id == "CG-PY-SQLI" and f.extra.get("interprocedural") == "true")
    assert {s.path for s in inter.trace} >= {"py/service.py", "py/repo.py"}


def test_secure_twin_has_no_findings_in_core_engines(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, SECURE), engines=[e for e in engine.ALL_ENGINES if e not in ("dependencies", "git_history")])
    assert res.findings == [], [(f.rule_id, f.path, f.line) for f in res.findings]


def test_secret_values_never_appear_in_any_output_field(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, VULN))
    blob = repr([f.__dict__ for f in res.findings])
    assert AWS not in blob and "Tr0ub4dor" not in blob


def test_engine_failure_is_isolated_and_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(ctx, st):
        raise RuntimeError("synthetic failure")

    monkeypatch.setitem(engine.RUNNERS, "sast", boom)
    res = engine.run_scan(write(tmp_path, VULN), engines=["sast", "secrets"])
    status = {s.name: s for s in res.statuses}
    assert status["sast"].status == "failed" and "synthetic failure" in status["sast"].error
    assert status["secrets"].status == "completed" and status["secrets"].findings > 0
    assert res.failed_engines == ["sast"]


def test_checkpoint_cancellation_propagates(tmp_path: Path) -> None:
    class Stop(BaseException):
        pass

    calls = {"n": 0}

    def cp() -> None:
        calls["n"] += 1
        if calls["n"] > 3:
            raise Stop

    with pytest.raises(Stop):
        engine.run_scan(write(tmp_path, VULN), checkpoint=cp)


def test_dependencies_engine_skips_loudly_without_catalog(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, {"requirements.txt": "django==1.11.0\n"}), engines=["dependencies"])
    st = res.statuses[0]
    assert st.status == "skipped" and st.warnings and "catalog" in st.warnings[0].lower()


def test_hostile_tree_symlink_binary_and_oversize(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    write(root, {"a.py": "x = 1\n"})
    (root / "blob.py").write_bytes(b"\x00\x01\x02" * 100)
    (root / "huge.py").write_text("#" + "a" * 2_100_000, encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("import os\nos.system(input())\n", encoding="utf-8")
    try:
        os.symlink(outside, root / "link.py")
    except (OSError, NotImplementedError):
        pass  # symlinks need privileges on Windows; the other cases still run
    res = engine.run_scan(root, engines=["injection"])
    paths = {f.path for f in res.findings}
    assert "link.py" not in paths and "outside.py" not in paths
    skipped = " ".join(res.inventory.skipped)
    assert "binary" in skipped and "exceeds" in skipped


def test_deeply_nested_python_does_not_crash(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, {"deep.py": "x = " + "(" * 400 + "1" + ")" * 400 + "\n"}), engines=["injection"])
    assert res.failed_engines == []  # RecursionError/SyntaxError is a reported warning, not a crash


def test_inline_suppression_requires_reason(tmp_path: Path) -> None:
    code = """
        import os
        from flask import request
        def a():
            os.system("ls " + request.args["x"])  # codeguard:ignore CG-PY-CMDI -- reviewed: value is allow-listed upstream
        def b():
            os.system("ls " + request.args["y"])  # codeguard:ignore CG-PY-CMDI
    """
    res = engine.run_scan(write(tmp_path, {"s.py": code}), engines=["injection"])
    assert len(res.suppressed) == 1 and "allow-listed" in res.suppressed[0].reason
    remaining = [f for f in res.findings if f.rule_id == "CG-PY-CMDI"]
    assert len(remaining) == 1 and "suppression_ignored" in remaining[0].extra


def test_correlation_raises_severity_only_with_unauthenticated_reachability(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, VULN), engines=["injection", "api_security", "authentication"])
    cmdi = next(f for f in res.findings if f.rule_id == "CG-PY-CMDI")
    assert cmdi.extra["endpoint_auth"] == "none-detected" and cmdi.severity == "critical"
    assert "severity_basis" in cmdi.extra
    sec = write(tmp_path / "s", {"app.py": SECURE["py/app.py"]})
    res2 = engine.run_scan(sec, engines=["injection"])
    assert res2.findings == []


def test_duplicate_findings_are_merged() -> None:
    a = EngineFinding("R", "e1", "t", "m", "high", "potential", "f.py", 3, code="x()", anchor="a")
    b = EngineFinding("R", "e2", "t", "m", "high", "probable", "f.py", 9, code="x()", anchor="a")
    out = correlate.correlate([a, b], [], [])
    assert len(out.findings) == 1 and out.duplicates_merged == 1 and out.findings[0].confidence == "probable"


def test_rule_versions_recorded_for_reproducibility(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, {"a.py": "x=1\n"}), engines=["sast"])
    assert res.versions["engine"] and res.versions["rule_catalog"] and "CG-CRYPTO-001" in res.versions["rules"]


def test_findings_are_deterministic(tmp_path: Path) -> None:
    root = write(tmp_path, VULN)
    a = engine.run_scan(root)
    b = engine.run_scan(root)
    assert [f.fingerprint for f in a.findings] == [f.fingerprint for f in b.findings]


def test_endpoint_inventory_is_populated(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, VULN), engines=["api_security"])
    paths = {(e.method, e.path) for e in res.endpoints}
    assert ("GET", "/netcheck") in paths and ("DELETE", "/users/{id}") in paths
    assert all(isinstance(e, Endpoint) for e in res.endpoints)


# ---------------------------------------------------------------- git history

def _log(*blocks: str) -> str:
    return "\n".join(blocks)


def test_git_history_finds_deleted_credential_and_removed_auth() -> None:
    log = _log(
        "@@@CG-COMMIT bbbbbbbbbbbbbbbb\x1f2026-03-02T10:00:00+00:00\x1fdev\x1fremove key and auth",
        "diff --git a/app.py b/app.py", "--- a/app.py", "+++ b/app.py", "@@ -1,2 +1,1 @@",
        f'-key = "{AWS}"', "-@login_required",
        "@@@CG-COMMIT aaaaaaaaaaaaaaaa\x1f2026-03-01T10:00:00+00:00\x1fdev\x1fadd config",
        "diff --git a/app.py b/app.py", "--- /dev/null", "+++ b/app.py", "@@ -0,0 +1,2 @@",
        f'+key = "{AWS}"', "+@login_required",
    )
    res = gitlog.analyze(log, head_fingerprints=set())
    secret = next(f for f in res.findings if f.rule_id == "CG-GIT-001")
    assert secret.extra["still_in_head"] == "false" and secret.extra["commit"].startswith("aaaa")
    assert secret.extra["removed_in_commit"].startswith("bbbb")
    assert AWS not in repr(secret.__dict__)
    assert any(f.rule_id == "CG-GIT-002" for f in res.findings)
    # still in HEAD -> flagged as such
    res2 = gitlog.analyze(log, head_fingerprints={fingerprint(AWS)})
    assert next(f for f in res2.findings if f.rule_id == "CG-GIT-001").extra["still_in_head"] == "true"


def test_git_history_engine_skipped_without_history(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, {"a.py": "x=1\n"}), engines=["git_history"])
    assert res.statuses[0].status == "skipped" and res.statuses[0].warnings


def test_vendored_javascript_libraries_are_matched_against_the_catalog(tmp_path: Path) -> None:
    from app.codeguard.vendored import detect
    from app.scanners.webapp.components import CveMatch

    jq = "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n" + "!function(a,b){}(window);\n" * 1500
    assert (detect("static/js/jquery.min.js", jq) or object()).__dict__ == {"name": "jquery", "version": "1.12.4", "path": "static/js/jquery.min.js"}
    tiny = "var tinymce = {majorVersion : '3', minorVersion : '5.8', releaseDate : '2012'};\n"
    assert detect("static/tinymce/tiny_mce.js", tiny).version == "3.5.8"  # type: ignore[union-attr]
    assert detect("static/js/jquery-3.5.1.min.js", "x=1;").version == "3.5.1"  # type: ignore[union-attr]
    assert detect("static/app.js", "var jquery = '9.9.9'; // our code\n") is None
    assert detect("static/lodash-bundle.js", "// uses lodash VERSION = '4.17.11' maybe\n") is None

    class Catalog:
        available = True
        stale = False
        updated_at = "2026-12-01"

        def match(self, product: str, version: str) -> list[CveMatch]:
            if product == "jquery" and version == "1.12.4":
                return [CveMatch("CVE-2020-11022", "jquery", version, "range", "<3.5.0", "test", "1", "2026-12-01")]
            return []

    root = write(tmp_path, {"static/js/jquery.min.js": jq, "routes/app.js": "const a = 1\n"})
    res = engine.run_scan(root, engines=["dependencies"], catalog=Catalog(), sbom=True)
    hits = [f for f in res.findings if f.rule_id == "CVE-2020-11022"]
    assert len(hits) == 1 and hits[0].path == "static/js/jquery.min.js" and "bundled copy" in hits[0].code
    assert res.sbom is not None and any(c.name == "jquery" and c.version == "1.12.4" for c in res.sbom.components)
    assert res.inventory.coverage()["vendored_libraries"] == [
        {"name": "jquery", "version": "1.12.4", "path": "static/js/jquery.min.js"}]


DRF_FILES = {
    "config/urls.py": "from django.urls import path, include\nurlpatterns = [path('api/', include('app.urls'))]\n",
    "app/urls.py": textwrap.dedent("""
        from django.urls import path
        from rest_framework import routers
        from .views import SignupView, ProfileView, MemberViewSet, SafeSignupView, StaffViewSet
        router = routers.DefaultRouter()
        router.register(r'members', MemberViewSet)
        router.register(r'staff', StaffViewSet)
        urlpatterns = [path('signup/', SignupView.as_view()), path('safe-signup/', SafeSignupView.as_view()),
                       path('profile/', ProfileView.as_view())]
        urlpatterns += router.urls
    """),
    "app/models.py": textwrap.dedent("""
        from django.contrib.auth.models import AbstractUser
        from django.db import models
        class Member(AbstractUser):
            role = models.CharField(max_length=10)
            ssh_key = models.CharField(max_length=100)
            nickname = models.CharField(max_length=20)
    """),
    "app/serializers.py": textwrap.dedent("""
        from rest_framework import serializers
        from .models import Member
        class SignupSerializer(serializers.ModelSerializer):
            class Meta:
                model = Member
                fields = ('username', 'password', 'role')
                extra_kwargs = {'password': {'write_only': True}}
        class SafeSignupSerializer(serializers.ModelSerializer):
            class Meta:
                model = Member
                fields = ('username', 'password', 'role')
                extra_kwargs = {'password': {'write_only': True}, 'role': {'read_only': True}}
        class PoppedSerializer(serializers.ModelSerializer):
            class Meta:
                model = Member
                fields = ('username', 'role')
            def create(self, validated_data):
                validated_data.pop('role', None)
                return Member.objects.create(**validated_data)
        class MemberSerializer(serializers.ModelSerializer):
            class Meta:
                model = Member
                fields = '__all__'
        class StaffSerializer(serializers.ModelSerializer):
            class Meta:
                model = Member
                fields = ('username', 'nickname')
    """),
    "app/views.py": textwrap.dedent("""
        from rest_framework import generics, viewsets
        from rest_framework.permissions import AllowAny, IsAuthenticated
        from .serializers import (SignupSerializer, SafeSignupSerializer, PoppedSerializer, MemberSerializer, StaffSerializer)
        class SignupView(generics.CreateAPIView):
            serializer_class = SignupSerializer
            permission_classes = [AllowAny]
        class SafeSignupView(generics.CreateAPIView):
            serializer_class = SafeSignupSerializer
            permission_classes = [AllowAny]
        class ProfileView(generics.CreateAPIView):
            serializer_class = PoppedSerializer
            permission_classes = [AllowAny]
        class MemberViewSet(viewsets.ModelViewSet):
            queryset = Member.objects.all()
            serializer_class = MemberSerializer
            permission_classes = [IsAuthenticated]
        class StaffViewSet(viewsets.ModelViewSet):
            queryset = Member.objects.all()
            serializer_class = StaffSerializer
            permission_classes = [IsAuthenticated]
    """),
}


def test_drf_serializer_fields_writable_and_readable(tmp_path: Path) -> None:
    res = engine.run_scan(write(tmp_path, DRF_FILES), engines=["api_security"], intelligence=False, sbom=False)
    got = sorted((f.rule_id, f.extra["serializer"], f.extra["field"], f.severity) for f in res.findings if f.rule_id.startswith("CG-DRF"))
    assert got == sorted([
        ("CG-DRF-001", "MemberSerializer", "groups", "medium"),
        ("CG-DRF-001", "MemberSerializer", "is_staff", "medium"),
        ("CG-DRF-001", "MemberSerializer", "is_superuser", "medium"),
        ("CG-DRF-001", "MemberSerializer", "role", "medium"),
        ("CG-DRF-001", "MemberSerializer", "user_permissions", "medium"),
        ("CG-DRF-001", "MemberSerializer", "is_active", "medium"),
        ("CG-DRF-001", "SignupSerializer", "role", "high"),
        ("CG-DRF-002", "MemberSerializer", "password", "medium"),
        ("CG-DRF-002", "MemberSerializer", "ssh_key", "medium"),
    ])
