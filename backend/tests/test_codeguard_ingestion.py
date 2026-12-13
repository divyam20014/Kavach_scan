"""Repository ingestion: branch/tag/commit selection and safe ZIP upload for CodeGuard."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.codeguard import runner as cg_runner
from app.core.settings import RuntimeSettings
from app.scanners.repo_scan import git_clone
from app.scanners.repo_scan import runner as repo_runner
from app.scanners.repo_scan.git_clone import GitCloneArgvError
from app.storage import source_upload as su
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import APP, make_project_for, run_job


def run_url(repo: Any, settings: Any, project: Any, params: dict[str, Any]) -> Any:
    return run_job(
        repo,
        settings,
        project,
        params,
        runner=cg_runner.CodeGuardRunner(git_availability=lambda: GIT or ""),
    )


GIT = shutil.which("git")
ENGINES = ["injection", "api_security", "authentication", "secrets"]
URL = "https://example.test/acme/app.git"


# ------------------------------------------------------------------ ref validation and argv


@pytest.mark.parametrize(
    "ref",
    [
        "-x",
        "--upload-pack=touch /tmp/x",
        "a..b",
        "a b",
        "feature/",
        "x.lock",
        "a//b",
        ".hidden",
        "a/.b",
        "v1@{1}",
        "a~1",
        "a^",
        "a:b",
        "a\\b",
        "a*",
        "",
        "x" * 201,
        "bad\nref",
    ],
)
def test_unsafe_refs_are_rejected(ref: str) -> None:
    with pytest.raises(GitCloneArgvError):
        git_clone.validate_git_ref(ref)
    errors = cg_runner.validate_parameters({"git_ref": ref}, None)  # type: ignore[arg-type]
    assert errors or ref == ""


@pytest.mark.parametrize(
    "ref", ["main", "release/1.2", "v1.0.0", "feature_x-2", "a" * 40, "abc1234"]
)
def test_normal_refs_are_accepted(ref: str) -> None:
    git_clone.validate_git_ref(ref)
    assert cg_runner.validate_parameters({"git_ref": ref}, None) == []  # type: ignore[arg-type]


def test_branch_argv_adds_branch_flag_before_the_url() -> None:
    argv = git_clone.build_clone_argv("git", URL, Path("d"), ref="release/1.2")
    i = argv.index("--branch")
    assert argv[i + 1] == "release/1.2" and i < argv.index(URL)
    assert "--branch" not in git_clone.build_clone_argv("git", URL, Path("d"))


def test_a_commit_id_cannot_be_used_as_a_branch_and_non_https_is_refused() -> None:
    with pytest.raises(GitCloneArgvError):
        git_clone.build_clone_argv("git", URL, Path("d"), ref="a" * 40)
    sha = "0123456789abcdef0123456789abcdef01234567"
    argvs = git_clone.build_commit_checkout_argvs("git", URL, Path("d"), sha)
    assert [a[a.index("init") if "init" in a else a.index("remote")] for a in argvs[:2]] == [
        "init",
        "remote",
    ]
    assert argvs[2][-2:] == ["origin", sha] and argvs[3][-2:] == ["--quiet", "FETCH_HEAD"]
    for bad in ("file:///etc", "ssh://h/r", "ext::sh -c x", "http://h/r"):
        with pytest.raises(GitCloneArgvError):
            git_clone.build_commit_checkout_argvs("git", bad, Path("d"), sha)
    with pytest.raises(GitCloneArgvError):
        git_clone.build_commit_checkout_argvs("git", URL, Path("d"), "main")


def test_git_ref_and_upload_id_cannot_be_combined_and_ids_are_checked() -> None:
    errors = cg_runner.validate_parameters(
        {"git_ref": "main", "upload_id": "src_" + "a" * 32},
        None,  # type: ignore[arg-type]
    )
    assert any("cannot be combined" in e for e in errors)
    errors = cg_runner.validate_parameters({"upload_id": "../../etc"}, None)  # type: ignore[arg-type]
    assert any("not a valid uploaded-source id" in e for e in errors)
    errors = cg_runner.validate_parameters({"git_ref": 5}, None)  # type: ignore[arg-type]
    assert any("must be text" in e for e in errors)


# ------------------------------------------------------------------ real git, local transport


def _git(cwd: Path, *args: str) -> str:
    out = subprocess.run(  # noqa: S603
        [GIT or "git", *args], cwd=cwd, check=True, capture_output=True, text=True
    )
    return out.stdout.strip()


@pytest.fixture
def origin(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """A real local repository: `main` is benign, `dev` adds a vulnerable file, tag `v1` is
    the benign commit. Returns the path and the commit ids."""
    if GIT is None:
        pytest.skip("git is not installed")
    src = tmp_path / "origin"
    src.mkdir()
    _git(src, "init", "-q", "-b", "main")
    _git(src, "config", "user.email", "t@example.test")
    _git(src, "config", "user.name", "t")
    _git(src, "config", "core.autocrlf", "false")
    (src / "README.md").write_text("hello\n", encoding="utf-8")
    _git(src, "add", ".")
    _git(src, "commit", "-qm", "benign")
    ids = {"main": _git(src, "rev-parse", "HEAD")}
    _git(src, "tag", "v1")
    _git(src, "checkout", "-qb", "dev")
    (src / "app.py").write_text(APP, encoding="utf-8")
    _git(src, "add", ".")
    _git(src, "commit", "-qm", "vulnerable")
    ids["dev"] = _git(src, "rev-parse", "HEAD")
    _git(src, "checkout", "-q", "main")
    return src, ids


@pytest.fixture
def local_transport(monkeypatch: pytest.MonkeyPatch, origin: tuple[Path, dict[str, str]]) -> None:
    """Point the real clone logic at the local repository: the host check is skipped and the
    argv builders get `file://` URLs (which production code never accepts) so that real git
    exercises the ref-handling flow. Everything else -- flags, ordering, process wrapper,
    error handling -- is the production code path."""
    src = origin[0]
    file_url = src.resolve().as_uri()
    allow = ["-c", "protocol.file.allow=always"]
    monkeypatch.setattr(repo_runner, "check_clone_host_not_blocked", lambda *a, **k: None)
    real_clone = git_clone.build_clone_argv
    real_commit = git_clone.build_commit_checkout_argvs
    monkeypatch.setattr(git_clone, "validate_https_url", lambda url: None)

    def clone(git: str, url: str, dest: Path, **kw: Any) -> list[str]:
        argv = real_clone(git, file_url, dest, **kw)
        return [argv[0], *allow, *argv[1:]]

    def commit(git: str, url: str, dest: Path, sha: str, **kw: Any) -> list[list[str]]:
        argvs = real_commit(git, file_url, dest, sha, **kw)
        return [[a[0], *allow, *a[1:]] for a in argvs]

    monkeypatch.setattr(repo_runner, "build_clone_argv", clone)
    monkeypatch.setattr(repo_runner, "build_commit_checkout_argvs", commit)


def _url_project(repo: StorageRepository, tmp_path: Path) -> Any:
    project = make_project_for(repo, tmp_path / "unused")
    return repo.update_project(
        project.project_id,
        {"repository_path": "", "repository_url": URL},
        expected_revision=project.revision,
    )


def _summary(repo: StorageRepository, project: Any, scan: Any) -> Any:
    return json.loads(
        repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_summary.json")
    )


@pytest.mark.parametrize(
    ("ref", "finds_vuln"), [(None, False), ("dev", True), ("v1", False), ("main", False)]
)
def test_branch_and_tag_selection_scans_that_revision(
    repo: StorageRepository,
    settings: RuntimeSettings,
    tmp_path: Path,
    local_transport: None,
    ref: str | None,
    finds_vuln: bool,
) -> None:
    project = _url_project(repo, tmp_path)
    params: dict[str, Any] = {"engines": ENGINES}
    if ref:
        params["git_ref"] = ref
    scan = run_url(repo, settings, project, params)
    assert scan.state.value in ("completed", "completed_with_warnings"), (
        scan.errors,
        scan.warnings,
    )
    summary = _summary(repo, project, scan)
    assert (summary["findings_total"] > 0) is finds_vuln
    assert summary["source"]["kind"] == "git_url"
    assert summary["source"]["ref"] == (ref or "(default branch)")


def test_commit_selection_scans_exactly_that_commit(
    repo: StorageRepository,
    settings: RuntimeSettings,
    tmp_path: Path,
    local_transport: None,
    origin: tuple[Path, dict[str, str]],
) -> None:
    project = _url_project(repo, tmp_path)
    src, ids = origin
    # allow fetching a bare commit id from the local server, as GitHub-style hosts do
    _git(src, "config", "uploadpack.allowAnySHA1InWant", "true")
    vulnerable = run_url(repo, settings, project, {"engines": ENGINES, "git_ref": ids["dev"]})
    assert vulnerable.state.value in ("completed", "completed_with_warnings"), vulnerable.errors
    assert _summary(repo, project, vulnerable)["findings_total"] > 0
    benign = run_url(repo, settings, project, {"engines": ENGINES, "git_ref": ids["main"]})
    assert benign.state.value in ("completed", "completed_with_warnings"), benign.errors
    assert _summary(repo, project, benign)["findings_total"] == 0


def test_an_unknown_ref_fails_clearly_and_never_falls_back_to_the_default_branch(
    repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path, local_transport: None
) -> None:
    project = _url_project(repo, tmp_path)
    scan = run_url(repo, settings, project, {"engines": ENGINES, "git_ref": "no-such-branch"})
    assert scan.state.value == "failed"
    log = " ".join(scan.errors)
    assert "while fetching ref 'no-such-branch'" in log
    with pytest.raises(Exception, match="not found"):
        repo.read_scan_output(project.project_id, scan.scan_id, "codeguard_summary.json")


def test_git_ref_on_a_local_path_project_is_refused_not_ignored(
    repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path
) -> None:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ENGINES, "git_ref": "main"})
    assert scan.state.value == "failed"
    assert any("git_ref needs a project that clones" in e for e in scan.errors)


# ------------------------------------------------------------------ archive extraction safety


def make_zip(entries: dict[str, bytes | str], *, modes: dict[str, int] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (modes or {}).get(name, stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return buf.getvalue()


def extract(tmp_path: Path, raw: bytes) -> tuple[su.ExtractResult, Path]:
    dest = tmp_path / "out"
    dest.mkdir(exist_ok=True)
    return su.extract_source_archive(raw, dest), dest


@pytest.mark.parametrize(
    "name",
    [
        "../evil.py",
        "a/../../evil.py",
        "/etc/passwd",
        "C:/Windows/x.py",
        "C:evil.py",
        "a\\..\\..\\x.py",
        "a/./b.py",
    ],
)
def test_traversal_and_absolute_paths_reject_the_whole_archive(tmp_path: Path, name: str) -> None:
    raw = make_zip({"ok.py": "x = 1\n", name: "boom"})
    with pytest.raises(su.SourceArchiveError):
        extract(tmp_path, raw)
    assert not (tmp_path / "evil.py").exists()


def test_symlink_and_special_entries_reject_the_archive(tmp_path: Path) -> None:
    link = make_zip({"ok.py": "x", "l": "/etc/passwd"}, modes={"l": stat.S_IFLNK | 0o777})
    with pytest.raises(su.SourceArchiveError, match="regular files"):
        extract(tmp_path, link)
    dev = make_zip({"ok.py": "x", "d": ""}, modes={"d": stat.S_IFCHR | 0o600})
    with pytest.raises(su.SourceArchiveError, match="regular files"):
        extract(tmp_path, dev)


def test_duplicate_and_case_colliding_names_are_rejected(tmp_path: Path) -> None:
    raw = make_zip({"App.py": "a", "app.py": "b"})
    with pytest.raises(su.SourceArchiveError, match="case-colliding"):
        extract(tmp_path, raw)


def test_not_a_zip_and_empty_archives_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(su.SourceArchiveError, match="not a ZIP"):
        extract(tmp_path, b"hello world, definitely not a zip")
    with pytest.raises(su.SourceArchiveError, match="no extractable files"):
        extract(tmp_path, make_zip({"only/": b""}))
    with pytest.raises(su.SourceArchiveError, match="malformed|not a ZIP"):
        extract(tmp_path, b"PK\x03\x04" + b"\x00" * 40)


def test_wrapper_directory_is_stripped_and_nested_archives_are_kept_as_inert_files(
    tmp_path: Path,
) -> None:
    inner = make_zip({"deep.py": "y = 2\n"})
    raw = make_zip({"proj-main/app.py": "x = 1\n", "proj-main/lib/vendor.zip": inner})
    result, dest = extract(tmp_path, raw)
    assert result.file_count == 2
    assert (dest / "app.py").read_text() == "x = 1\n"
    assert (dest / "lib" / "vendor.zip").read_bytes() == inner
    assert not (dest / "lib" / "deep.py").exists()  # never extracted recursively


def test_oversized_and_unsupported_entries_are_skipped_and_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(su, "MAX_FILE_BYTES", 1000)
    raw = make_zip(
        {
            "ok.py": "x = 1\n",
            "big.bin": b"A" * 5000,
            "con.txt": "reserved on windows",
            "d/trailing.": "dot",
            "q?.py": "bad char",
            "deep/" + "x/" * 120 + "f.py": "too long",
        }
    )
    result, dest = extract(tmp_path, raw)
    assert result.file_count == 1 and (dest / "ok.py").is_file()
    assert result.skipped_total == 5
    reasons = {path.split("/")[-1]: why for path, why in result.skipped}
    assert "larger than" in reasons["big.bin"]
    assert "operating system" in reasons["con.txt"] and "path too long" in reasons["f.py"]
    assert not (dest / "big.bin").exists()


def test_a_decompression_bomb_is_stopped_by_actual_bytes_not_header_claims(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(su, "MAX_FILE_BYTES", 10_000)
    monkeypatch.setattr(su, "MAX_EXTRACTED_BYTES", 25_000)
    raw = make_zip({f"f{i}.txt": b"0" * 9_000 for i in range(10)})
    assert len(raw) < 5_000  # tiny archive, large expansion
    with pytest.raises(su.SourceArchiveError, match="expands beyond"):
        extract(tmp_path, raw)


def test_entry_count_and_archive_size_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(su, "MAX_ENTRIES", 3)
    with pytest.raises(su.SourceArchiveError, match="more than 3 entries"):
        extract(tmp_path, make_zip({f"f{i}.py": "x" for i in range(4)}))
    monkeypatch.setattr(su, "MAX_ARCHIVE_BYTES", 50)
    with pytest.raises(su.SourceArchiveError, match="limit"):
        extract(tmp_path, make_zip({"a.py": "x" * 500}))


def test_files_are_written_without_execute_bits(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("execute bits are not meaningful on Windows")
    raw = make_zip({"run.sh": "#!/bin/sh\necho hi\n"}, modes={"run.sh": stat.S_IFREG | 0o755})
    _, dest = extract(tmp_path, raw)
    assert not (dest / "run.sh").stat().st_mode & stat.S_IXUSR


# ------------------------------------------------------------------ upload API and scanning


def upload(client: TestClient, project_id: str, raw: bytes, name: str = "src.zip") -> Any:
    return client.post(
        f"/api/projects/{project_id}/sources", files={"file": (name, raw, "application/zip")}
    )


@pytest.fixture
def project(repo: StorageRepository, tmp_path: Path) -> Any:
    empty = tmp_path / "empty"
    empty.mkdir()
    return make_project_for(repo, empty)


def test_upload_list_delete_and_audit(
    client: TestClient, repo: StorageRepository, project: Any
) -> None:
    pid = project.project_id
    raw = make_zip({"repo/app.py": APP, "repo/README.md": "# hi\n"})
    r = upload(client, pid, raw, "..\\..\\evil name.zip")
    assert r.status_code == 201, r.text
    meta = r.json()
    assert meta["file_count"] == 2 and meta["skipped_count"] == 0
    assert (
        meta["upload_id"].startswith("src_")
        and "/" not in meta["filename"]
        and ".." not in meta["filename"]
    )
    assert len(meta["sha256"]) == 64 and meta["size_bytes"] == len(raw)
    assert [u["upload_id"] for u in client.get(f"/api/projects/{pid}/sources").json()] == [
        meta["upload_id"]
    ]
    assert client.delete(f"/api/projects/{pid}/sources/{meta['upload_id']}").status_code == 204
    assert client.get(f"/api/projects/{pid}/sources").json() == []
    assert client.delete(f"/api/projects/{pid}/sources/{meta['upload_id']}").status_code == 404
    actions = {e.action.value for e in repo.audit.list(limit=50).items}
    assert {"source_uploaded", "source_deleted"} <= actions


def test_hostile_uploads_are_rejected_with_422_and_leave_nothing_behind(
    client: TestClient, repo: StorageRepository, project: Any
) -> None:
    pid = project.project_id
    for raw in (
        make_zip({"../escape.py": "x"}),
        b"not a zip",
        make_zip({"a/": b""}),
    ):
        assert upload(client, pid, raw).status_code == 422
    assert client.get(f"/api/projects/{pid}/sources").json() == []
    sources = repo.root / "projects" / pid / "sources"
    assert not sources.exists() or not any(sources.iterdir())
    assert upload(client, "prj_" + "0" * 32, make_zip({"a.py": "x"})).status_code == 404


def test_upload_count_is_capped(
    client: TestClient, project: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.storage import repository as repository_module

    monkeypatch.setattr(repository_module, "MAX_SOURCE_UPLOADS_PER_PROJECT", 2)
    for _ in range(2):
        assert upload(client, project.project_id, make_zip({"a.py": "x = 1\n"})).status_code == 201
    assert upload(client, project.project_id, make_zip({"a.py": "x = 1\n"})).status_code in (
        413,
        422,
    )


def test_scan_of_an_uploaded_archive_finds_issues_and_records_its_source(
    client: TestClient, repo: StorageRepository, settings: RuntimeSettings, project: Any
) -> None:
    pid = project.project_id
    meta = upload(client, pid, make_zip({"repo-main/app.py": APP})).json()
    scan = run_job(repo, settings, project, {"engines": ENGINES, "upload_id": meta["upload_id"]})
    assert scan.state.value in ("completed", "completed_with_warnings"), (
        scan.errors,
        scan.warnings,
    )
    summary = _summary(repo, project, scan)
    assert summary["findings_total"] > 0
    assert summary["source"] == {
        "kind": "upload",
        "upload_id": meta["upload_id"],
        "filename": "src.zip",
        "sha256": meta["sha256"],
        "files": 1,
        "skipped": 0,
    }
    findings = json.loads(repo.read_scan_output(pid, scan.scan_id, "codeguard_findings.json"))[
        "findings"
    ]
    assert any(f["path"] == "app.py" for f in findings)  # wrapper directory stripped
    # the report says what was scanned
    rep = client.post(
        f"/api/projects/{pid}/scans/{scan.scan_id}/codeguard/report", json={"formats": ["json"]}
    )
    assert rep.status_code == 201, rep.text
    data = client.get(f"/api/projects/{pid}/reports/{rep.json()['report_id']}/download/json").json()
    assert "uploaded archive src.zip" in data["project"]["repository"]


def test_scan_reports_skipped_archive_entries(
    client: TestClient,
    repo: StorageRepository,
    settings: RuntimeSettings,
    project: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(su, "MAX_FILE_BYTES", 2000)
    meta = upload(
        client, project.project_id, make_zip({"app.py": APP, "blob.bin": b"B" * 5000})
    ).json()
    assert meta["skipped_count"] == 1 and meta["skipped"][0]["path"] == "blob.bin"
    scan = run_job(repo, settings, project, {"engines": ENGINES, "upload_id": meta["upload_id"]})
    assert any("not extracted" in w for w in scan.warnings)
    assert _summary(repo, project, scan)["source"]["skipped"] == 1


def test_a_missing_or_foreign_upload_fails_the_scan_clearly(
    client: TestClient,
    repo: StorageRepository,
    settings: RuntimeSettings,
    project: Any,
    tmp_path: Path,
) -> None:
    mine = upload(client, project.project_id, make_zip({"a.py": "x = 1\n"})).json()["upload_id"]
    client.delete(f"/api/projects/{project.project_id}/sources/{mine}")
    gone = run_job(repo, settings, project, {"engines": ENGINES, "upload_id": mine})
    assert gone.state.value == "failed" and any("not found" in e for e in gone.errors)

    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other = make_project_for(repo, other_dir)
    theirs = upload(client, other.project_id, make_zip({"app.py": APP})).json()["upload_id"]
    crossed = run_job(repo, settings, project, {"engines": ENGINES, "upload_id": theirs})
    assert crossed.state.value == "failed"  # another project's upload is never readable here


def test_project_deletion_removes_uploaded_sources(
    client: TestClient, repo: StorageRepository, project: Any
) -> None:
    meta = upload(client, project.project_id, make_zip({"a.py": "x = 1\n"})).json()
    tree = repo.source_upload_tree(project.project_id, meta["upload_id"])
    assert tree.is_dir()
    repo.delete_project(project.project_id)
    assert not tree.exists()


def test_bundled_third_party_javascript_is_left_out(tmp_path: Path) -> None:
    from app.codeguard.inventory import build_inventory, looks_bundled

    minified = "var a=1;" * 5000  # one 40 KB line
    (tmp_path / "static").mkdir()
    (tmp_path / "static" / "app.min.js").write_text(minified)
    (tmp_path / "static" / "tinymce").mkdir()
    (tmp_path / "static" / "tinymce" / "plugin.js").write_text("function f(){return 1}\n")
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "login.js").write_text("app.get('/x', (req, res) => res.send(req.query.q))\n")
    big_own_code = "function handler(req, res) {\n  res.send(req.query.q)\n}\n" * 2000  # 100 KB, several lines
    (tmp_path / "routes" / "big.js").write_text(big_own_code)
    inv = build_inventory(tmp_path)
    kept = sorted(f.path for f in inv.files)
    assert kept == ["routes/big.js", "routes/login.js"]
    assert inv.bundled == 2 and inv.coverage()["bundled_files_skipped"] == 2
    assert not looks_bundled("lib/util.js", "x = 1\n", "javascript")
    assert not looks_bundled("static/app.min.js", minified, "python")


def test_library_copied_under_a_dependency_directory_with_its_own_licence_is_left_out(tmp_path: Path) -> None:
    from app.codeguard.inventory import build_inventory

    (tmp_path / "deps" / "lua").mkdir(parents=True)
    (tmp_path / "deps" / "lua" / "COPYING").write_text("MIT")
    (tmp_path / "deps" / "lua" / "lstrlib.c").write_text("int f(char *s) { char b[8]; strcpy(b, s); return 0; }\n")
    (tmp_path / "deps" / "lua" / "src").mkdir()
    (tmp_path / "deps" / "lua" / "src" / "lvm.c").write_text("int g(char *s) { return 0; }\n")
    (tmp_path / "deps" / "ours").mkdir()  # no licence file of its own: the project's code
    (tmp_path / "deps" / "ours" / "main.c").write_text("int main(void) { return 0; }\n")
    (tmp_path / "packages" / "api").mkdir(parents=True)  # a monorepo package with a LICENSE is not a dependency directory
    (tmp_path / "packages" / "api" / "LICENSE").write_text("MIT")
    (tmp_path / "packages" / "api" / "index.js").write_text("app.get('/x', (req, res) => res.send(req.query.q))\n")
    inv = build_inventory(tmp_path)
    kept = {f.path for f in inv.files}
    assert "deps/ours/main.c" in kept and "packages/api/index.js" in kept
    assert not {p for p in kept if p.startswith("deps/lua/")}
