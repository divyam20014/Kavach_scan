"""Run Kavach (in process) and the optional reference tools, and load what they report.

The reference tools are comparison aids for the benchmark only: nothing in `app/` calls them,
they are never downloaded or updated here, and they only read rule packs and databases the
operator already placed on disk.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess  # noqa: S404  (argv lists only, shell=False, see _execute)
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from bench.loaders import load_gitleaks, load_semgrep, load_trivy
from bench.model import Area, BenchFinding, BenchInputError, normalize_path

Status = Literal["ok", "unavailable", "failed", "timeout"]
REFERENCE_TOOLS = ("semgrep", "trivy", "gitleaks")
_COVERS: dict[str, Area] = {"semgrep": "sast", "trivy": "sca", "gitleaks": "secrets"}
_LOADERS: dict[str, Callable[..., list[BenchFinding]]] = {
    "semgrep": load_semgrep,
    "trivy": load_trivy,
    "gitleaks": load_gitleaks,
}

SAST_ENGINES = [
    "injection",
    "sast",
    "authentication",
    "authorization",
    "api_security",
    "configuration",
    "sensitive_data",
    "business_logic",
    "iac",
    "container",
    "contract",
    "rules",
]


@dataclass(frozen=True)
class RunResult:
    tool: str
    status: Status
    findings: list[BenchFinding] = field(default_factory=list)
    seconds: float = 0.0
    version: str = ""
    detail: str = ""


def available(tool: str) -> bool:
    return tool == "kavach" or shutil.which(tool) is not None


def build_argv(
    tool: str,
    area: Area,
    root: Path,
    out_file: Path | None,
    *,
    rules_dir: Path | None = None,
    cache_dir: Path | None = None,
) -> list[str] | None:
    """The command to run, or `None` when the tool does not cover `area` or lacks local data."""
    if _COVERS.get(tool) != area:
        return None
    if tool == "semgrep":
        if rules_dir is None or not rules_dir.is_dir():
            return None
        return [
            "semgrep",
            "scan",
            "--config",
            str(rules_dir),
            "--json",
            "--metrics=off",
            "--disable-version-check",
            str(root),
        ]
    if tool == "trivy":
        if cache_dir is None or not (cache_dir / "db" / "trivy.db").is_file():
            return None
        return [
            "trivy",
            "fs",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--skip-db-update",
            "--offline-scan",
            "--cache-dir",
            str(cache_dir),
            str(root),
        ]
    if tool == "gitleaks":
        if out_file is None:
            return None
        return [
            "gitleaks",
            "detect",
            "--source",
            str(root),
            "--no-git",
            "--report-format",
            "json",
            "--report-path",
            str(out_file),
            "--exit-code",
            "0",
        ]
    return None


def _tool_env() -> dict[str, str]:
    """Switch off every version check and telemetry call the reference tools know about."""
    return {
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "SEMGREP_SEND_METRICS": "off",
        "TRIVY_SKIP_VERSION_CHECK": "true",
    }


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    if os.name == "nt":
        subprocess.run(  # noqa: S603  (fixed argv, shell=False)
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],  # noqa: S607
            capture_output=True,
            check=False,
            timeout=30,
        )
    else:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    with contextlib.suppress(OSError):
        proc.kill()


def _execute(
    argv: list[str], timeout: int, env: dict[str, str] | None = None
) -> tuple[int, str, str]:
    """Run `argv` and return `(exit status, stdout, stderr)` decoded as UTF-8.

    Output goes to files, not pipes, so a grandchild that outlives the tool cannot hold the
    call open; on timeout the whole process tree is killed. Raises `subprocess.TimeoutExpired`
    or `OSError`.
    """
    full_env = {**os.environ, **(env or {})}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        out_path, err_path = Path(td) / "stdout", Path(td) / "stderr"
        extra: dict[str, Any] = {} if os.name == "nt" else {"start_new_session": True}
        with out_path.open("wb") as out, err_path.open("wb") as err:
            proc = subprocess.Popen(  # noqa: S603  (argv list from build_argv, shell=False)
                argv,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                env=full_env,
                shell=False,
                **extra,
            )
            try:
                code = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill_tree(proc)
                proc.wait()
                raise
        return (
            code,
            out_path.read_text(encoding="utf-8", errors="replace"),
            err_path.read_text(encoding="utf-8", errors="replace"),
        )


def _version(tool: str) -> str:
    try:
        _code, out, err = _execute([tool, "--version"], 30, _tool_env())
    except (OSError, subprocess.SubprocessError):
        return ""
    lines = (out or err).strip().splitlines()
    return lines[0] if lines else ""


def _why_unavailable(tool: str, area: Area) -> str:
    if _COVERS.get(tool) != area:
        return f"{tool} does not cover {area}"
    if tool == "semgrep":
        return "needs --rules-dir with local rule files (registry packs are never fetched)"
    if tool == "trivy":
        return "needs --trivy-cache with a database already on disk (never downloaded)"
    return "cannot build a command"


def run_tool(
    tool: str,
    area: Area,
    root: Path,
    timeout: int = 900,
    *,
    rules_dir: Path | None = None,
    cache_dir: Path | None = None,
    catalog: Any = None,
    advisory_data_dir: Path | None = None,
) -> RunResult:
    if tool == "kavach":
        return _run_kavach(area, root, catalog, advisory_data_dir)
    if not available(tool):
        return RunResult(tool, "unavailable", detail=f"{tool} is not installed")
    with tempfile.TemporaryDirectory() as td:
        out_file = Path(td) / "report.json"
        argv = build_argv(tool, area, root, out_file, rules_dir=rules_dir, cache_dir=cache_dir)
        if argv is None:
            return RunResult(tool, "unavailable", detail=_why_unavailable(tool, area))
        version = _version(tool)
        start = time.monotonic()
        try:
            code, stdout, stderr = _execute(argv, timeout, _tool_env())
        except subprocess.TimeoutExpired:
            return RunResult(
                tool,
                "timeout",
                seconds=time.monotonic() - start,
                version=version,
                detail=f"no result after {timeout}s",
            )
        except OSError as exc:
            return RunResult(tool, "failed", version=version, detail=str(exc))
        seconds = time.monotonic() - start
        text = (
            out_file.read_text(encoding="utf-8", errors="replace")
            if tool == "gitleaks" and out_file.exists()
            else stdout
        )
        try:
            found = _LOADERS[tool](text, root=str(root))
        except BenchInputError as exc:
            return RunResult(
                tool,
                "failed",
                seconds=seconds,
                version=version,
                detail=f"{exc} {stderr.strip()[:300]}".strip(),
            )
        if code != 0 and not found:
            return RunResult(
                tool,
                "failed",
                seconds=seconds,
                version=version,
                detail=stderr.strip()[:500] or f"exit status {code}",
            )
        return RunResult(tool, "ok", found, seconds, version)


def run_rule_engine(root: Path) -> RunResult:
    """Run only the pattern-rule engine over `root` (scored as the sast area)."""
    return _run_kavach("sast", root, None, engines=["rules"])


def _run_kavach(
    area: Area,
    root: Path,
    catalog: Any,
    advisory_data_dir: Path | None = None,
    engines: list[str] | None = None,
) -> RunResult:
    advisories: Any = None
    if area == "sca" and advisory_data_dir is not None:
        from app.advisory.store import AdvisoryStore  # lazy, like the engine import below

        store = AdvisoryStore(advisory_data_dir)
        advisories = store if store.status().installed else None
    if (
        area == "sca"
        and advisories is None
        and (catalog is None or not getattr(catalog, "available", False))
    ):
        return RunResult(
            "kavach",
            "unavailable",
            detail="no advisory snapshot or catalog supplied; the dependency engine needs one "
            "(--advisory-data-dir with an installed snapshot)",
        )
    by_area = {"sast": SAST_ENGINES, "secrets": ["secrets"], "sca": ["dependencies"]}
    engines = engines or by_area[area]
    start = time.monotonic()
    try:
        from app.codeguard import engine  # lazy: the harness is importable without the app

        res = engine.run_scan(
            root,
            engines,
            sbom=False,
            git_log=lambda: None,
            catalog=catalog,
            advisories=advisories,
            triage=False,  # recorded rows are scored on the full list
        )
    except Exception as exc:  # noqa: BLE001  (any engine crash is a result, not a harness crash)
        return RunResult("kavach", "failed", seconds=time.monotonic() - start, detail=repr(exc))
    seconds = time.monotonic() - start
    failed = [s.name for s in res.statuses if s.status == "failed"]
    found = [_kavach_finding(f, area, root) for f in res.findings]
    status: Status = "failed" if failed and len(failed) == len(engines) else "ok"
    return RunResult(
        "kavach",
        status,
        found,
        seconds,
        detail=f"failed engines: {', '.join(failed)}" if failed else "",
    )


def _kavach_finding(f: Any, area: Area, root: Path) -> BenchFinding:
    path = normalize_path(f.path, str(root))
    if area == "secrets":
        return BenchFinding("kavach", area, path, f.line, f.rule_id, "secret")
    if area == "sca":
        extra = f.extra or {}
        return BenchFinding(
            "kavach",
            area,
            path,
            0,
            f.rule_id,
            "dependency",
            package=extra.get("package", ""),
            version=extra.get("version", ""),
            advisory=f.rule_id,
        )
    vuln = f"cwe-{f.cwe[0]}" if f.cwe else f.rule_id.lower()
    return BenchFinding("kavach", area, path, f.line, f.rule_id, vuln)
