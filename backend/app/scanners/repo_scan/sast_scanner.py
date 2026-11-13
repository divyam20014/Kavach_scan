"""Pure-Python SAST + infrastructure-as-code scanner (replaces Semgrep and Trivy's
misconfiguration scanner). No subprocess, no external binary, no network access.

- Python files are parsed with the stdlib `ast` module and checked by a small
  `ast.NodeVisitor` -- a real parse tree, not a text guess.
- Other source files (JS/TS, Java, Go) are checked with line/regex rules.
- Infrastructure-as-code files (Dockerfile, Kubernetes YAML via `yaml.safe_load` --
  never `yaml.load` -- and a small set of Terraform patterns) are checked structurally
  where YAML parsing makes that possible, line/regex otherwise.

See `sast_rules.py` for the rule catalog and each rule's confidence rationale.
"""

from __future__ import annotations

import ast
import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from app.models.common import Confidence, Severity
from app.scanners.repo_scan.sast_rules import CATALOG_VERSION, RULES

MAX_FILE_BYTES = 5_000_000
MAX_FILES = 20_000
MAX_FINDINGS = 5_000

SKIP_DIR_NAMES = frozenset(
    {
        ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox",
        ".mypy_cache", ".pytest_cache", "vendor",
    }
)

_JS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_JAVA_EXTENSIONS = frozenset({".java"})
_GO_EXTENSIONS = frozenset({".go"})
_EXT_LANGUAGE: dict[str, str] = {}
_EXT_LANGUAGE.update(dict.fromkeys(_JS_EXTENSIONS, "js"))
_EXT_LANGUAGE.update(dict.fromkeys(_JAVA_EXTENSIONS, "java"))
_EXT_LANGUAGE.update(dict.fromkeys(_GO_EXTENSIONS, "go"))

_LINE_RULES: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "js": (
        ("js-eval", re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")),
        (
            "js-child-process-exec",
            re.compile(r"\bchild_process\.exec(Sync)?\s*\(|\.exec(Sync)?\s*\(\s*[`\"'].*\$\{"),
        ),
        ("js-tls-verify-disabled", re.compile(r"rejectUnauthorized\s*:\s*false")),
    ),
    "java": (
        (
            "java-runtime-exec",
            re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\("),
        ),
        (
            "java-weak-hash",
            re.compile(r"MessageDigest\.getInstance\s*\(\s*[\"'](MD5|SHA-?1)[\"']", re.IGNORECASE),
        ),
    ),
    "go": (
        ("go-exec-command", re.compile(r"\bexec\.Command\s*\(")),
        ("go-tls-insecure-skip-verify", re.compile(r"InsecureSkipVerify\s*:\s*true")),
    ),
}

_SECRET_ENV_NAME_RE = re.compile(r"(?i)\b(PASSWORD|SECRET|API_?KEY|TOKEN|PRIVATE_?KEY)\b")
_TF_OPEN_CIDR_RE = re.compile(r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"')
_TF_PUBLIC_ACL_RE = re.compile(r'acl\s*=\s*"public-read(-write)?"')


class SastScanError(ValueError):
    """The repository could not be walked at all; nothing may be claimed from this scan."""


@dataclass(frozen=True)
class SastFinding:
    rule_id: str
    message: str
    path: str
    start_line: int
    end_line: int

    @property
    def title(self) -> str:
        return RULES[self.rule_id].title

    @property
    def severity(self) -> Severity:
        return RULES[self.rule_id].severity

    @property
    def confidence(self) -> Confidence:
        return RULES[self.rule_id].confidence

    @property
    def cwe_ids(self) -> list[int]:
        return list(RULES[self.rule_id].cwe_ids)

    @property
    def remediation(self) -> str:
        return RULES[self.rule_id].remediation

    @property
    def fingerprint_key(self) -> str:
        return f"{self.rule_id}|{self.path}|{self.start_line}"


# ---------------------------------------------------------------------- Python (AST)

_HASH_ATTR_NAMES = frozenset({"md5", "sha1"})
_SAFE_YAML_LOADER_NAMES = frozenset({"SafeLoader", "CSafeLoader"})
_SUBPROCESS_CALL_NAMES = frozenset({"call", "run", "Popen", "check_call", "check_output"})


def _name_of(node: ast.AST) -> str:
    """Best-effort dotted name for a Call's func, e.g. "subprocess.run", "os.system"."""
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    else:
        return ""
    return ".".join(reversed(parts))


class _PyVisitor(ast.NodeVisitor):
    def __init__(self, path: str) -> None:
        self.path = path
        self.findings: list[SastFinding] = []

    def _add(self, rule_id: str, node: ast.AST, message: str) -> None:
        self.findings.append(
            SastFinding(
                rule_id=rule_id,
                message=message,
                path=self.path,
                start_line=getattr(node, "lineno", 0),
                end_line=getattr(node, "end_lineno", getattr(node, "lineno", 0)),
            )
        )

    def visit_Assign(self, node: ast.Assign) -> None:
        if self.path.endswith("settings.py"):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == "DEBUG"
                    and isinstance(node.value, ast.Constant)
                    and node.value.value is True
                ):
                    self._add("py-debug-mode-enabled", node, "DEBUG = True in a settings module")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: C901 - one dispatcher, many small checks
        name = _name_of(node.func)
        short = name.rsplit(".", 1)[-1] if name else ""

        if short in _SUBPROCESS_CALL_NAMES:
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    self._add(
                        "py-subprocess-shell-true",
                        node,
                        f"{name or short}(...) with the shell option enabled",
                    )

        if name in ("os.system", "os.popen") or short in ("system", "popen") and name == short:
            self._add("py-os-system", node, f"{name or short}(...)")

        if short in ("eval", "exec") and name == short:
            self._add("py-eval-exec", node, f"{short}(...)")

        if name in ("pickle.load", "pickle.loads"):
            self._add("py-pickle-load", node, f"{name}(...)")

        if name == "yaml.load":
            loader_ok = False
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader_name = _name_of(kw.value) if isinstance(kw.value, ast.Attribute) else (
                        kw.value.id if isinstance(kw.value, ast.Name) else ""
                    )
                    if loader_name.rsplit(".", 1)[-1] in _SAFE_YAML_LOADER_NAMES:
                        loader_ok = True
            if not loader_ok:
                self._add("py-yaml-unsafe-load", node, "yaml.load call without a safe Loader")

        if short in _HASH_ATTR_NAMES and (name == f"hashlib.{short}" or name == short):
            used_for_security = True
            for kw in node.keywords:
                if (
                    kw.arg == "usedforsecurity"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    used_for_security = False
            if used_for_security:
                self._add("py-weak-hash", node, f"{name or short}(...)")

        if short in ("get", "post", "put", "delete", "patch", "head", "request") and name.split(
            "."
        )[0] in ("requests", "httpx"):
            for kw in node.keywords:
                if (
                    kw.arg == "verify"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    self._add("py-tls-verify-disabled", node, f"{name}(..., verify=False)")

        if short == "run":
            for kw in node.keywords:
                if (
                    kw.arg == "debug"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    self._add("py-debug-mode-enabled", node, f"{name or short}(..., debug=True)")

        dynamic_sql_arg = node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp))
        if short == "execute" and dynamic_sql_arg:
            self._add(
                "py-dynamic-sql",
                node,
                f"{name or short}() called with a dynamically built string",
            )

        bind_all = "0.0.0.0"  # noqa: S104 - the literal to detect, never a real bind here
        for value in (*node.args, *(kw.value for kw in node.keywords)):
            if isinstance(value, ast.Constant) and value.value == bind_all:
                self._add(
                    "py-bind-all-interfaces",
                    node,
                    f'{name or short}(...) includes the literal "0.0.0.0"',
                )
                break

        self.generic_visit(node)


def _scan_python(path_rel: str, text: str) -> tuple[list[SastFinding], str | None]:
    try:
        tree = ast.parse(text, filename=path_rel)
    except (SyntaxError, ValueError) as exc:
        return [], f"{path_rel}: could not parse as Python ({exc})"
    visitor = _PyVisitor(path_rel)
    visitor.visit(tree)
    return visitor.findings, None


# ---------------------------------------------------------------------- other languages (regex)


def _scan_line_rules(path_rel: str, text: str, language: str) -> list[SastFinding]:
    findings: list[SastFinding] = []
    rules = _LINE_RULES[language]
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "#", "*")):
            continue
        for rule_id, pattern in rules:
            if pattern.search(line):
                findings.append(
                    SastFinding(
                        rule_id=rule_id,
                        message=f"matched pattern for {RULES[rule_id].title}",
                        path=path_rel,
                        start_line=lineno,
                        end_line=lineno,
                    )
                )
    return findings


# ---------------------------------------------------------------------- Dockerfile


def _scan_dockerfile(path_rel: str, text: str) -> list[SastFinding]:
    findings: list[SastFinding] = []
    has_user = False
    stage_names: set[str] = set()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"(?i)^USER\s+", line):
            has_user = True
            continue
        from_match = re.match(r"(?i)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?", line)
        if from_match:
            image, alias = from_match.group(1), from_match.group(2)
            if alias:
                stage_names.add(alias.lower())
            base_name = image.split("@")[0]
            short_name = base_name.rsplit("/", 1)[-1]
            unpinned = (
                image.lower() != "scratch"
                and base_name.lower() not in stage_names
                and (base_name.lower().endswith(":latest") or ":" not in short_name)
            )
            if unpinned:
                findings.append(
                    SastFinding(
                        "iac-docker-latest-tag",
                        f"FROM {image} is not pinned to a specific tag/digest",
                        path_rel,
                        lineno,
                        lineno,
                    )
                )
            continue
        env_match = re.match(r"(?i)^(ENV|ARG)\s+([A-Za-z0-9_]+)\s*[= ]\s*(\S+)?", line)
        if env_match:
            var_name, value = env_match.group(2), env_match.group(3) or ""
            if _SECRET_ENV_NAME_RE.search(var_name) and value and not value.startswith("$"):
                findings.append(
                    SastFinding(
                        "iac-docker-hardcoded-secret",
                        f"{env_match.group(1)} {var_name} is set to a literal value",
                        path_rel,
                        lineno,
                        lineno,
                    )
                )
    if not has_user:
        findings.append(
            SastFinding(
                "iac-docker-runs-as-root",
                "no USER instruction found in this Dockerfile; the container runs as root "
                "by default",
                path_rel,
                1,
                1,
            )
        )
    return findings


# ---------------------------------------------------------------------- Kubernetes YAML


def _iter_yaml_docs(text: str) -> list[dict[str, Any]]:
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return []
    return [d for d in docs if isinstance(d, dict)]


def _is_k8s_manifest(doc: dict[str, Any]) -> bool:
    return isinstance(doc.get("apiVersion"), str) and isinstance(doc.get("kind"), str)


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _k8s_findings(path_rel: str, doc: dict[str, Any]) -> list[SastFinding]:
    findings: list[SastFinding] = []
    kind = str(doc.get("kind", ""))
    spec = _as_dict(doc.get("spec"))
    pod_spec = spec
    template = _as_dict(spec.get("template"))
    template_spec = _as_dict(template.get("spec"))
    if template_spec:
        pod_spec = template_spec
    if pod_spec.get("hostNetwork") is True or pod_spec.get("hostPID") is True:
        findings.append(
            SastFinding(
                "iac-k8s-host-namespace",
                f"{kind} sets hostNetwork or hostPID",
                path_rel,
                0,
                0,
            )
        )
    pod_security = _as_dict(pod_spec.get("securityContext"))
    run_as_non_root = pod_security.get("runAsNonRoot") is True
    containers = _as_list(pod_spec.get("containers"))
    any_privileged = False
    for container in containers:
        if not isinstance(container, dict):
            continue
        container_security = _as_dict(container.get("securityContext"))
        if container_security.get("privileged") is True:
            any_privileged = True
        if container_security.get("runAsNonRoot") is True:
            run_as_non_root = True
        image = container.get("image")
        if isinstance(image, str):
            base_name = image.split("@")[0]
            short_name = base_name.rsplit("/", 1)[-1]
            if base_name.lower().endswith(":latest") or ":" not in short_name:
                findings.append(
                    SastFinding(
                        "iac-docker-latest-tag",
                        f"container image {image} is not pinned to a specific tag/digest",
                        path_rel,
                        0,
                        0,
                    )
                )
    if any_privileged:
        findings.append(
            SastFinding(
                "iac-k8s-privileged", f"{kind} runs a privileged container", path_rel, 0, 0
            )
        )
    if not run_as_non_root:
        findings.append(
            SastFinding(
                "iac-k8s-no-run-as-non-root",
                f"{kind} has no securityContext.runAsNonRoot: true",
                path_rel,
                0,
                0,
            )
        )
    return findings


# ---------------------------------------------------------------------- Terraform (line/regex)


def _scan_terraform(path_rel: str, text: str) -> list[SastFinding]:
    findings: list[SastFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if _TF_OPEN_CIDR_RE.search(line):
            findings.append(
                SastFinding(
                    "iac-terraform-open-cidr",
                    "cidr_blocks includes 0.0.0.0/0",
                    path_rel,
                    lineno,
                    lineno,
                )
            )
        if _TF_PUBLIC_ACL_RE.search(line):
            findings.append(
                SastFinding(
                    "iac-terraform-public-bucket",
                    "acl is set to a public value",
                    path_rel,
                    lineno,
                    lineno,
                )
            )
    return findings


# ---------------------------------------------------------------------- orchestration


def _iter_candidate_files(repo_path: Path, *, iac_checks: bool) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for name in sorted(filenames):
            path = Path(dirpath) / name
            ext = path.suffix.lower()
            lower_name = name.lower()
            is_dockerfile = iac_checks and (
                lower_name == "dockerfile" or lower_name.startswith("dockerfile.")
            )
            is_yaml = iac_checks and ext in (".yaml", ".yml")
            is_tf = iac_checks and ext == ".tf"
            if ext == ".py" or ext in _EXT_LANGUAGE or is_dockerfile or is_yaml or is_tf:
                yield path


def scan(
    repo_path: Path,
    *,
    iac_checks: bool = False,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_files: int = MAX_FILES,
    checkpoint: Callable[[], None] | None = None,
) -> tuple[list[SastFinding], list[str]]:
    """Scan every Python/JS/TS/Java/Go file (and, if `iac_checks`, every Dockerfile/K8s
    YAML/Terraform file) under `repo_path`. Returns (findings, warnings); never raises for
    an individual unreadable/unparseable file (that becomes a warning instead)."""
    if not repo_path.is_dir():
        raise SastScanError(f"{repo_path} is not a directory")
    findings: list[SastFinding] = []
    warnings: list[str] = []
    scanned = 0
    for path in _iter_candidate_files(repo_path, iac_checks=iac_checks):
        if scanned >= max_files:
            warnings.append(f"file budget ({max_files}) reached; remaining files were not scanned")
            break
        scanned += 1
        if checkpoint is not None:
            checkpoint()
        try:
            rel = str(path.relative_to(repo_path))
        except ValueError:
            continue
        try:
            size = path.stat().st_size
        except OSError as exc:
            warnings.append(f"{rel}: could not stat ({exc})")
            continue
        if size > max_file_bytes:
            warnings.append(f"{rel}: skipped (larger than {max_file_bytes} bytes)")
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            warnings.append(f"{rel}: could not read ({exc})")
            continue
        if b"\x00" in data[:8192]:
            continue
        text = data.decode("utf-8", "replace")
        ext = path.suffix.lower()
        lower_name = path.name.lower()
        if ext == ".py":
            py_findings, warning = _scan_python(rel, text)
            findings.extend(py_findings)
            if warning:
                warnings.append(warning)
        elif ext in _EXT_LANGUAGE:
            findings.extend(_scan_line_rules(rel, text, _EXT_LANGUAGE[ext]))
        elif lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
            findings.extend(_scan_dockerfile(rel, text))
        elif ext in (".yaml", ".yml"):
            for doc in _iter_yaml_docs(text):
                if _is_k8s_manifest(doc):
                    findings.extend(_k8s_findings(rel, doc))
        elif ext == ".tf":
            findings.extend(_scan_terraform(rel, text))
        if len(findings) >= MAX_FINDINGS:
            warnings.append(f"finding limit ({MAX_FINDINGS}) reached; scan stopped early")
            break
    return findings[:MAX_FINDINGS], warnings


__all__ = ["CATALOG_VERSION", "SastFinding", "SastScanError", "scan"]
