"""Rule metadata catalog for the custom SAST + infrastructure-as-code scanner (replaces
Semgrep and Trivy's misconfiguration scanner).

Two confidence tiers, set per rule below:
- Python rules (`sast_scanner.py`'s AST visitor) are backed by a real parse tree, not a
  text guess, so most are `Confidence.PROBABLE`.
- Rules for other languages and infrastructure-as-code files are regex/line-based and
  deliberately capped at `Confidence.POTENTIAL`: they lack real parsing and are more
  easily fooled by comments, strings, or formatting than the AST rules are.

This is a curated, documented rule set, not a general pattern-matching engine -- it will
never catch everything a dedicated SAST tool catches. What it catches, it reports with an
honest confidence level and a CWE mapping when one applies.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.models.common import Confidence, Severity

CATALOG_VERSION = "1.0.0"


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    cwe_ids: tuple[int, ...] = ()
    remediation: str = ""


_RULES: tuple[RuleMeta, ...] = (
    # ---------------------------------------------------------------- Python (AST, PROBABLE)
    RuleMeta(
        "py-subprocess-shell-true",
        "subprocess call with the shell option enabled",
        Severity.HIGH,
        Confidence.PROBABLE,
        (78,),
        "Avoid enabling the shell option. Pass the command as a list of arguments so the "
        "OS execs it directly, without a shell.",
    ),
    RuleMeta(
        "py-os-system",
        "os.system/os.popen call",
        Severity.HIGH,
        Confidence.PROBABLE,
        (78,),
        "Use subprocess with an explicit argument list instead of a shell string.",
    ),
    RuleMeta(
        "py-eval-exec",
        "eval()/exec() call",
        Severity.HIGH,
        Confidence.PROBABLE,
        (95,),
        "Avoid eval/exec on anything that is not a fixed, trusted literal. Use "
        "ast.literal_eval for data, or a dedicated parser.",
    ),
    RuleMeta(
        "py-pickle-load",
        "pickle.load/loads call",
        Severity.HIGH,
        Confidence.PROBABLE,
        (502,),
        "Avoid unpickling data from an untrusted source. Use a safe serialization format "
        "(e.g. JSON) instead.",
    ),
    RuleMeta(
        "py-yaml-unsafe-load",
        "yaml.load without a safe Loader",
        Severity.HIGH,
        Confidence.PROBABLE,
        (502,),
        "Use yaml.safe_load, or pass Loader=yaml.SafeLoader explicitly.",
    ),
    RuleMeta(
        "py-weak-hash",
        "MD5/SHA1 used (weak for security purposes)",
        Severity.MEDIUM,
        Confidence.PROBABLE,
        (327,),
        "Use a modern algorithm (SHA-256 or better) for anything security-sensitive; "
        "MD5/SHA1 remain fine for non-security checksums only.",
    ),
    RuleMeta(
        "py-tls-verify-disabled",
        "TLS certificate verification disabled",
        Severity.HIGH,
        Confidence.PROBABLE,
        (295,),
        "Remove verify=False (or equivalent) and fix the underlying certificate/trust "
        "issue instead.",
    ),
    RuleMeta(
        "py-debug-mode-enabled",
        "Framework debug mode appears enabled",
        Severity.MEDIUM,
        Confidence.PROBABLE,
        (489,),
        "Disable debug mode in any environment that is not a developer's own workstation; "
        "it can leak stack traces, source code and secrets.",
    ),
    RuleMeta(
        "py-dynamic-sql",
        "SQL built from a dynamic string passed to execute()",
        Severity.HIGH,
        Confidence.PROBABLE,
        (89,),
        "Use parameterized queries (placeholders plus a separate parameter tuple), never "
        "string formatting/concatenation, to build SQL.",
    ),
    RuleMeta(
        "py-bind-all-interfaces",
        "Service bound to all network interfaces (0.0.0.0)",
        Severity.LOW,
        Confidence.POTENTIAL,
        (200,),
        "Bind to a specific interface (e.g. 127.0.0.1) unless listening on all interfaces "
        "is actually intended.",
    ),
    # ------------------------------------------------------- other languages (regex, POTENTIAL)
    RuleMeta(
        "js-eval",
        "eval()/new Function() call",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (95,),
        "Avoid eval/new Function on untrusted input.",
    ),
    RuleMeta(
        "js-child-process-exec",
        "child_process.exec with dynamic input",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (78,),
        "Use execFile/spawn with an argument array instead of a shell string built from "
        "input.",
    ),
    RuleMeta(
        "js-tls-verify-disabled",
        "TLS verification disabled (rejectUnauthorized: false)",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (295,),
        "Remove rejectUnauthorized: false and fix the underlying certificate/trust issue "
        "instead.",
    ),
    RuleMeta(
        "java-runtime-exec",
        "Runtime.exec/ProcessBuilder call",
        Severity.MEDIUM,
        Confidence.POTENTIAL,
        (78,),
        "Review for command injection: avoid building the command from untrusted input.",
    ),
    RuleMeta(
        "java-weak-hash",
        "MD5/SHA1 MessageDigest",
        Severity.MEDIUM,
        Confidence.POTENTIAL,
        (327,),
        "Use SHA-256 or better for anything security-sensitive.",
    ),
    RuleMeta(
        "go-exec-command",
        "exec.Command call",
        Severity.LOW,
        Confidence.POTENTIAL,
        (78,),
        "Review for command injection: avoid building the command from untrusted input.",
    ),
    RuleMeta(
        "go-tls-insecure-skip-verify",
        "TLS verification disabled (InsecureSkipVerify: true)",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (295,),
        "Remove InsecureSkipVerify: true and fix the underlying certificate/trust issue "
        "instead.",
    ),
    # ------------------------------------------------------- infrastructure-as-code (POTENTIAL)
    RuleMeta(
        "iac-docker-latest-tag",
        "Base/container image not pinned to a specific tag or digest",
        Severity.LOW,
        Confidence.POTENTIAL,
        (1104,),
        "Pin the image to a specific, reproducible tag or digest.",
    ),
    RuleMeta(
        "iac-docker-runs-as-root",
        "Dockerfile never switches away from root",
        Severity.MEDIUM,
        Confidence.POTENTIAL,
        (250,),
        "Add a USER instruction to run the container as a non-root user.",
    ),
    RuleMeta(
        "iac-docker-hardcoded-secret",
        "Hardcoded credential-looking ENV/ARG in Dockerfile",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (798,),
        "Pass secrets at runtime (a mounted secret or orchestrator-managed secret), never "
        "bake them into the image.",
    ),
    RuleMeta(
        "iac-k8s-privileged",
        "Kubernetes container runs privileged",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (250,),
        "Remove privileged: true; grant only the specific Linux capabilities actually "
        "required.",
    ),
    RuleMeta(
        "iac-k8s-host-namespace",
        "Kubernetes pod shares the host network/PID namespace",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (250,),
        "Remove hostNetwork/hostPID unless strictly required; it exposes the host's "
        "network/process namespace to the container.",
    ),
    RuleMeta(
        "iac-k8s-no-run-as-non-root",
        "Kubernetes pod/container has no runAsNonRoot",
        Severity.LOW,
        Confidence.POTENTIAL,
        (250,),
        "Set securityContext.runAsNonRoot: true.",
    ),
    RuleMeta(
        "iac-terraform-open-cidr",
        "Security group / firewall rule open to 0.0.0.0/0",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (284,),
        "Restrict the CIDR block to the specific ranges that actually need access.",
    ),
    RuleMeta(
        "iac-terraform-public-bucket",
        "Storage bucket ACL set to public",
        Severity.HIGH,
        Confidence.POTENTIAL,
        (284,),
        "Remove the public ACL; use signed URLs or a bucket policy scoped to specific "
        "principals instead.",
    ),
)

RULES: dict[str, RuleMeta] = {meta.rule_id: meta for meta in _RULES}
