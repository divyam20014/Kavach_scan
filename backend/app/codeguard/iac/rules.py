"""Rule metadata for the infrastructure-as-code engine (CG-IAC-*).

These checks are structural (they read parsed YAML/HCL), so they are not regex `Rule`s with text fixtures; they are
validated by tests that run real files through `analyze`. Rules that the regex catalog already covers (CG-CFG-005,
012, 013, 014, 024, 027) are deliberately not repeated: an explicit `allowPrivilegeEscalation: true` or
`storage_encrypted = false` is reported by those, while the rules here report what regexes cannot see (absent
settings, wildcards inside policy documents, resources without a companion resource).
"""

from __future__ import annotations

from typing import Any

A05 = ["A05:2021-Security Misconfiguration"]
A01 = ["A01:2021-Broken Access Control"]
A02 = ["A02:2021-Cryptographic Failures"]
A07 = ["A07:2021-Identification and Authentication Failures"]

RULES: dict[str, dict[str, Any]] = {
    "CG-IAC-001": dict(title="Container does not disable privilege escalation", severity="medium", cwe=[250], owasp=A05,
                       impact="A process in the container can gain more privileges than its parent (setuid binaries, file capabilities).",
                       remediation="Set securityContext.allowPrivilegeEscalation: false on every container."),
    "CG-IAC-002": dict(title="Container is not required to run as non-root", severity="medium", cwe=[250], owasp=A05,
                       impact="If the image runs as root, a container escape or a writable mount has root-level consequences.",
                       remediation="Set runAsNonRoot: true (and a numeric runAsUser) at pod or container level."),
    "CG-IAC-003": dict(title="Pod mounts a host path", severity="medium", cwe=[668], owasp=A05,
                       impact="The pod can read or modify files on the node; mounting the container runtime socket or / is equivalent to node root.",
                       remediation="Use emptyDir, a PersistentVolumeClaim or a ConfigMap/Secret volume instead of hostPath."),
    "CG-IAC-004": dict(title="Container adds dangerous Linux capabilities", severity="high", cwe=[250], owasp=A05,
                       impact="Capabilities such as SYS_ADMIN or ALL give a compromised container most of the power of root on the node.",
                       remediation="Drop ALL capabilities and add back only the specific, minimal ones the workload needs."),
    "CG-IAC-005": dict(title="Container image is not pinned", severity="low", cwe=[1104], owasp=["A06:2021-Vulnerable and Outdated Components"],
                       impact="A moving tag (or no tag) means the image that runs can change without any change to this file.",
                       remediation="Pin the image to a specific version tag and preferably a sha256 digest."),
    "CG-IAC-006": dict(title="Container has no resource limits", severity="low", cwe=[770], owasp=A05,
                       impact="One workload can exhaust node CPU or memory and starve its neighbours.",
                       remediation="Set resources.limits.cpu and resources.limits.memory."),
    "CG-IAC-007": dict(title="Credential hard-coded in an infrastructure definition", severity="high", cwe=[798], owasp=A07,
                       impact="Anyone who can read the repository can read the credential; it also stays in version history after removal.",
                       remediation="Reference a secret store (Kubernetes Secret created out of band, AWS Secrets Manager/SSM, Vault) and rotate the exposed value."),
    "CG-IAC-008": dict(title="Kubernetes RBAC grants wildcard permissions", severity="high", cwe=[269], owasp=A01,
                       impact="A subject bound to this role can act on every resource or verb it covers, including reading Secrets.",
                       remediation="List the exact resources and verbs required; avoid '*'."),
    "CG-IAC-009": dict(title="cluster-admin bound to a non-system subject", severity="high", cwe=[269], owasp=A01,
                       impact="The subject has unrestricted control of the whole cluster.",
                       remediation="Bind a narrowly scoped Role or ClusterRole instead of cluster-admin."),
    "CG-IAC-010": dict(title="Ingress has no TLS configuration", severity="low", cwe=[319], owasp=A02,
                       impact="Traffic to the host may be served over plain HTTP unless TLS is terminated elsewhere.",
                       remediation="Add spec.tls with a certificate secret, or terminate TLS at a gateway you can point to."),
    "CG-IAC-011": dict(title="Security group allows all traffic from the internet", severity="high", cwe=[284], owasp=A01,
                       impact="Every port of the attached resource is reachable from any address.",
                       remediation="Restrict ingress to the specific ports and source ranges that are required."),
    "CG-IAC-012": dict(title="IAM policy allows all actions on all resources", severity="high", cwe=[269], owasp=A01,
                       impact="The principal can do anything in the account, so any compromise of it is a compromise of the account.",
                       remediation="Grant the specific actions and resource ARNs the principal needs."),
    "CG-IAC-013": dict(title="Storage or database encryption is not enabled", severity="medium", cwe=[311], owasp=A02,
                       impact="Data at rest, snapshots and backups are stored unencrypted.",
                       remediation="Set the encryption attribute (storage_encrypted / encrypted / StorageEncrypted) to true with a managed key."),
    "CG-IAC-014": dict(title="S3 bucket has no public-access protection in this configuration", severity="medium", cwe=[284], owasp=A05,
                       impact="Without a public access block, one wrong ACL or policy can expose the bucket's contents.",
                       remediation="Add a public access block with all four settings enabled (bucket level, or account level and document it)."),
    "CG-IAC-015": dict(title="Instance metadata service v1 is allowed", severity="medium", cwe=[1188], owasp=A05,
                       impact="A server-side request forgery bug can read instance-role credentials without a session token.",
                       remediation="Set metadata_options { http_tokens = \"required\" }."),
    "CG-IAC-016": dict(title="Listener or distribution accepts plaintext HTTP", severity="medium", cwe=[319], owasp=A02,
                       impact="Credentials and session tokens can be sent unencrypted.",
                       remediation="Redirect HTTP to HTTPS or use HTTPS-only listeners and viewer policies."),
}

ALL_IDS = tuple(sorted(RULES))
