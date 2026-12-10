"""Rule metadata for the container engine (CG-CTR-*): Dockerfiles and Compose files.

Structural checks over parsed Dockerfile stages and Compose services. Existing regex rules are not repeated:
CG-CFG-003 (no USER anywhere), 004 (:latest / no tag, ADD from URL), 005 (privileged, docker.sock, network_mode host),
017 (curl | sh), 022 (chmod 777) and 023 (database ports published).
"""

from __future__ import annotations

from typing import Any

A05 = ["A05:2021-Security Misconfiguration"]
A02 = ["A02:2021-Cryptographic Failures"]
A06 = ["A06:2021-Vulnerable and Outdated Components"]
A07 = ["A07:2021-Identification and Authentication Failures"]
NOTE = ("Read from the Dockerfile/Compose text only: no image is built, pulled or inspected, build arguments and `${VAR}` values are not "
        "resolved beyond simple defaults, and what a base image contains is unknown.")

RULES: dict[str, dict[str, Any]] = {
    "CG-CTR-001": dict(title="Shipped image runs as root despite a non-root USER elsewhere", severity="medium", cwe=[250], owasp=A05, explanation=NOTE,
                       impact="Only the last stage ships. A USER set in an earlier stage, or reset to root later, does not protect the final image.",
                       remediation="Set a non-root USER in the final stage, after the last instruction that needs root."),
    "CG-CTR-002": dict(title="Credential set in the image definition", severity="high", cwe=[798], owasp=A07, explanation=NOTE,
                       impact="ENV and ARG values are stored in image metadata; anyone who can pull the image can read them with docker history/inspect.",
                       remediation="Pass secrets at run time (orchestrator secrets) or use BuildKit secret mounts; rotate the exposed value."),
    "CG-CTR-003": dict(title="Credential or key file copied into the image", severity="high", cwe=[522], owasp=A05, explanation=NOTE,
                       impact="The file is baked into a layer and stays recoverable even if a later instruction deletes it.",
                       remediation="Do not copy it; mount it at run time or use a BuildKit secret mount, and rotate it if the image was published."),
    "CG-CTR-004": dict(title="Whole build context copied without protective .dockerignore", severity="medium", cwe=[538], owasp=A05, explanation=NOTE,
                       impact="Version-control data, environment files and local keys in the build directory can end up in the image.",
                       remediation="Add a .dockerignore excluding .git, .env and secrets, or copy only the paths the image needs."),
    "CG-CTR-005": dict(title="Base image is end-of-life", severity="low", cwe=[1104], owasp=A06, explanation=NOTE + " The end-of-life list is a dated snapshot and can be stale.",
                       impact="No security fixes are published for this base, so known vulnerabilities in it stay unpatched.",
                       remediation="Move to a supported release of the base image and pin it by version (and digest)."),
    "CG-CTR-006": dict(title="TLS or signature verification disabled during build", severity="medium", cwe=[295], owasp=A02, explanation=NOTE,
                       impact="A network attacker or a compromised mirror can substitute what is downloaded and installed into the image.",
                       remediation="Remove the flag and fix the certificate or mirror configuration properly."),
    "CG-CTR-007": dict(title="SSH server in the container", severity="medium", cwe=[1327], owasp=A05, explanation=NOTE,
                       impact="An SSH daemon adds a remotely reachable login surface and key/password management to the container.",
                       remediation="Use the orchestrator's exec/debug facilities instead of running sshd in the container."),
    "CG-CTR-008": dict(title="Credential on a build command line", severity="high", cwe=[798], owasp=A07, explanation=NOTE,
                       impact="The command, including the credential, is recorded in the layer history of the image.",
                       remediation="Use BuildKit secret mounts (RUN --mount=type=secret) and rotate the exposed value."),
    "CG-CTR-009": dict(title="setuid or setgid bit set in the image", severity="medium", cwe=[250], owasp=A05, explanation=NOTE,
                       impact="A setuid binary lets a process in the container gain the owner's privileges, which helps privilege escalation.",
                       remediation="Remove the bit unless the binary requires it, and keep the container non-root with no-new-privileges."),
    "CG-CTR-101": dict(title="Credential in a Compose service environment", severity="high", cwe=[798], owasp=A07, explanation=NOTE,
                       impact="Anyone who can read the repository or the container metadata can read the credential.",
                       remediation="Use Compose secrets or an env_file kept out of version control, and rotate the exposed value."),
    "CG-CTR-102": dict(title="Service shares a host namespace", severity="high", cwe=[250], owasp=A05, explanation=NOTE,
                       impact="Sharing the host PID, IPC, UTS or user namespace lets the container see and affect host processes.",
                       remediation="Remove the host namespace setting."),
    "CG-CTR-103": dict(title="Service has dangerous capabilities or confinement disabled", severity="high", cwe=[250], owasp=A05, explanation=NOTE,
                       impact="Capabilities such as SYS_ADMIN, or seccomp/AppArmor set to unconfined, make a container escape much easier.",
                       remediation="Drop ALL capabilities, add back only what is needed, and keep the default seccomp and AppArmor profiles."),
    "CG-CTR-104": dict(title="Service bind-mounts a sensitive host path", severity="high", cwe=[668], owasp=A05, explanation=NOTE,
                       impact="The container can read or modify host files; mounting / or /etc is equivalent to host access.",
                       remediation="Use a named volume or mount only the specific directory required, read-only where possible."),
    "CG-CTR-105": dict(title="Service image is not pinned", severity="low", cwe=[1104], owasp=A06, explanation=NOTE,
                       impact="A moving tag (or no tag) means what runs can change without any change to this file.",
                       remediation="Pin the image to a version tag, preferably a digest."),
    "CG-CTR-106": dict(title="Service explicitly runs as root", severity="medium", cwe=[250], owasp=A05, explanation=NOTE,
                       impact="A compromise of the service has root privileges inside the container.",
                       remediation="Run as an unprivileged numeric user."),
}

ALL_IDS = tuple(sorted(RULES))
