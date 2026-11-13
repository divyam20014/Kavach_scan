"""Container image scan profile and parameters. Mirrors `app/scanners/repo_scan/profile.py`'s
own parameter-parsing shape, trimmed to one operator-supplied target (an image reference)
checked by the same custom dependency scanner `repo_scan` uses.

Safety posture: the image must already be present on the local Docker daemon
(`app/scanners/container_image/image_export.py`'s own `docker create`/`docker export`,
never a registry pull). OS-level package scanning (apt/apk/rpm) is not covered -- see
`LIMITATIONS`.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import Field

from app.models.common import StrictModel
from app.models.project import ScanPolicy

PROFILE_VERSION = 1
MIN_TIMEOUT_MINUTES = 1
MAX_TIMEOUT_MINUTES = 60
DEFAULT_TIMEOUT_MINUTES = 5
MAX_IMAGE_REF_LENGTH = 255

# A deliberately conservative subset of Docker's own reference grammar: lowercase
# registry/repository path components (optionally with a `:port` on the first one),
# an optional `:tag`, and/or an optional `@sha256:<64 hex>` digest. Permissive enough for
# real-world references (`alpine:3.18`, `myregistry.local:5000/team/app:1.2.3`,
# `app@sha256:...`) without accepting shell metacharacters or anything else that would be
# unsafe to place directly into an argv list (not a shell string, but still validated as a
# defense-in-depth input shape check, consistent with every other adapter in this project).
IMAGE_REF_PATTERN = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?"
    r"(?:@sha256:[0-9a-f]{64})?$"
)

# parameter name -> (type, default, description). Unknown names are rejected at submit.
PARAMETERS: dict[str, tuple[type, Any, str]] = {
    "image": (str, "", "The already-pulled image reference to scan, e.g. 'myapp:1.2.3'"),
    "timeout_minutes": (int, DEFAULT_TIMEOUT_MINUTES, "Bounded scan duration, minutes"),
}

LIMITATIONS = [
    "The image must already be present on the local Docker daemon (`docker pull`/`docker "
    "build` it first); this scan never triggers a registry pull itself.",
    "OS-level packages (apt/apk/rpm) inside the image are NOT covered -- there is no local "
    "OS-package vulnerability feed in this application. Only application-level dependency "
    "manifests/lockfiles found in the image's filesystem (e.g. requirements.txt, "
    "poetry.lock, Pipfile.lock, package-lock.json, go.mod) are scanned.",
    "Dependency CVE matches are based on package name/version against the locally "
    "imported CVE catalog (Settings -> CVE catalog); a match proves a vulnerable version "
    "is present, not that the vulnerable code path is reachable or was ever exploited. "
    "Coverage is limited to whatever catalog has been imported -- there is no bundled or "
    "automatically downloaded vulnerability database.",
    "Misconfiguration and secret scanning of the image are not run.",
]


class ContainerImageProfile(StrictModel):
    profile_version: int = PROFILE_VERSION
    image: str
    timeout_minutes: int = DEFAULT_TIMEOUT_MINUTES
    limitations: list[str] = Field(default_factory=lambda: list(LIMITATIONS))


def validate_parameters(params: dict[str, Any], policy: ScanPolicy) -> list[str]:
    """Return human-readable problems; empty means the parameters are acceptable. Tool
    *availability* (is trivy installed? has its database been downloaded?) is checked
    separately by `ContainerImageRunner.validate_parameters`, not here."""
    errors: list[str] = []
    for name, value in params.items():
        if name not in PARAMETERS:
            errors.append(f"unknown parameter {name!r} for the container image scanner")
            continue
        kind = PARAMETERS[name][0]
        if value is None:
            continue
        if kind is int and (isinstance(value, bool) or not isinstance(value, int)):
            errors.append(f"{name} must be an integer")
        elif kind is str and not isinstance(value, str):
            errors.append(f"{name} must be text")
    image = params.get("image")
    if not isinstance(image, str) or not image.strip():
        errors.append("image is required")
    elif len(image) > MAX_IMAGE_REF_LENGTH:
        errors.append(f"image must be at most {MAX_IMAGE_REF_LENGTH} characters")
    elif not IMAGE_REF_PATTERN.match(image):
        errors.append("image does not look like a valid image reference")
    minutes = params.get("timeout_minutes")
    if (
        isinstance(minutes, int)
        and not isinstance(minutes, bool)
        and not MIN_TIMEOUT_MINUTES <= minutes <= MAX_TIMEOUT_MINUTES
    ):
        errors.append(
            f"timeout_minutes must be between {MIN_TIMEOUT_MINUTES} and {MAX_TIMEOUT_MINUTES}"
        )
    return errors


def build_profile(params: dict[str, Any]) -> ContainerImageProfile:
    image = params.get("image")
    minutes = params.get("timeout_minutes")
    return ContainerImageProfile(
        image=image.strip() if isinstance(image, str) else "",
        timeout_minutes=(int(minutes) if isinstance(minutes, int) else DEFAULT_TIMEOUT_MINUTES),
    )
