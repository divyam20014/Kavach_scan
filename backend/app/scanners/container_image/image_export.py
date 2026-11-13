"""Local-Docker-only image filesystem access for the container image scanner.

Replaces Trivy's own image layer handling. Only the already-pulled local image's merged
filesystem is ever read -- never a registry pull -- using the same "local daemon only"
posture `trivy_argv.py` (now removed) documented and confirmed directly.

Flow, each step a separate, allowlisted subprocess call through `JobContext.run_process`:
1. `docker create <image>` -- creates a stopped container from the image, prints its ID.
   Nothing in the image ever runs; `create` does not start the entrypoint/CMD.
2. `docker export -o <tar_path> <container_id>` -- writes the container's merged
   filesystem as a single tar file (the daemon handles layer merging and whiteouts).
3. The tar is scanned for members whose basename is a known dependency manifest/lockfile
   (`app.scanners.repo_scan.manifest_parsers.MANIFEST_PARSERS`) -- only those few files are
   ever extracted to a small scratch directory, bounded in count and size; the rest of the
   (potentially multi-gigabyte) image filesystem is never written to disk.
4. `docker rm -f <container_id>` -- always run, even if an earlier step failed, so no
   stopped container or its writable layer is left behind.

No OS-level package inventory (apt/apk/rpm) is read at all -- see
`ContainerImageProfile.LIMITATIONS`.
"""

from __future__ import annotations

import re
import tarfile
from dataclasses import dataclass
from pathlib import Path

from app.scanners.repo_scan.manifest_parsers import MANIFEST_PARSERS
from app.storage.atomic import ensure_dir, write_bytes_to_external_path

MAX_MANIFEST_FILES = 200
MAX_MANIFEST_FILE_BYTES = 10 * 1024 * 1024
_CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")


class ImageExportError(ValueError):
    """The image's filesystem could not be accessed; nothing may be claimed from this scan."""


def build_create_argv(executable: str, image: str) -> list[str]:
    return [executable, "create", image]


def build_export_argv(executable: str, container_id: str, output_path: Path) -> list[str]:
    return [executable, "export", "-o", str(output_path), container_id]


def build_remove_argv(executable: str, container_id: str) -> list[str]:
    return [executable, "rm", "-f", container_id]


def parse_container_id(stdout: bytes) -> str:
    """`docker create` prints exactly one line: the new container's full ID."""
    text = stdout.decode("utf-8", "replace").strip().splitlines()
    candidate = text[0].strip() if text else ""
    if not _CONTAINER_ID_RE.match(candidate):
        raise ImageExportError("docker create did not return a readable container ID")
    return candidate


@dataclass(frozen=True)
class ExtractedManifest:
    in_image_path: str
    local_path: Path


def extract_manifest_files(
    tar_path: Path,
    scratch_dir: Path,
    *,
    max_files: int = MAX_MANIFEST_FILES,
    max_file_bytes: int = MAX_MANIFEST_FILE_BYTES,
) -> tuple[list[ExtractedManifest], list[str]]:
    """Scan the exported tar for known manifest filenames and extract only those, each to
    its own numbered subdirectory under `scratch_dir` (so the original basename is kept,
    which the manifest parsers rely on, without any path-traversal risk from the tar's own
    member names -- the on-disk path is always `scratch_dir/<index>/<basename>`, never a
    path derived from the tar entry itself)."""
    extracted: list[ExtractedManifest] = []
    warnings: list[str] = []
    try:
        tar = tarfile.open(tar_path, "r:")
    except (tarfile.TarError, OSError) as exc:
        raise ImageExportError(f"could not open the exported image archive: {exc}") from exc
    try:
        index = 0
        for member in tar.getmembers():
            if not member.isfile():
                continue
            basename = member.name.rsplit("/", 1)[-1]
            if basename not in MANIFEST_PARSERS:
                continue
            if member.size > max_file_bytes:
                warnings.append(
                    f"{member.name}: skipped (larger than {max_file_bytes} bytes)"
                )
                continue
            if index >= max_files:
                warnings.append(f"manifest file budget ({max_files}) reached")
                break
            extracted_file = tar.extractfile(member)
            if extracted_file is None:
                continue
            data = extracted_file.read(max_file_bytes + 1)
            if len(data) > max_file_bytes:
                warnings.append(f"{member.name}: skipped (larger than {max_file_bytes} bytes)")
                continue
            target_dir = scratch_dir / str(index)
            ensure_dir(target_dir, parents=True)
            local_path = target_dir / basename
            write_bytes_to_external_path(local_path, data)
            extracted.append(ExtractedManifest(in_image_path=member.name, local_path=local_path))
            index += 1
    finally:
        tar.close()
    return extracted, warnings


__all__ = [
    "ExtractedManifest",
    "ImageExportError",
    "build_create_argv",
    "build_export_argv",
    "build_remove_argv",
    "extract_manifest_files",
    "parse_container_id",
]
