"""Benchmark datasets: manifest loading, answer keys, KLOC counting and a seeded secrets repo.

Everything here is data on disk. Nothing is built, executed or fetched.
"""

from __future__ import annotations

import base64
import json
import random
import string
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bench.model import AnswerItem, Area, BenchInputError

_AREAS = ("sast", "sca", "secrets")
_SOURCE_EXT = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".kt",
    ".cs",
    ".go",
    ".rb",
    ".php",
    ".rs",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".swift",
    ".m",
    ".scala",
    ".yml",
    ".yaml",
    ".tf",
    ".env",
}
_SOURCE_NAMES = {".env", "dockerfile"}
_SKIP_DIRS = {"node_modules", ".git", "vendor"}


@dataclass(frozen=True)
class Dataset:
    name: str
    area: Area
    root: Path
    key: list[AnswerItem]
    kloc: float


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchInputError(f"dataset file {path}: {exc}") from exc


def load_key(path: Path, area: Area) -> list[AnswerItem]:
    items = _read_json(path).get("items", [])
    return [
        AnswerItem(
            area=area,
            path=str(i["path"]),
            line=int(i.get("line", 0)),
            vuln_class=str(i.get("vuln_class", "")).lower(),
            package=str(i.get("package", "")),
            advisory=str(i.get("advisory", "")),
        )
        for i in items
        if i.get("area") == area
    ]


def count_kloc(root: Path) -> float:
    """Non-blank source lines in thousands, skipping vendored directories."""
    lines = 0
    for p in root.rglob("*"):
        if (
            p.is_file()
            and (p.suffix.lower() in _SOURCE_EXT or p.name.lower() in _SOURCE_NAMES)
            and not _SKIP_DIRS.intersection(p.relative_to(root).parts)
        ):
            lines += sum(
                1
                for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            )
    return lines / 1000


def load_datasets(manifest: Path, corpora_dir: Path) -> tuple[list[Dataset], list[str]]:
    """Datasets whose path exists, plus the names of the ones that were skipped."""
    out: list[Dataset] = []
    skipped: list[str] = []
    for entry in _read_json(manifest).get("datasets", []):
        area = entry["area"]
        if area not in _AREAS:
            raise BenchInputError(f"dataset {entry.get('name')}: unknown area {area!r}")
        root = corpora_dir / entry["path"]
        if not root.is_dir():
            skipped.append(entry["name"])
            continue
        key = load_key(manifest.parent / entry["key"], area)
        out.append(Dataset(entry["name"], area, root, key, count_kloc(root)))
    return out, skipped


# ---- seeded secrets repository -------------------------------------------------------------

_ALNUM = string.ascii_letters + string.digits
_UPPER = string.ascii_uppercase + string.digits
_URLSAFE = _ALNUM + "-_"


def _rnd(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _b64(rng: random.Random, n: int) -> str:
    return base64.urlsafe_b64encode(rng.randbytes(n)).decode().rstrip("=")


def _providers(rng: random.Random) -> list[tuple[str, str, str]]:
    """(file, line template with {s}, secret). All values are synthetic."""
    return [
        ("aws/.env", "AWS_ACCESS_KEY_ID={s}", "AKIA" + _rnd(rng, _UPPER, 16)),
        ("ci/deploy.py", 'GITHUB_TOKEN = "{s}"', "ghp_" + _rnd(rng, _ALNUM, 36)),
        (
            "config/chat.yml",
            "slack_token: {s}",
            "xoxb-"
            + "-".join(
                [_rnd(rng, string.digits, 12), _rnd(rng, string.digits, 12), _rnd(rng, _ALNUM, 24)]
            ),
        ),
        ("web/billing.js", 'const stripeKey = "{s}";', "sk_live_" + _rnd(rng, _ALNUM, 24)),
        ("web/maps.js", "var key = '{s}';", "AIza" + _rnd(rng, _URLSAFE, 35)),
        (
            "svc/auth.py",
            'SESSION_JWT = "{s}"',
            f"eyJ{_b64(rng, 12)}.eyJ{_b64(rng, 24)}.{_b64(rng, 32)}",
        ),
        ("keys/deploy.pem", "{s}", "-----BEGIN RSA PRIVATE KEY-----"),
        ("settings/db.env", "DB_PASSWORD={s}", _rnd(rng, _ALNUM + "!#%^*", 18)),
        ("svc/notify.py", 'TWILIO_KEY = "{s}"', "SK" + _rnd(rng, "0123456789abcdef", 32)),
        (
            "svc/mail.rb",
            'SENDGRID = "{s}"',
            f"SG.{_rnd(rng, _URLSAFE, 22)}.{_rnd(rng, _URLSAFE, 43)}",
        ),
    ]


_DECOYS = [
    "AWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXXXX",
    'password = "changeme"',
    'api_key = "your-api-key-here"',
    "checksum=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "request_id=123e4567-e89b-12d3-a456-426614174000",
    "token: ${GITHUB_TOKEN}",
    "secret = os.environ['APP_SECRET']",
]


def seed_secrets_repo(dest: Path, seed: int = 1) -> list[AnswerItem]:
    """Write a deterministic repository of planted fake secrets plus decoys; return the key."""
    rng = random.Random(seed)  # noqa: S311  (deterministic fake secrets, not cryptography)
    key: list[AnswerItem] = []
    for rel, template, secret in _providers(rng):
        filler = [
            f"# {_rnd(rng, string.ascii_lowercase, 8)} {_rnd(rng, string.ascii_lowercase, 6)}"
            for _ in range(rng.randint(2, 6))
        ]
        planted = template.format(s=secret)
        lines = [*filler, planted]
        if secret.startswith("-----BEGIN"):
            lines += [_b64(rng, 48) for _ in range(3)] + ["-----END RSA PRIVATE KEY-----"]
        lines += [f"# {_rnd(rng, string.ascii_lowercase, 10)}" for _ in range(rng.randint(1, 3))]
        path = dest / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        key.append(AnswerItem(area="secrets", path=rel, line=len(filler) + 1, vuln_class="secret"))
    (dest / "decoys.env").write_bytes(("\n".join(_DECOYS) + "\n").encode("utf-8"))
    return key
