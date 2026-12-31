"""Benchmark datasets: manifest loading, answer keys, KLOC counting and a seeded secrets repo.

Everything here is data on disk. Nothing is built, executed or fetched.
"""

from __future__ import annotations

import base64
import json
import random
import string
import urllib.parse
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
        *_more_providers(rng),
    ]


def _more_providers(rng: random.Random) -> list[tuple[str, str, str]]:
    """Further providers, encoded variants and a second key block (all synthetic)."""
    hx = "0123456789abcdef"
    azs = _ALNUM + "_~.-"
    planted_token = "ghp_" + _rnd(rng, _ALNUM, 36)
    return [
        ("ci/gitlab.yml", "GITLAB_TOKEN: {s}", "glpat-" + _rnd(rng, _URLSAFE, 20)),
        ("web/hooks.py", 'WHSEC = "{s}"', "whsec_" + _rnd(rng, _ALNUM, 40)),
        ("pkg/.npmrc", "//registry.npmjs.org/:_authToken={s}", "npm_" + _rnd(rng, _ALNUM, 36)),
        ("pkg/pypirc.cfg", "password: {s}", "pypi-AgEIcHlwaS5vcmc" + _rnd(rng, _URLSAFE, 70)),
        ("ci/docker.sh", "export DOCKER_PAT={s}", "dckr_pat_" + _rnd(rng, _URLSAFE, 27)),
        ("infra/vault.env", "VAULT_TOKEN={s}", "hvs." + _rnd(rng, _URLSAFE, 60)),
        ("infra/do.tf", 'token = "{s}"', "dop_v1_" + _rnd(rng, hx, 64)),
        ("data/dbx.py", 'DBX = "{s}"', "dapi" + _rnd(rng, hx, 32)),
        ("obs/newrelic.yml", "api_key: {s}", "NRAK-" + _rnd(rng, _UPPER, 27)),
        ("obs/sentry.env", "SENTRY_AUTH_TOKEN={s}", "sntryu_" + _rnd(rng, hx, 64)),
        ("shop/app.rb", "TOKEN = '{s}'", "shpat_" + _rnd(rng, hx, 32)),
        (
            "ai/openai.py",
            'client = OpenAI(api_key="{s}")',
            "sk-" + _rnd(rng, _ALNUM, 20) + "T3BlbkFJ" + _rnd(rng, _ALNUM, 20),
        ),
        ("ai/claude.py", 'KEY = "{s}"', "sk-ant-api03-" + _rnd(rng, _URLSAFE, 93) + "AA"),
        ("ai/hf.py", 'HF = "{s}"', "hf_" + _rnd(rng, string.ascii_letters, 34)),
        ("pm/linear.ts", "const k = '{s}';", "lin_api_" + _rnd(rng, _ALNUM, 40)),
        ("pm/postman.json", '"key": "{s}"', "PMAK-" + _rnd(rng, hx, 24) + "-" + _rnd(rng, hx, 34)),
        (
            "obs/grafana.ini",
            "token = {s}",
            "glsa_" + _rnd(rng, _ALNUM, 32) + "_" + _rnd(rng, hx, 8),
        ),
        ("web/oauth.json", '"client_secret": "{s}"', "GOCSPX-" + _rnd(rng, _URLSAFE, 28)),
        (
            "chat/slack.py",
            'URL = "{s}"',
            "https://hooks.slack.com/services/T"
            + _rnd(rng, _UPPER, 9)
            + "/B"
            + _rnd(rng, _UPPER, 10)
            + "/"
            + _rnd(rng, _ALNUM, 24),
        ),
        (
            "chat/discord.py",
            'HOOK = "{s}"',
            "https://discord.com/api/webhooks/"
            + _rnd(rng, string.digits, 18)
            + "/"
            + _rnd(rng, _URLSAFE, 68),
        ),
        (
            "chat/telegram.py",
            'BOT = "{s}"',
            _rnd(rng, string.digits, 9) + ":AA" + _rnd(rng, _URLSAFE, 33),
        ),
        (
            "sec/age.txt",
            "{s}",
            "AGE-SECRET-KEY-1" + _rnd(rng, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 58),
        ),
        (
            "db/conn.py",
            'DSN = "{s}"',
            "postgres://app:" + _rnd(rng, _ALNUM, 14) + "@db.internal:5432/main",
        ),
        ("mail/mg.py", 'MG = "{s}"', "key-" + _rnd(rng, hx, 32)),
        (
            "paas/heroku.env",
            "HEROKU_API_KEY={s}",
            "-".join(_rnd(rng, hx, n) for n in (8, 4, 4, 4, 12)),
        ),
        ("paas/fly.toml", 'token = "{s}"', "fo1_" + _rnd(rng, _URLSAFE, 43)),
        ("cloud/azure.cs", 'var s = "{s}";', _rnd(rng, azs, 3) + "8Q~" + _rnd(rng, azs, 34)),
        # encoded: a Kubernetes Secret, a bare base64 value, a percent-encoded query
        ("k8s/secret.yaml", "  token: {s}", base64.b64encode(planted_token.encode()).decode()),
        (
            "k8s/ci.env",
            "CI_BLOB={s}",
            base64.b64encode(('password="' + _rnd(rng, _ALNUM, 16) + '"').encode()).decode(),
        ),
        (
            "web/link.txt",
            "https://app.example.com/cb?creds={s}",
            urllib.parse.quote('password="' + _rnd(rng, _ALNUM, 16) + '"', safe=""),
        ),
        (
            "keys/ec.yaml",
            "  key: |\n    -----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
        ),
    ]


_DECOYS = [
    "AWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXXXX",
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    'password = "changeme"',
    'password = "<password>"',
    'api_key = "your-api-key-here"',
    'token = "xxxxxxxxxxxxxxxxxxxxxxxx"',
    "checksum=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "md5=d41d8cd98f00b204e9800998ecf8427e",
    "commit 3f786850e387550fdab836ed7e6dc881de23001b",
    "request_id=123e4567-e89b-12d3-a456-426614174000",
    "token: ${GITHUB_TOKEN}",
    "Authorization: Bearer ${TOKEN}",
    "DB_PASSWORD=${DB_PASSWORD}",
    "secret = os.environ['APP_SECRET']",
    'api_key = os.getenv("API_KEY")',
    "-----BEGIN PUBLIC KEY-----",
    "-----BEGIN CERTIFICATE-----",
    "stripe_test = sk_" + "test_4eC39HqLyjWDarjtT1zdp7dc",
    "slack = xoxb-your-token-here",
    "gh = ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "JWT_SECRET=change_me",
    "dsn = postgres://user:password@localhost:5432/db",
    "integrity sha512-"
    "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cQ==",
    "logo = data:image/png;base64,"
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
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
        lines = [*filler, *template.format(s=secret).split("\n")]
        planted_line = len(filler) + template.count("\n") + 1
        if secret.startswith("-----BEGIN"):
            indent = "    " if rel.endswith(".yaml") else ""
            lines += [indent + _b64(rng, 48) for _ in range(3)]
            lines.append(indent + secret.replace("BEGIN", "END"))
        lines += [f"# {_rnd(rng, string.ascii_lowercase, 10)}" for _ in range(rng.randint(1, 3))]
        path = dest / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        key.append(AnswerItem(area="secrets", path=rel, line=planted_line, vuln_class="secret"))
    (dest / "decoys.env").write_bytes(("\n".join(_DECOYS) + "\n").encode("utf-8"))
    return key


# Hand-written cases that are NOT taken from the rule fixtures, so recall is not only a restatement
# of the rules' own examples. Data file: cases (path, code, flagged line, CWE) and decoys.
_RULE_CASES_FILE = Path(__file__).with_name("rule_cases.json")


def seed_rules_repo(dest: Path, seed: int = 1) -> list[AnswerItem]:
    """Plant one case per shipped rule (its own positive example), a few independent hand-written
    cases, and decoys; return the answer key. Deterministic for a seed."""
    from app.ruleengine.engine import default_rules  # lazy: the harness imports without the app

    rng = random.Random(seed)  # noqa: S311  (deterministic filler, not cryptography)
    key: list[AnswerItem] = []

    def comment(lang_ext: str) -> str:
        mark = "#" if lang_ext == "py" else "//"
        words = " ".join(_rnd(rng, string.ascii_lowercase, n) for n in (8, 6))
        return f"{mark} {words}\n"

    def write(rel: str, body: str, ext: str) -> int:
        n = rng.randint(2, 6)
        text = "".join(comment(ext) for _ in range(n)) + body
        path = dest / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
        return n

    for rule in default_rules():
        ext = "py" if "python" in rule.languages else "js"
        fx = rule.positive[0]
        n = write(f"rules/{rule.id}.{ext}", fx.code, ext)
        key.append(AnswerItem("sast", f"rules/{rule.id}.{ext}", n + 1, f"cwe-{rule.cwe[0]}"))
        write(f"decoys/{rule.id}.{ext}", rule.negative[0].code, ext)
    extra = _read_json(_RULE_CASES_FILE)
    for c in extra["cases"]:
        rel, ext = c["path"], "py" if c["path"].endswith(".py") else "js"
        n = write(rel, c["code"], ext)
        key.append(AnswerItem("sast", rel, n + int(c["line"]), f"cwe-{c['cwe']}"))
    for d in extra["decoys"]:
        write(d["path"], d["code"], "py" if d["path"].endswith(".py") else "js")
    return key
