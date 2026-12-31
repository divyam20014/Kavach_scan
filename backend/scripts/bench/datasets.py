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


# --- Phase 5: cross-function taint and dependency use ------------------------------------------
CROSSFN_PLANTED = 20  # flows planted by seed_crossfn_repo (12 in one file, 8 across files)


def seed_crossfn_repo(dest: Path, seed: int = 1) -> tuple[list[AnswerItem], int]:
    """Plant taint flows that pass through a function (12 inside one file, 8 across files) and
    decoys that must stay silent (sanitizing helpers, helpers that never sink, ambiguous names, a
    call chain deeper than the analysis follows). Returns the answer key and the decoy count.
    Names carry a seed-dependent suffix; the shapes are hand-written, not taken from the engine."""
    rng = random.Random(seed)  # noqa: S311  (deterministic names, not cryptography)
    key: list[AnswerItem] = []
    decoys = 0

    def sfx() -> str:
        return _rnd(rng, string.ascii_lowercase, 5)

    def put(rel: str, text: str) -> None:
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))

    def plant(rel: str, text: str, marker: str, cwe: int = 78) -> None:
        line = next(i for i, ln in enumerate(text.split("\n"), 1) if marker in ln)
        key.append(AnswerItem("sast", rel, line, f"cwe-{cwe}"))

    # ---- planted, same file (12) ----
    for i in range(3):
        s = sfx()
        text = (
            "import os\n\n"
            f"def run_{s}(c):\n    os.system(c)\n\n"
            f"def view_{s}(request):\n    run_{s}(request.args.get('c'))  # PLANT\n"
        )
        put(f"same/sink_{i}_{s}.py", text)
        plant(f"same/sink_{i}_{s}.py", text, "PLANT")
    s = sfx()
    text = (
        "import os\n\n"
        f"def get_{s}():\n    return request.args.get('a')\n\n"
        f"def view_{s}():\n    os.system(get_{s}())  # PLANT\n"
    )
    put(f"same/source_{s}.py", text)
    plant(f"same/source_{s}.py", text, "PLANT")
    s = sfx()
    text = (
        "import os\n\n"
        f"def wrap_{s}(x):\n    return x.strip()\n\n"
        f"def view_{s}(request):\n    os.system(wrap_{s}(request.args.get('a')))  # PLANT\n"
    )
    put(f"same/wrap_{s}.py", text)
    plant(f"same/wrap_{s}.py", text, "PLANT")
    s = sfx()
    text = (
        "import os\n\n"
        f"def h0_{s}(c):\n    os.system(c)\n\n"
        f"def h1_{s}(c):\n    h0_{s}(c)\n\n"
        f"def h2_{s}(c):\n    h1_{s}(c)\n\n"
        f"def view_{s}(request):\n    h2_{s}(request.args.get('c'))  # PLANT\n"
    )
    put(f"same/chain_{s}.py", text)
    plant(f"same/chain_{s}.py", text, "PLANT")
    s = sfx()
    text = (
        "import os\n\n"
        f"def run_{s}(a, c):\n    os.system(c)\n\n"
        f"def view_{s}(request):\n    run_{s}(c=request.args.get('c'), a=1)  # PLANT\n"
    )
    put(f"same/kw_{s}.py", text)
    plant(f"same/kw_{s}.py", text, "PLANT")
    s = sfx()
    text = (
        "import os\n\nclass Tool:\n"
        f"    def run_{s}(self, c):\n        os.system(c)\n\n"
        f"    def view_{s}(self, request):\n        self.run_{s}(request.args.get('c'))  # PLANT\n"
    )
    put(f"same/method_{s}.py", text)
    plant(f"same/method_{s}.py", text, "PLANT")
    for i in range(3):
        s = sfx()
        text = (
            f"function run_{s}(c) {{\n  child_process.exec(c);\n}}\n\n"
            f"function handler_{s}(req, res) {{\n  run_{s}(req.query.c); // PLANT\n}}\n"
        )
        put(f"same/sink_{i}_{s}.js", text)
        plant(f"same/sink_{i}_{s}.js", text, "PLANT")
    s = sfx()
    text = (
        f"const get_{s} = () => req.body.cmd;\n\n"
        f"function handler_{s}() {{\n  execSync(get_{s}()); // PLANT\n}}\n"
    )
    put(f"same/source_{s}.js", text)
    plant(f"same/source_{s}.js", text, "PLANT")

    # ---- planted, across files (8) ----
    for i in range(2):
        s = sfx()
        put(f"lib/helpers_{s}.py", f"import os\n\ndef run_{s}(cmd):\n    os.system(cmd)\n")
        text = (
            f"from lib.helpers_{s} import run_{s}\n\n"
            f"def view(request):\n    run_{s}(request.args.get('c'))  # PLANT\n"
        )
        put(f"app/views_{i}_{s}.py", text)
        plant(f"app/views_{i}_{s}.py", text, "PLANT")
    s = sfx()
    put(f"lib/alias_{s}.py", f"import os\n\ndef run_{s}(cmd):\n    os.system(cmd)\n")
    text = (
        f"import lib.alias_{s} as h\n\n"
        f"def view(request):\n    h.run_{s}(request.args.get('c'))  # PLANT\n"
    )
    put(f"app/alias_{s}.py", text)
    plant(f"app/alias_{s}.py", text, "PLANT")
    s = sfx()
    put(f"lib/src_{s}.py", f"def get_{s}():\n    return request.args.get('a')\n")
    text = (
        f"import os\nfrom lib.src_{s} import get_{s}\n\n"
        f"def view():\n    os.system(get_{s}())  # PLANT\n"
    )
    put(f"app/src_{s}.py", text)
    plant(f"app/src_{s}.py", text, "PLANT")
    s = sfx()
    put(f"lib/end_{s}.py", f"import os\n\ndef end_{s}(c):\n    os.system(c)\n")
    put(f"lib/mid_{s}.py", f"from lib.end_{s} import end_{s}\n\ndef mid_{s}(c):\n    end_{s}(c)\n")
    text = (
        f"from lib.mid_{s} import mid_{s}\n\n"
        f"def view(request):\n    mid_{s}(request.args.get('c'))  # PLANT\n"
    )
    put(f"app/chain_{s}.py", text)
    plant(f"app/chain_{s}.py", text, "PLANT")
    for i in range(2):
        s = sfx()
        put(
            f"web/helpers_{s}.js",
            f"function run_{s}(c) {{\n  child_process.exec(c);\n}}\n"
            f"module.exports = {{ run_{s} }};\n",
        )
        text = (
            f"const {{ run_{s} }} = require('./helpers_{s}');\n\n"
            f"function handler(req, res) {{\n  run_{s}(req.query.c); // PLANT\n}}\n"
        )
        put(f"web/handler_{i}_{s}.js", text)
        plant(f"web/handler_{i}_{s}.js", text, "PLANT")
    s = sfx()
    put(f"web/q_{s}.js", f"export function run_{s}(c) {{\n  child_process.exec(c);\n}}\n")
    text = (
        f"import * as h from './q_{s}';\n\n"
        f"function handler(req) {{\n  h.run_{s}(req.query.c); // PLANT\n}}\n"
    )
    put(f"web/imp_{s}.js", text)
    plant(f"web/imp_{s}.js", text, "PLANT")

    # ---- decoys (12): no finding expected ----
    def decoy(rel: str, text: str) -> None:
        nonlocal decoys
        put(rel, text)
        decoys += 1

    for i in range(2):  # a helper that sanitises
        s = sfx()
        decoy(
            f"decoy/safe_{i}_{s}.py",
            (
                "import os, shlex\n\n"
                f"def safe_{s}(x):\n    return shlex.quote(x)\n\n"
                f"def view_{s}(request):\n    os.system(safe_{s}(request.args.get('c')))\n"
            ),
        )
    s = sfx()
    decoy(
        f"decoy/quoted_{s}.py",
        (
            "import os, shlex\n\n"
            f"def run_{s}(c):\n    os.system(shlex.quote(c))\n\n"
            f"def view_{s}(request):\n    run_{s}(request.args.get('c'))\n"
        ),
    )
    for i in range(2):  # a helper that never reaches a sink
        s = sfx()
        decoy(
            f"decoy/log_{i}_{s}.py",
            (
                f"def log_{s}(x):\n    print(x)\n\n"
                f"def view_{s}(request):\n    log_{s}(request.args.get('c'))\n"
            ),
        )
    s = sfx()  # the tainted value goes to a parameter that does not sink
    decoy(
        f"decoy/other_param_{s}.py",
        (
            "import os\n\n"
            f"def run_{s}(a, c):\n    os.system(c)\n\n"
            f"def view_{s}(request):\n    run_{s}(request.args.get('c'), 'ls')\n"
        ),
    )
    s = sfx()  # two functions with one name: never guessed
    decoy(
        f"decoy/ambiguous_{s}.py",
        (
            "import os\n\n"
            f"def run_{s}(c):\n    os.system(c)\n\n"
            f"def run_{s}(c):\n    pass\n\n"
            f"def view_{s}(request):\n    run_{s}(request.args.get('c'))\n"
        ),
    )
    s = sfx()  # a call chain deeper than the analysis follows
    deep = "import os\n\n" + f"def h0_{s}(c):\n    os.system(c)\n\n"
    deep += "".join(f"def h{k}_{s}(c):\n    h{k - 1}_{s}(c)\n\n" for k in range(1, 7))
    deep += f"def view_{s}(request):\n    h6_{s}(request.args.get('c'))\n"
    decoy(f"decoy/deep_{s}.py", deep)
    s = sfx()  # imported from a module that is not in the scan
    decoy(
        f"decoy/missing_{s}.py",
        (
            f"from somewhere_else import run_{s}\n\n"
            f"def view_{s}(request):\n    run_{s}(request.args.get('c'))\n"
        ),
    )
    s = sfx()  # the same name exists in an unrelated file but is not imported
    put(f"decoy/unrelated_{s}.py", f"import os\n\ndef run_{s}(c):\n    os.system(c)\n")
    decoy(f"decoy/caller_{s}.py", f"def view_{s}(request):\n    run_{s}(request.args.get('c'))\n")
    s = sfx()
    decoy(
        f"decoy/safe_{s}.js",
        (
            f"function clean_{s}(x) {{\n  return parseInt(x);\n}}\n\n"
            f"function handler_{s}(req) {{\n  child_process.exec(clean_{s}(req.query.c));\n}}\n"
        ),
    )
    s = sfx()
    decoy(
        f"decoy/log_{s}.js",
        (
            f"function log_{s}(x) {{\n  console.log(x);\n}}\n\n"
            f"function handler_{s}(req) {{\n  log_{s}(req.query.c);\n}}\n"
        ),
    )
    return key, decoys


#: (OSV ecosystem, package, version, expected dependency-use state)
DEPENDENCY_USE_CASES = [
    ("PyPI", "PyYAML", "5.3", "imported"),
    ("PyPI", "Pillow", "8.0.0", "imported"),
    ("PyPI", "requests", "2.19.0", "imported"),
    ("PyPI", "Jinja2", "2.10", "imported"),
    ("PyPI", "beautifulsoup4", "4.5.0", "not_imported_in_scope"),
    ("PyPI", "python-dateutil", "2.6.0", "not_imported_in_scope"),
    ("PyPI", "PyJWT", "1.5.0", "not_imported_in_scope"),
    ("PyPI", "urllib3", "1.24.0", "dev_only"),
    ("PyPI", "tabulate", "0.8.0", "unknown"),
    ("npm", "lodash", "4.17.10", "imported"),
    ("npm", "express", "4.16.0", "imported"),
    ("npm", "@aws-sdk/client-s3", "3.0.0", "imported"),
    ("npm", "left-pad", "1.1.0", "not_imported_in_scope"),
    ("npm", "moment", "2.19.0", "not_imported_in_scope"),
    ("npm", "@scope/unused", "1.0.0", "not_imported_in_scope"),
    ("npm", "qs", "6.5.0", "transitive"),
    ("npm", "minimist", "1.2.0", "transitive"),
    ("npm", "ms", "2.0.0", "transitive"),
    ("npm", "jest", "26.0.0", "dev_only"),
    ("npm", "mocha", "8.0.0", "dev_only"),
    ("Go", "golang.org/x/text", "0.3.0", "unknown"),
]


def seed_dependency_use_repo(dest: Path, seed: int = 1) -> list[tuple[str, str, str, str]]:
    """Write a small project that declares the packages of DEPENDENCY_USE_CASES and imports some
    of them; returns the cases (ecosystem, package, version, expected state)."""
    del seed  # the project is fixed: the cases are the point, not random filler
    import json

    def put(rel: str, text: str) -> None:
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))

    py = [(n, v) for e, n, v, _ in DEPENDENCY_USE_CASES if e == "PyPI"]
    put("requirements.txt", "".join(f"{n}=={v}\n" for n, v in py))
    put("go.mod", "module example.com/app\n\ngo 1.20\n\nrequire golang.org/x/text v0.3.0\n")
    put("app/main.py", "import yaml\nfrom PIL import Image\nimport requests\nimport jinja2\n")
    put("spec/checks.py", "import urllib3\n")  # imported only from a test: not a live import
    direct = {"lodash": "4.17.10", "express": "4.16.0", "@aws-sdk/client-s3": "3.0.0",
              "left-pad": "1.1.0", "moment": "2.19.0", "@scope/unused": "1.0.0"}  # fmt: skip
    dev = {"jest": "26.0.0", "mocha": "8.0.0"}
    put("package.json", json.dumps({"name": "app", "dependencies": direct, "devDependencies": dev}))
    packages = {"": {}}
    for e, n, v, _ in DEPENDENCY_USE_CASES:
        if e == "npm":
            packages[f"node_modules/{n}"] = {"version": v}
    put("package-lock.json", json.dumps({"lockfileVersion": 2, "packages": packages}))
    put(
        "src/app.js",
        (
            "import merge from 'lodash/fp';\nconst express = require('express');\n"
            "import { S3Client } from '@aws-sdk/client-s3';\n"
        ),
    )
    put("src/app.test.js", "const jest = require('jest');\nconst mocha = require('mocha');\n")
    return list(DEPENDENCY_USE_CASES)


# --- Phase 6: triage ----------------------------------------------------------------------
TRIAGE_BUG = (
    "import os\nfrom flask import request\n\n\ndef {fn}():\n"
    '    os.system("ls " + request.args["{arg}"])\n'
)
TRIAGE_AWS = "AKIA" + "IOSFODNN7EXAMPLQ"


def seed_triage_repo(
    dest: Path, seed: int = 1
) -> tuple[list[tuple[str, int]], list[tuple[str, int]], list[tuple[str, int]]]:
    """Write a project of real findings and certain noise.

    Returns (true findings that must stay visible, noise that must be hidden, true findings
    that must rank act_now), each as (path, line). Names and padding vary with the seed; the
    set of cases does not."""
    rng = random.Random(seed)  # noqa: S311
    true: list[tuple[str, int]] = []
    noise: list[tuple[str, int]] = []
    act: list[tuple[str, int]] = []

    def put(rel: str, text: str) -> None:
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))

    def bug(rel: str, header: str = "") -> int:
        pad = "".join(f"# note {rng.randrange(10**6)}\n" for _ in range(rng.randrange(0, 4)))
        body = TRIAGE_BUG.format(fn=f"h{rng.randrange(10**6)}", arg=rng.choice("abcxyz"))
        put(rel, header + pad + body)
        return (header + pad + body).count("\n", 0, (header + pad + body).index("os.system")) + 1

    def secret(rel: str) -> int:
        pad = "".join(f"# note {rng.randrange(10**6)}\n" for _ in range(rng.randrange(0, 3)))
        put(rel, f'{pad}aws_access_key_id = "{TRIAGE_AWS}"\n')
        return pad.count("\n") + 1

    for i in range(8):  # real bugs in application code
        line = bug(f"app/svc{i}/views.py")
        true.append((f"app/svc{i}/views.py", line))
        act.append((f"app/svc{i}/views.py", line))
    for i in range(4):  # a secret outside tests is act_now
        line = secret(f"app/cfg{i}/settings.py")
        true.append((f"app/cfg{i}/settings.py", line))
        act.append((f"app/cfg{i}/settings.py", line))
    for d in ("tests", "docs", "examples"):  # a secret is never hidden, wherever it sits
        for i in range(3):
            true.append((f"{d}/s{i}/conf.py", secret(f"{d}/s{i}/conf.py")))
    for i in range(8):
        noise.append((f"tests/t{i}/test_views.py", bug(f"tests/t{i}/test_views.py")))
    for d in ("docs", "examples"):
        for i in range(4):
            noise.append((f"{d}/e{i}/sample.py", bug(f"{d}/e{i}/sample.py")))
    for i in range(4):
        head = "# Code generated by protoc. DO NOT EDIT.\n"
        noise.append((f"gen/g{i}/api.py", bug(f"gen/g{i}/api.py", head)))
    return true, noise, act


TRIAGE_TRUE = 21
TRIAGE_NOISE = 20
TRIAGE_ACT_NOW = 12
