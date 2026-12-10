"""Dockerfile reader and checks. Instructions are rebuilt from continuation lines (comments inside a continued
instruction are dropped, heredoc bodies are attached to their RUN), the file is split into build stages, and the
USER a stage ends with is tracked through `FROM <earlier stage>` inheritance. Nothing is built or pulled: the
image behind a base reference is never inspected."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from app.codeguard.container.rules import RULES
from app.codeguard.iac.common import Emitter, Resource, Unit, looks_like_secret_literal

_HEREDOC = re.compile(r"<<-?\s*[\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?")
_INSTR = re.compile(r"^\s*([A-Za-z]+)(?:\s+(.*))?$", re.S)
ROOT_USERS = {"root", "0"}
CRED_FILE = re.compile(r"(?i)(^|/)(\.env(\.[\w-]+)?|id_(rsa|dsa|ecdsa|ed25519)|[^/]*\.(pem|key|p12|pfx|jks|keystore)|\.npmrc|\.pypirc|\.netrc|"
                       r"\.git-credentials|credentials(\.json)?|kubeconfig|config\.json)$|(^|/)\.(aws|ssh|gnupg|kube)(/|$)")
CRED_SAFE_SUFFIX = re.compile(r"(?i)\.(example|sample|template|dist|tpl)$")
CRED_DOCKER_CONFIG = re.compile(r"(?i)(^|/)\.docker/config\.json$")
TLS_OFF = re.compile(r"(?i)(\bcurl\b[^\n|;&]*\s(-k|--insecure)\b|\bwget\b[^\n|;&]*--no-check-certificate|pip[0-9.]*\s[^\n|;&]*--trusted-host|"
                     r"strict-ssl\s+false|NODE_TLS_REJECT_UNAUTHORIZED=0|sslVerify\s+false|GIT_SSL_NO_VERIFY=(1|true)|--allow-unauthenticated|"
                     r"apt-get[^\n|;&]*--force-yes|PYTHONHTTPSVERIFY=0|--no-verify-ssl|--insecure-registry)")
SETUID = re.compile(r"\bchmod\s+(-[A-Za-z]+\s+)?([ugo]*[+=][rwx]*s[rwx]*|[2467][0-7]{3})\b")
CMD_SECRET = re.compile(r"(?i)\b(pass(?:word|wd)?|secret|token|api[_-]?key)=(?P<v>[^\s$\"'\\;&|]{4,})|--(?:password|token|secret)[= ](?P<v2>[^\s$\"'\\;&|-][^\s$\"'\\;&|]{3,})")
URL_CRED = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@$]+:(?P<v>[^/\s@$]{3,})@")
SSHD = re.compile(r"(?i)\b(openssh-server|sshd)\b")

# Base images that upstream no longer maintains. Dated: this list is a snapshot (2026-12) and goes stale.
EOL_SNAPSHOT = "2026-12"
_EOL: list[tuple[re.Pattern[str], Callable[[str], bool], str]] = [
    (re.compile(r"^(library/)?centos$"), lambda t: not t.startswith("stream"), "CentOS (non-Stream) is end-of-life"),
    (re.compile(r"^(library/)?ubuntu$"), lambda t: t.startswith(("14.04", "16.04", "18.04", "trusty", "xenial", "bionic")), "this Ubuntu release is out of standard support"),
    (re.compile(r"^(library/)?debian$"), lambda t: bool(re.match(r"^(jessie|stretch|buster|wheezy|([6-9]|10)([.-]|$))", t)), "this Debian release is out of regular support"),
    (re.compile(r"^(library/)?python$"), lambda t: t.startswith(("2.", "3.5", "3.6", "3.7", "3.8")), "this Python version is end-of-life"),
    (re.compile(r"^(library/)?node$"), lambda t: bool(re.match(r"^(\d|1[0-8])(\.|-|$)", t)), "this Node.js release line is end-of-life"),
    (re.compile(r"^(library/)?alpine$"), lambda t: bool(re.match(r"^3\.(\d|1[0-7])(\.|$)", t)), "this Alpine release is end-of-life"),
]


@dataclass
class Instr:
    cmd: str
    args: str
    line: int
    end: int


@dataclass
class Stage:
    index: int
    image: str
    name: str
    line: int
    base_is_stage: bool = False
    user: str | None = None
    user_line: int = 0
    exposes: list[str] = field(default_factory=list)
    healthcheck: bool = False
    instrs: list[Instr] = field(default_factory=list)


def parse_instructions(text: str) -> list[Instr]:
    lines = text.splitlines()
    out: list[Instr] = []
    i, n = 0, len(lines)
    escape = "\\"
    while i < n and (m := re.match(r"^\s*#\s*(escape|syntax)\s*=\s*(\S+)", lines[i], re.I)):
        if m.group(1).lower() == "escape" and m.group(2) in ("`", "\\"):
            escape = m.group(2)
        i += 1
    i = 0
    while i < n:
        raw = lines[i]
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        start = i + 1
        parts: list[str] = []
        while i < n:
            cur = lines[i]
            if cur.lstrip().startswith("#") and parts:
                i += 1
                continue
            stripped = cur.rstrip()
            if stripped.endswith(escape):
                parts.append(stripped[:-1])
                i += 1
                continue
            parts.append(stripped)
            i += 1
            break
        logical = " ".join(p.strip() for p in parts)
        hd = _HEREDOC.findall(logical)
        body: list[str] = []
        for tag in hd:
            while i < n:
                nxt = lines[i]
                i += 1
                if nxt.strip() == tag:
                    break
                body.append(nxt)
        m2 = _INSTR.match(logical)
        if m2:
            args = (m2.group(2) or "").strip()
            if body:
                args = args + "\n" + "\n".join(body)
            out.append(Instr(m2.group(1).upper(), args, start, i))
    return out


def split_stages(instrs: list[Instr]) -> list[Stage]:
    stages: list[Stage] = []
    args: dict[str, str] = {}
    by_name: dict[str, Stage] = {}
    for ins in instrs:
        if ins.cmd == "ARG" and not stages:
            k, _, v = ins.args.partition("=")
            args[k.strip()] = v.strip().strip("\"'")
            continue
        if ins.cmd == "FROM":
            toks = [t for t in ins.args.split() if not t.startswith("--")]
            image = toks[0] if toks else ""
            name = toks[2] if len(toks) >= 3 and toks[1].lower() == "as" else ""
            image = re.sub(r"\$\{?(\w+)\}?", lambda m: args.get(m.group(1), m.group(0)), image)
            st = Stage(len(stages), image, name, ins.line)
            prev = by_name.get(image)
            if prev is not None:
                st.base_is_stage, st.user, st.user_line = True, prev.user, prev.user_line
            elif image.lower() == "scratch":
                st.user = "scratch"
            stages.append(st)
            if name:
                by_name[name] = st
            continue
        if not stages:
            continue
        st = stages[-1]
        st.instrs.append(ins)
        if ins.cmd == "USER":
            st.user, st.user_line = ins.args.split(":")[0].strip().strip("\"'"), ins.line
        elif ins.cmd == "EXPOSE":
            st.exposes.extend(re.findall(r"\d+", ins.args))
        elif ins.cmd == "HEALTHCHECK" and not ins.args.upper().startswith("NONE"):
            st.healthcheck = True
    return stages


def image_parts(image: str) -> tuple[str, str, bool]:
    """(name, tag, pinned_by_digest) of a base image reference."""
    digest = "@sha256:" in image
    ref = image.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        name_part, tag = ref.rsplit(":", 1)
    else:
        name_part, tag = ref, ""
    return name_part.lower(), tag.lower(), digest


def is_eol(image: str) -> str:
    if "$" in image:
        return ""
    name, tag, _ = image_parts(image)
    base = name.split("/", 1)[1] if name.count("/") >= 1 and name.split("/")[0].count(".") else name
    base = re.sub(r"^docker\.io/", "", base)
    if not tag or tag == "latest":
        return ""
    for rx, bad, why in _EOL:
        if rx.match(base) and bad(tag):
            return why
    return ""


def _dockerignore(root: Path | None, rel_dir: str) -> tuple[bool, set[str]]:
    """(exists, patterns) for the .dockerignore next to a Dockerfile. Read from disk only when it is a regular file inside the scan root."""
    if root is None:
        return False, set()
    try:
        p = (root / rel_dir / ".dockerignore") if rel_dir else root / ".dockerignore"
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 200_000:
            return False, set()
        rp, rr = p.resolve(), root.resolve()
        if rr not in rp.parents:
            return False, set()
        pats = {ln.strip().strip("/") for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip() and not ln.startswith("#")}
        return True, pats
    except OSError:
        return False, set()


def analyze(path: str, text: str, unit: Unit, root: Path | None) -> dict[str, object]:
    """Run every Dockerfile check; returns the per-image inventory rows for the final summary."""
    em = Emitter(path, text.splitlines(), unit, RULES, "container", "container_kind")
    instrs = parse_instructions(text)
    stages = split_stages(instrs)
    rows: list[dict[str, object]] = []
    if not stages:
        unit.parsed, unit.note = False, "no FROM instruction found"
        return {"images": rows}
    rel_dir = path.rsplit("/", 1)[0] if "/" in path else ""
    ignore_exists, ignore_pats = _dockerignore(root, rel_dir)
    any_nonroot = any(s.user not in (None, "scratch") and s.user not in ROOT_USERS and "$" not in (s.user or "") for s in stages)
    final = stages[-1]
    for st in stages:
        label = f"{path.rsplit('/', 1)[-1]} stage {st.name or st.index}"
        res = Resource("dockerfile", "stage", st.name or str(st.index), path, st.line)
        unit.resources.append(res)
        name, tag, digest = image_parts(st.image)
        rows.append({"file": path, "stage": st.name or str(st.index), "line": st.line, "base": st.image[:200], "base_is_stage": st.base_is_stage,
                     "tag": tag, "pinned_by_digest": digest, "user": st.user or "", "final": st is final, "expose": st.exposes[:20],
                     "healthcheck": st.healthcheck})
        why = is_eol(st.image) if not st.base_is_stage else ""
        if why:
            em.emit("CG-CTR-005", st.line, label, f"Base image {st.image[:80]}: {why} (list snapshot {EOL_SNAPSHOT}).", confidence="potential",
                    detail=st.image, res=res)
        for ins in st.instrs:
            _instruction(ins, em, res, label)
    _context_check(path, stages, em, ignore_exists, ignore_pats)
    # the last stage is the image that ships
    fres = unit.resources[-1]
    eff = final.user
    if any_nonroot and eff != "scratch" and (eff is None or eff in ROOT_USERS):
        em.emit("CG-CTR-001", final.user_line or final.line, f"{path.rsplit('/', 1)[-1]} final stage",
                "The final stage " + ("never sets USER" if eff is None else f"ends with USER {eff}") +
                ", although another USER instruction exists in the file: the shipped image runs as root.", res=fres, detail="final")
    return {"images": rows}


def _context_check(path: str, stages: list[Stage], em: Emitter, ignore_exists: bool, ignore_pats: set[str]) -> None:
    """One finding per Dockerfile, anchored at the first wholesale `COPY . .` of the build context."""
    name = path.rsplit("/", 1)[-1]
    first = next((ins for st in stages for ins in st.instrs if _wide_copy(ins)), None)
    if first is None:
        return
    missing = [p for p in (".git", ".env") if not ({p, f"{p}*", f"**/{p}"} & ignore_pats)]
    if not ignore_exists:
        em.emit("CG-CTR-004", first.line, name, "The whole build context is copied and no .dockerignore sits next to this Dockerfile, so files such as .git and "
                ".env end up in the image. A build context set elsewhere (compose, CI flags) is not visible here.", confidence="potential", detail="noignore")
    elif missing:
        em.emit("CG-CTR-004", first.line, name, f"The whole build context is copied and .dockerignore does not exclude {', '.join(missing)}.",
                confidence="potential", severity="low", detail="ignore:" + ",".join(missing))


def _wide_copy(ins: Instr) -> bool:
    if ins.cmd not in ("COPY", "ADD") or "--from" in ins.args:
        return False
    toks = [t for t in ins.args.split() if not t.startswith("--")]
    return len(toks) >= 2 and toks[0] in (".", "./", "*", "./*", ".//")


def _instruction(ins: Instr, em: Emitter, res: Resource, label: str) -> None:
    cmd, args = ins.cmd, ins.args
    if cmd in ("ENV", "ARG"):
        pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=((?:\"[^\"]*\")|(?:'[^']*')|\S+)", args)
        if not pairs and cmd == "ENV":
            parts = args.split(None, 1)
            pairs = [(parts[0], parts[1])] if len(parts) == 2 else []
        for k, v in pairs:
            val = v.strip("\"'")
            if looks_like_secret_literal(k, val) and not re.fullmatch(r"\$\{?\w+\}?", val):
                em.emit("CG-CTR-002", ins.line, f"{label} {cmd} {k}", f"{cmd} {k} is set to a literal value in the image definition (value not shown); it is "
                        "stored in image metadata and visible with docker history / inspect.", severity="high" if cmd == "ENV" else "medium",
                        redact_line=True, detail=f"{cmd}:{k}", extra={"credential_name": k[:80]}, res=res)
            elif URL_CRED.search(val):
                em.emit("CG-CTR-002", ins.line, f"{label} {cmd} {k}", f"{cmd} {k} contains a URL with embedded credentials (not shown).", redact_line=True,
                        detail=f"{cmd}:{k}:url", extra={"credential_name": k[:80]}, res=res)
    elif cmd in ("COPY", "ADD") and "--from" not in args:
        toks = [t.strip("\"'[],") for t in args.split() if not t.startswith("--")]
        for src in toks[:-1] if len(toks) > 1 else []:
            if CRED_SAFE_SUFFIX.search(src):
                continue
            if CRED_FILE.search(src) or CRED_DOCKER_CONFIG.search(src):
                em.emit("CG-CTR-003", ins.line, f"{label} {cmd} {src[:60]}", f"{cmd} copies '{src[:80]}' into the image; files with this name usually hold credentials or keys.",
                        detail=src, extra={"file": src[:120]}, res=res)
    elif cmd == "RUN":
        if TLS_OFF.search(args):
            em.emit("CG-CTR-006", ins.line, label, "A RUN command disables TLS or signature verification.", detail=f"tls{ins.line}", res=res)
        if SETUID.search(args):
            em.emit("CG-CTR-009", ins.line, label, "A RUN command sets a setuid/setgid bit.", detail=f"suid{ins.line}", res=res)
        if SSHD.search(args):
            em.emit("CG-CTR-007", ins.line, label, "An SSH server is installed in the image.", confidence="potential", detail=f"sshd{ins.line}", res=res)
        m = CMD_SECRET.search(args)
        cred = (m.group("v") or m.group("v2")) if m else None
        if cred and not cred.startswith(("$", "{{", "<")) and not re.fullmatch(r"(true|false|none|null|yes|no|\d+)", cred, re.I):
            em.emit("CG-CTR-008", ins.line, label, "A RUN command has a literal credential on its command line (value not shown); it persists in the layer history.",
                    redact_line=True, detail=f"cmd{ins.line}", res=res)
        elif URL_CRED.search(args):
            em.emit("CG-CTR-008", ins.line, label, "A RUN command uses a URL with embedded credentials (not shown).", redact_line=True, detail=f"url{ins.line}", res=res)
    elif cmd == "EXPOSE" and re.search(r"(^|\s)22(/tcp)?(\s|$)", args):
        em.emit("CG-CTR-007", ins.line, label, "Port 22 is exposed, which suggests an SSH server in the container.", confidence="potential", detail=f"exp{ins.line}", res=res)
