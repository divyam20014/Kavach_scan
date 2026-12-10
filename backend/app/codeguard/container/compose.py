"""Docker Compose checks over the parsed `services:` mapping (Compose v2/v3 files and `compose.yaml`)."""

from __future__ import annotations

from typing import Any

from app.codeguard.container.dockerfile import image_parts
from app.codeguard.iac.common import Emitter, Resource, Unit, looks_like_secret_literal
from app.codeguard.iac.lyaml import LDict, LList, as_dict

DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF"}
HOST_NS = ("pid", "ipc", "uts", "userns_mode")
SENSITIVE = ("/", "/etc", "/proc", "/sys", "/root", "/boot", "/var/lib/docker", "/var/lib/kubelet", "/dev")


def is_compose(doc: Any) -> bool:
    if not isinstance(doc, LDict):
        return False
    svc = doc.get("services")
    return isinstance(svc, LDict) and bool(svc) and all(isinstance(v, LDict) for v in svc.values()) \
        and any(k in v for v in svc.values() for k in ("image", "build"))


def _env_items(env: Any) -> list[tuple[str, Any, int]]:
    out: list[tuple[str, Any, int]] = []
    if isinstance(env, LDict):
        out = [(str(k), v, env.at(k)) for k, v in env.items()]
    elif isinstance(env, LList):
        for i, item in enumerate(env):
            if isinstance(item, str) and "=" in item:
                k, _, v = item.partition("=")
                out.append((k, v, env.ilines[i]))
    return out


def analyze_doc(doc: LDict, em: Emitter, unit: Unit) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    services = as_dict(doc.get("services"))
    for name, svc in services.items():
        if not isinstance(svc, LDict):
            continue
        line = services.at(name)
        res = Resource("compose", "service", name, em.path, line)
        unit.resources.append(res)
        label = f"service {name}"
        image = svc.get("image")
        rows.append({"file": em.path, "service": name, "line": line, "image": image[:200] if isinstance(image, str) else "",
                     "build": "build" in svc, "privileged": svc.get("privileged") is True, "ports": [str(p)[:40] for p in svc.get("ports", [])][:20]
                     if isinstance(svc.get("ports"), list) else []})
        for k, v, ln in _env_items(svc.get("environment")):
            if isinstance(v, str) and looks_like_secret_literal(k, v):
                em.emit("CG-CTR-101", ln, f"{label} env {k}", f"{label} sets {k} to a literal value (not shown).", redact_line=True, detail=k,
                        extra={"credential_name": k[:80]}, res=res)
        for key in HOST_NS:
            if str(svc.get(key, "")).lower() == "host":
                em.emit("CG-CTR-102", svc.at(key), label, f"{label} sets {key}: host.", detail=key, res=res)
        caps = svc.get("cap_add")
        bad = sorted({str(c).upper().removeprefix("CAP_") for c in caps} & DANGEROUS_CAPS) if isinstance(caps, list) else []
        if bad:
            em.emit("CG-CTR-103", svc.at("cap_add"), label, f"{label} adds capabilities: {', '.join(bad)}.", detail="cap:" + ",".join(bad), res=res)
        sec = svc.get("security_opt")
        for opt in sec if isinstance(sec, list) else []:
            o = str(opt).replace("=", ":").lower()
            if o in ("seccomp:unconfined", "apparmor:unconfined", "label:disable", "no-new-privileges:false"):
                em.emit("CG-CTR-103", svc.at("security_opt"), label, f"{label} sets security_opt {opt}.", detail=f"opt:{o}", res=res)
        vols = svc.get("volumes")
        for v in vols if isinstance(vols, list) else []:
            src = ""
            if isinstance(v, str):
                src = v.split(":", 1)[0]
            elif isinstance(v, LDict) and v.get("type") == "bind":
                src = str(v.get("source", ""))
            norm = src.rstrip("/") or ("/" if src.startswith("/") else "")
            if src.startswith("/") and any(norm == p or (p != "/" and norm.startswith(p + "/")) for p in SENSITIVE) and "docker.sock" not in src:
                em.emit("CG-CTR-104", svc.at("volumes"), label, f"{label} bind-mounts host path {src[:80]}.", detail=norm, res=res)
        if isinstance(image, str) and "$" not in image:
            _, tag, digest = image_parts(image)
            if not digest and (not tag or tag == "latest"):
                em.emit("CG-CTR-105", svc.at("image"), label, f"{label} uses image {image[:80]} ({'no tag' if not tag else 'latest'}).", res=res)
        if str(svc.get("user", "")).split(":")[0] in ("root", "0"):
            em.emit("CG-CTR-106", svc.at("user"), label, f"{label} sets user: {svc.get('user')}.", confidence="probable", res=res)
    return rows
