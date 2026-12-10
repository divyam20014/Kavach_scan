"""Kubernetes manifest checks (plain YAML manifests; Helm templates and kustomize overlays are not rendered)."""

from __future__ import annotations

import re
from typing import Any

from app.codeguard.iac.common import Emitter, Resource, Unit, looks_like_secret_literal
from app.codeguard.iac.lyaml import LDict, LList, as_dict

WORKLOADS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF", "PERFMON", "SYS_BOOT"}
SENSITIVE_HOST_PATHS = ("/", "/etc", "/proc", "/sys", "/root", "/var/run/docker.sock", "/run/docker.sock", "/var/lib/kubelet",
                        "/var/run/containerd", "/run/containerd", "/var/lib/docker")
_PLACEHOLDER = re.compile(r"^\s*(\{\{|\$|<|REPLACE|CHANGE)", re.I)


def is_manifest(doc: Any) -> bool:
    return isinstance(doc, LDict) and isinstance(doc.get("apiVersion"), str) and isinstance(doc.get("kind"), str)


def _g(d: Any, *path: str) -> Any:
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def _pod_spec(doc: LDict) -> LDict | None:
    kind = doc.get("kind")
    spec = doc.get("spec")
    if kind == "Pod":
        return spec if isinstance(spec, LDict) else None
    if kind == "CronJob":
        s = _g(spec, "jobTemplate", "spec", "template", "spec")
    elif kind in WORKLOADS:
        s = _g(spec, "template", "spec")
    else:
        return None
    return s if isinstance(s, LDict) else None


def _image_state(image: str) -> str:
    """'' when pinned (digest or specific tag), else 'untagged' / 'latest'."""
    if "@sha256:" in image or "$" in image or "{{" in image:
        return ""
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return "untagged"
    return "latest" if last.rsplit(":", 1)[1].lower() == "latest" else ""


def analyze_doc(doc: LDict, em: Emitter, unit: Unit) -> None:
    kind = str(doc.get("kind"))
    meta = as_dict(doc.get("metadata"))
    name = str(meta.get("name", "?"))
    ns = str(meta.get("namespace", ""))
    res = Resource("kubernetes", kind, f"{ns}/{name}" if ns else name, em.path, doc.line)
    unit.resources.append(res)
    label = f"{kind}/{name}"

    if kind in WORKLOADS:
        _workload(doc, em, res, label)
    elif kind == "Secret":
        _secret_manifest(doc, em, res, label)
    elif kind in ("Role", "ClusterRole"):
        _rbac_rules(doc, em, res, label)
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        _binding(doc, em, res, label)
    elif kind == "Ingress":
        spec = as_dict(doc.get("spec"))
        if not spec.get("tls"):
            em.emit("CG-IAC-010", spec.line or doc.line, label, f"{label} defines no spec.tls.", confidence="potential", res=res)


def _workload(doc: LDict, em: Emitter, res: Resource, label: str) -> None:
    pod = _pod_spec(doc)
    if pod is None:
        return
    pod_sc = as_dict(pod.get("securityContext"))
    containers: list[tuple[LDict, str]] = []
    for key in ("containers", "initContainers"):
        lst = pod.get(key)
        if isinstance(lst, LList):
            containers.extend((c, key) for c in lst if isinstance(c, LDict))
    for c, key in containers:
        cname = str(c.get("name", "?"))
        where = f"{label} container {cname}"
        sc = as_dict(c.get("securityContext"))
        line = c.line
        privileged = sc.get("privileged") is True
        if "allowPrivilegeEscalation" not in sc and not privileged:
            em.emit("CG-IAC-001", sc.line or line, where, f"{where} does not set allowPrivilegeEscalation (the default allows it).", res=res)
        run_non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
        if run_non_root is not True and run_as_user is None:
            em.emit("CG-IAC-002", sc.line or line, where,
                    f"{where} neither sets runAsNonRoot: true nor a runAsUser, so it runs as whatever user the image declares (often root).",
                    confidence="potential", res=res)
        caps = _g(sc, "capabilities", "add")
        if isinstance(caps, LList):
            bad = sorted({str(x).upper().removeprefix("CAP_") for x in caps if str(x).upper().removeprefix("CAP_") in DANGEROUS_CAPS})
            if bad:
                em.emit("CG-IAC-004", c.klines.get("securityContext", line), where, f"{where} adds capabilities: {', '.join(bad)}.",
                        detail=",".join(bad), res=res)
        image = c.get("image")
        if isinstance(image, str):
            st = _image_state(image)
            if st:
                em.emit("CG-IAC-005", c.klines.get("image", line), where,
                        f"{where} uses image '{image[:80]}' ({'no tag' if st == 'untagged' else 'the latest tag'}).", res=res)
        limits = _g(c, "resources", "limits")
        if key == "containers" and not (isinstance(limits, LDict) and limits.get("memory") and limits.get("cpu")):
            em.emit("CG-IAC-006", line, where, f"{where} does not set both cpu and memory limits.", res=res)
        env = c.get("env")
        if isinstance(env, LList):
            for item in env:
                if isinstance(item, LDict) and "valueFrom" not in item and looks_like_secret_literal(str(item.get("name", "")), item.get("value")):
                    en = str(item["name"])
                    em.emit("CG-IAC-007", item.at("value"), where, f"{where} sets environment variable {en} to a literal value (not shown).",
                            redact_line=True, detail=en, extra={"credential_name": en[:80]}, res=res)
    vols = pod.get("volumes")
    if isinstance(vols, LList):
        for v in vols:
            if not isinstance(v, LDict):
                continue
            hp_block = v.get("hostPath")
            hp = hp_block.get("path") if isinstance(hp_block, LDict) else None
            if isinstance(hp, str) and isinstance(hp_block, LDict):
                path = hp.rstrip("/") or "/"
                sensitive = any(path == p or (p != "/" and path.startswith(p + "/")) for p in SENSITIVE_HOST_PATHS)
                em.emit("CG-IAC-003", hp_block.at("path"), f"{label} volume {v.get('name', '?')}", f"{label} mounts host path {hp[:100]}.",
                        severity="high" if sensitive else None, detail=path, res=res)
    # hostNetwork / hostPID / hostIPC / privileged / runAsUser 0 / automount: reported by CG-CFG-005 and CG-CFG-024


def _secret_manifest(doc: LDict, em: Emitter, res: Resource, label: str) -> None:
    if str(doc.get("type", "")) == "kubernetes.io/service-account-token":
        return
    for fld in ("data", "stringData"):
        d = doc.get(fld)
        if isinstance(d, LDict):
            real = [k for k, v in d.items() if isinstance(v, str) and v.strip() and not _PLACEHOLDER.match(v)]
            if real:
                em.emit("CG-IAC-007", d.line or doc.line, label,
                        f"{label} is committed with {len(real)} populated key(s) ({', '.join(sorted(real)[:5])}); base64 in `data` is "
                        "encoding, not protection. Values not shown.",
                        redact_line=True, detail=fld, extra={"keys": ",".join(sorted(real)[:10])}, res=res)
            return


def _strs(v: Any) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list) else []


def _rbac_rules(doc: LDict, em: Emitter, res: Resource, label: str) -> None:
    rules = doc.get("rules")
    if not isinstance(rules, LList):
        return
    for i, r in enumerate(rules):
        if not isinstance(r, LDict):
            continue
        verbs, resources = _strs(r.get("verbs")), _strs(r.get("resources"))
        line = rules.ilines[i] if i < len(rules.ilines) else doc.line
        if "*" in verbs and "*" in resources:
            em.emit("CG-IAC-008", line, label, f"{label} rule grants all verbs on all resources.", severity="critical", detail=f"all{i}", res=res)
        elif "*" in verbs or "*" in resources:
            what = "all verbs" if "*" in verbs else "all resources"
            em.emit("CG-IAC-008", line, label, f"{label} rule grants {what} ({', '.join(resources[:4]) or ', '.join(verbs[:4])}).",
                    detail=f"w{i}", res=res)
        elif "secrets" in resources and ({"get", "list", "watch"} & set(verbs)) and doc.get("kind") == "ClusterRole":
            em.emit("CG-IAC-008", line, label, f"{label} can read Secrets in every namespace.", severity="medium", confidence="potential",
                    detail=f"s{i}", res=res)


def _binding(doc: LDict, em: Emitter, res: Resource, label: str) -> None:
    ref = doc.get("roleRef")
    if not (isinstance(ref, LDict) and ref.get("name") == "cluster-admin"):
        return
    subjects = doc.get("subjects")
    if not isinstance(subjects, LList):
        return
    for i, s in enumerate(subjects):
        if isinstance(s, LDict) and not str(s.get("name", "")).startswith("system:"):
            line = subjects.ilines[i] if i < len(subjects.ilines) else doc.line
            em.emit("CG-IAC-009", line, label, f"{label} binds cluster-admin to {s.get('kind', '?')} '{str(s.get('name', '?'))[:60]}'.",
                    detail=f"{s.get('kind')}:{s.get('name')}", res=res)
