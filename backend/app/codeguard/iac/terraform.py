"""Terraform checks over the structural reader in `hcl.py`. One call per directory (a Terraform module is a directory)
so that companion resources (an S3 public access block) are looked for next to the resource they protect."""

from __future__ import annotations

import re

from app.codeguard.iac.common import Emitter, Resource, Unit, looks_like_secret_literal
from app.codeguard.iac.hcl import Attr, Block

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
SG_INGRESS_RULE_TYPES = {"aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}
IAM_POLICY_ATTR = {"aws_iam_policy": "policy", "aws_iam_role_policy": "policy", "aws_iam_user_policy": "policy", "aws_iam_group_policy": "policy"}
CRED_ATTRS = re.compile(r"(?i)^(password|master_password|admin_password|administrator_login_password|administrator_password|secret_key|access_key|"
                        r"client_secret|api_key|auth_token|token|secret_access_key|db_password)$")
_STAR_ACTION = re.compile(r'(?is)"Action"\s*[:=]\s*(\[\s*)?"\*"')
_STAR_RESOURCE = re.compile(r'(?is)"Resource"\s*[:=]\s*(\[\s*)?"\*"')
_ALLOW = re.compile(r'(?is)"Effect"\s*[:=]\s*"Allow"')
_DENY = re.compile(r'(?is)"Effect"\s*[:=]\s*"Deny"')


def _lit(a: Attr | None) -> str | None:
    return a.literal if a is not None else None


def _list_items(a: Attr | None) -> list[str] | None:
    """Quoted string items of a list attribute, or None when the value is not a plain list of literals."""
    if a is None:
        return None
    raw = a.raw.strip()
    if not (raw.startswith("[") and raw.endswith("]")) or "${" in raw:
        return None
    inner = raw[1:-1]
    if re.sub(r'"[^"]*"|\s|,', "", inner):  # something other than quoted strings
        return None
    return re.findall(r'"([^"]*)"', inner)


def _world_open(b: Block) -> bool:
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        items = _list_items(b.attrs.get(key))
        if items and OPEN_CIDRS & set(items):
            return True
    for key in ("cidr_ipv4", "cidr_ipv6"):
        v = _lit(b.attrs.get(key))
        if v in OPEN_CIDRS:
            return True
    return False


def _all_traffic(b: Block) -> bool:
    proto = _lit(b.attrs.get("protocol")) or _lit(b.attrs.get("ip_protocol"))
    if proto == "-1":
        return True
    fp, tp = b.attrs.get("from_port"), b.attrs.get("to_port")
    return bool(fp and tp and fp.raw.strip() == "0" and tp.raw.strip() in ("65535", "0") and (proto in (None, "tcp", "udp", "all")))


def analyze_module(units: list[tuple[Unit, list[str], list[Block]]]) -> None:
    """`units`: (unit, file lines, top-level blocks) for every parsed .tf file of ONE directory."""
    protected: set[str] = set()
    for _u, _l, blocks in units:
        for b in blocks:
            if b.type == "resource" and b.labels[:1] in (["aws_s3_bucket_public_access_block"],):
                ref = b.attrs.get("bucket")
                if ref is not None:
                    protected.add(ref.raw.strip().removesuffix(".id").removesuffix(".bucket"))
    for unit, lines, blocks in units:
        em = Emitter(unit.path, lines, unit)
        for b in blocks:
            if b.type == "resource" and len(b.labels) == 2:
                _resource(b, em, unit, protected)
            elif b.type == "data" and b.labels[:1] == ["aws_iam_policy_document"]:
                _policy_document(b, em, unit)
            elif b.type == "provider" and b.labels:
                res = Resource("terraform", f"provider.{b.labels[0]}", b.labels[0], unit.path, b.line)
                unit.resources.append(res)
                _credentials(b, em, f"provider.{b.labels[0]}", res)
            elif b.type == "variable" and b.labels:
                d = b.attrs.get("default")
                if d is not None and d.literal is not None and looks_like_secret_literal(b.labels[0], d.literal):
                    em.emit("CG-IAC-007", d.line, f"variable.{b.labels[0]}", f"Variable {b.labels[0]} has a literal default (not shown).",
                            redact_line=True, detail=f"default:{b.labels[0]}", confidence="potential")


def _credentials(b: Block, em: Emitter, name: str, res: Resource) -> None:
    for key, a in b.attrs.items():
        if CRED_ATTRS.match(key) and a.literal is not None and looks_like_secret_literal(key, a.literal):
            em.emit("CG-IAC-007", a.line, name, f"{name} sets {key} to a literal string (value not shown).", redact_line=True, detail=key,
                    extra={"credential_name": key}, res=res)


def _resource(b: Block, em: Emitter, unit: Unit, protected: set[str]) -> None:
    rtype, rname = b.labels
    addr = f"{rtype}.{rname}"
    res = Resource("terraform", rtype, rname, unit.path, b.line)
    unit.resources.append(res)
    _credentials(b, em, addr, res)
    a = b.attrs

    # world-open security groups, all ports / all protocols (admin ports alone are CG-CFG-013)
    if rtype == "aws_security_group":
        for ing in b.child("ingress"):
            if _world_open(ing) and _all_traffic(ing):
                em.emit("CG-IAC-011", ing.line, addr, f"{addr} allows all traffic from the internet.", detail=str(ing.line), res=res)
    elif rtype in SG_INGRESS_RULE_TYPES:
        is_ingress = rtype == "aws_vpc_security_group_ingress_rule" or _lit(a.get("type")) == "ingress"
        if is_ingress and _world_open(b) and _all_traffic(b):
            em.emit("CG-IAC-011", b.line, addr, f"{addr} allows all traffic from the internet.", res=res)

    # IAM policy documents written inline
    if rtype in IAM_POLICY_ATTR and IAM_POLICY_ATTR[rtype] in a:
        raw = a[IAM_POLICY_ATTR[rtype]].raw
        if _STAR_ACTION.search(raw) and _STAR_RESOURCE.search(raw) and _ALLOW.search(raw) and not _DENY.search(raw):
            em.emit("CG-IAC-012", a[IAM_POLICY_ATTR[rtype]].line, addr, f"{addr} allows Action \"*\" on Resource \"*\".", res=res)

    # encryption attributes that are absent (an explicit `= false` is CG-CFG-014)
    if rtype in ("aws_db_instance", "aws_rds_cluster") and "storage_encrypted" not in a and not b.has_dynamic \
            and not any(k in a for k in ("snapshot_identifier", "replicate_source_db", "kms_key_id", "restore_to_point_in_time")):
        em.emit("CG-IAC-013", b.line, addr, f"{addr} does not set storage_encrypted.", res=res)
    if rtype == "aws_ebs_volume" and "encrypted" not in a and "snapshot_id" not in a and not b.has_dynamic:
        em.emit("CG-IAC-013", b.line, addr, f"{addr} does not set encrypted (account-level default EBS encryption would not be visible here).",
                confidence="potential", res=res)

    # S3 bucket with no public access block next to it
    if rtype == "aws_s3_bucket" and not ({addr, f"{addr}.id", f"{addr}.bucket"} & protected):
        em.emit("CG-IAC-014", b.line, addr, f"No aws_s3_bucket_public_access_block references {addr} in this directory. "
                "An account-level block, a module or another directory could still provide one.", confidence="needs_review", res=res)

    # IMDSv2
    if rtype in ("aws_instance", "aws_launch_template") and not b.has_dynamic:
        meta = b.child("metadata_options")
        tokens = _lit(meta[0].attrs.get("http_tokens")) if meta else None
        unknown = bool(meta and meta[0].attrs.get("http_tokens") is not None and tokens is None)
        if not unknown and tokens != "required":
            where = "does not set metadata_options.http_tokens" if tokens is None else f"sets http_tokens = \"{tokens}\""
            em.emit("CG-IAC-015", meta[0].line if meta else b.line, addr, f"{addr} {where}, so instance metadata v1 stays enabled.", res=res)

    # plaintext listeners / viewer policies
    if rtype in ("aws_lb_listener", "aws_alb_listener"):
        proto = _lit(a.get("protocol"))
        if proto == "HTTP":
            actions = b.child("default_action")
            redirects = bool(actions) and all(_lit(x.attrs.get("type")) == "redirect" for x in actions)
            if not redirects:
                em.emit("CG-IAC-016", a["protocol"].line, addr, f"{addr} is an HTTP listener that does not redirect to HTTPS.", res=res)
    if rtype == "aws_cloudfront_distribution":
        for beh in [*b.child("default_cache_behavior"), *b.child("ordered_cache_behavior")]:
            if _lit(beh.attrs.get("viewer_protocol_policy")) == "allow-all":
                em.emit("CG-IAC-016", beh.attrs["viewer_protocol_policy"].line, addr, f"{addr} allows plain HTTP viewers.", detail=str(beh.line), res=res)


def _policy_document(b: Block, em: Emitter, unit: Unit) -> None:
    name = f"data.aws_iam_policy_document.{b.labels[1]}" if len(b.labels) > 1 else "data.aws_iam_policy_document"
    res = Resource("terraform", "data.aws_iam_policy_document", b.labels[1] if len(b.labels) > 1 else "?", unit.path, b.line)
    unit.resources.append(res)
    for st in b.child("statement"):
        effect = _lit(st.attrs.get("effect")) or ("Allow" if "effect" not in st.attrs else None)
        actions, resources = _list_items(st.attrs.get("actions")), _list_items(st.attrs.get("resources"))
        if effect == "Allow" and actions and resources and "*" in actions and "*" in resources and not st.child("condition"):
            em.emit("CG-IAC-012", st.line, name, f"{name} statement allows actions [\"*\"] on resources [\"*\"].", detail=str(st.line), res=res)
