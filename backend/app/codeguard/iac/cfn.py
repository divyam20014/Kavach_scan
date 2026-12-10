"""AWS CloudFormation template checks (YAML or JSON). Intrinsic functions (!Ref, !Sub, Fn::*) are kept as computed values
and are never treated as literals; Parameters, Mappings, Conditions and nested stacks are not evaluated."""

from __future__ import annotations

from typing import Any

from app.codeguard.iac.common import Emitter, Resource, Unit, looks_like_secret_literal
from app.codeguard.iac.lyaml import LDict, LList, Tagged, as_dict

ADMIN_PORTS = {22, 3389, 3306, 5432, 1433, 27017, 6379, 9200, 11211, 2375}
OPEN = {"0.0.0.0/0", "::/0"}
CRED_PROPS = {"MasterUserPassword", "AdminPassword", "Password", "MasterPassword", "SecretAccessKey", "AccessKey", "ApiKey", "AuthToken"}


def is_template(doc: Any) -> bool:
    if not isinstance(doc, LDict):
        return False
    res = doc.get("Resources")
    if not isinstance(res, LDict) or not res:
        return False
    if "AWSTemplateFormatVersion" in doc:
        return True
    return any(isinstance(v, LDict) and str(v.get("Type", "")).startswith(("AWS::", "Custom::")) for v in res.values())


def _lit(v: Any) -> Any:
    """The value when it is a plain literal (not an intrinsic function), else a sentinel."""
    return None if isinstance(v, (Tagged, LDict, LList)) else v


def _truthy(v: Any) -> bool | None:
    v = _lit(v)
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    return None


def _port(v: Any) -> int | None:
    v = _lit(v)
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _ingress_open(rule: LDict) -> tuple[bool, str]:
    if not (_lit(rule.get("CidrIp")) in OPEN or _lit(rule.get("CidrIpv6")) in OPEN):
        return False, ""
    proto = str(_lit(rule.get("IpProtocol")) or "")
    lo, hi = _port(rule.get("FromPort")), _port(rule.get("ToPort"))
    if proto == "-1":
        return True, "all protocols"
    if lo == 0 and hi in (0, 65535) and proto in ("tcp", "udp", "6", "17"):
        return True, "all ports"
    return False, ""


def _policy_star(doc: Any) -> bool:
    if not isinstance(doc, LDict):
        return False
    st = doc.get("Statement")
    stmts = st if isinstance(st, list) else [st]
    for s in stmts:
        if not isinstance(s, LDict) or s.get("Effect") != "Allow" or "Condition" in s:
            continue
        act, resource = s.get("Action"), s.get("Resource")
        acts = act if isinstance(act, list) else [act]
        ress = resource if isinstance(resource, list) else [resource]
        if "*" in acts and "*" in ress:
            return True
    return False


def analyze_doc(doc: LDict, em: Emitter, unit: Unit) -> None:
    resources = doc.get("Resources")
    if not isinstance(resources, LDict):
        return
    for logical, r in resources.items():
        if not isinstance(r, LDict):
            continue
        rtype = str(r.get("Type", ""))
        props = as_dict(r.get("Properties"))
        res = Resource("cloudformation", rtype, logical, em.path, resources.at(logical))
        unit.resources.append(res)
        name = f"{logical} ({rtype})"
        line = resources.at(logical)

        for key in CRED_PROPS & set(props):
            v = _lit(props.get(key))
            if isinstance(v, str) and looks_like_secret_literal(key, v):
                em.emit("CG-IAC-007", props.at(key), name, f"{name} sets {key} to a literal string (value not shown).", redact_line=True,
                        detail=key, extra={"credential_name": key}, res=res)

        if rtype == "AWS::S3::Bucket":
            acl = _lit(props.get("AccessControl"))
            if acl in ("PublicRead", "PublicReadWrite"):
                em.emit("CG-IAC-014", props.at("AccessControl"), name, f"{name} has AccessControl {acl}.", severity="high", detail="acl", res=res)
            elif "PublicAccessBlockConfiguration" not in props:
                em.emit("CG-IAC-014", line, name, f"{name} has no PublicAccessBlockConfiguration. An account-level block could still exist.",
                        confidence="needs_review", detail="nopab", res=res)
        elif rtype == "AWS::EC2::SecurityGroup":
            ing = props.get("SecurityGroupIngress")
            for rule in ing if isinstance(ing, list) else []:
                if isinstance(rule, LDict):
                    bad, what = _ingress_open(rule)
                    port = _port(rule.get("FromPort"))
                    if bad:
                        em.emit("CG-IAC-011", rule.line, name, f"{name} allows {what} from the internet.", detail=f"all{rule.line}", res=res)
                    elif port in ADMIN_PORTS and _ingress_open(LDict.__new__(LDict) if False else rule)[0] is False \
                            and (_lit(rule.get("CidrIp")) in OPEN or _lit(rule.get("CidrIpv6")) in OPEN):
                        em.emit("CG-IAC-011", rule.line, name, f"{name} exposes port {port} to the internet.", detail=f"p{rule.line}", res=res)
        elif rtype == "AWS::EC2::SecurityGroupIngress":
            bad, what = _ingress_open(props)
            if bad:
                em.emit("CG-IAC-011", line, name, f"{name} allows {what} from the internet.", res=res)
        elif rtype in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
            enc = _truthy(props.get("StorageEncrypted"))
            inherits = any(k in props for k in ("SnapshotIdentifier", "DBSnapshotIdentifier", "SourceDBInstanceIdentifier", "KmsKeyId"))
            if enc is False or ("StorageEncrypted" not in props and not inherits):
                em.emit("CG-IAC-013", props.at("StorageEncrypted") if "StorageEncrypted" in props else line, name,
                        f"{name} {'sets StorageEncrypted to false' if enc is False else 'does not set StorageEncrypted'}.", res=res)
        elif rtype == "AWS::EC2::Volume":
            enc = _truthy(props.get("Encrypted"))
            if enc is False or ("Encrypted" not in props and "SnapshotId" not in props):
                em.emit("CG-IAC-013", line, name, f"{name} {'sets Encrypted to false' if enc is False else 'does not set Encrypted'}.",
                        confidence="probable" if enc is False else "potential", res=res)
        elif rtype in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
            if _policy_star(props.get("PolicyDocument")):
                em.emit("CG-IAC-012", props.at("PolicyDocument"), name, f"{name} allows Action \"*\" on Resource \"*\".", res=res)
        elif rtype == "AWS::IAM::Role":
            pols = props.get("Policies")
            for p in pols if isinstance(pols, list) else []:
                if isinstance(p, LDict) and _policy_star(p.get("PolicyDocument")):
                    em.emit("CG-IAC-012", p.line, name, f"{name} has an inline policy allowing Action \"*\" on Resource \"*\".",
                            detail=str(p.line), res=res)
