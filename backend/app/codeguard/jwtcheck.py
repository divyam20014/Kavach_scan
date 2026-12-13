"""JWT `none` algorithm accepted by application code.

A custom token validator that reads the header and, when `alg` is `none`, returns the payload as if it were verified
(`if (header.alg === 'none') { return payload; }`) lets anyone forge a token. The check looks at what the branch does:
a branch that throws, returns a failure value or rejects is a safe check and is not reported; one that returns data (or
falls through to use the token) is. A comparison written with `!=` is not read, since the branch then belongs to the
other algorithms. The library-level forms (`algorithms: ['none']`, `verify=False`) are rule CG-AUTH-001."""

from __future__ import annotations

import re

from app.codeguard.model import EngineFinding, SourceFile, TraceStep

_NONE_CHECK = re.compile(
    r"""(?<![!=])(?:\balg(?:orithm)?\b['"\]\)]*\s*(?:===?|\.equals\(|\.equalsIgnoreCase\(|\.eq\()\s*|\bcase\s+)['"](?:none|None|NONE)['"]|"""
    r"""['"](?:none|None|NONE)['"]\s*(?:===?|\.equals\(|\.equalsIgnoreCase\()\s*[\w.\[\]'"]*\balg\b|"""
    # the constant form: `JWTUtils.NONE_ALGORITHM.contentEquals(alg.toLowerCase())`
    r"""\b[\w.]*NONE[A-Z_]*\s*\.\s*(?:contentEquals|equals|equalsIgnoreCase)\s*\(\s*\w*alg""")
_REJECT = re.compile(r"\bthrow\b|\braise\b|reject|Unauthorized|Forbidden|invalid|not\s+allowed|unsupported|abort|\b40[13]\b|"
                     r"return\s+(?:null|None|nil|false|False|undefined|\[\]|\{\}|Err\b|Result\.failure)|\bdie\s*\(|\bexit\s*\(|\berr(?:or)?\b",
                     re.I)
_LANGS = frozenset({"javascript", "typescript", "python", "java", "kotlin", "csharp", "go", "ruby", "php", "scala", "rust"})


def _branch(lines: list[str], idx: int, python_like: bool) -> str:
    first = lines[idx]
    out = [first.split("none")[-1].split("None")[-1]]
    if python_like:
        base = len(first) - len(first.lstrip())
        for ln in lines[idx + 1: idx + 12]:
            if ln.strip() and len(ln) - len(ln.lstrip()) <= base:
                break
            out.append(ln)
        return "\n".join(out)
    depth = first.count("{") - first.count("}")
    started = "{" in first
    for ln in lines[idx + 1: idx + 14]:
        out.append(ln)
        depth += ln.count("{") - ln.count("}")
        started = started or "{" in ln
        if started and depth <= 0:
            break
        if not started and ln.strip().endswith(";"):
            break  # a brace-less single statement
    return "\n".join(out)


def analyze(files: list[SourceFile]) -> list[EngineFinding]:
    out: list[EngineFinding] = []
    for sf in files:
        if sf.language not in _LANGS or not re.search(r"(?i)['\"]none['\"]|\bNONE_ALG\w*|\bJWT_NONE\w*", sf.text):
            continue
        lines = sf.text.splitlines()
        for i, ln in enumerate(lines):
            if ln.lstrip().startswith(("//", "#", "*", "/*")) or not _NONE_CHECK.search(ln):
                continue
            if not re.search(r"(?i)\bjwt\b|\bjws\b|jose|JsonWebToken|bearer", sf.text):
                continue
            if re.match(r"\s*case\b", ln) and not re.search(r"\balg", "\n".join(lines[max(0, i - 3): i])):
                continue  # a `case "none"` in some other protocol (WebAuthn attestation formats)
            body = _branch(lines, i, sf.language in ("python", "ruby"))
            if _REJECT.search(body):
                continue
            out.append(EngineFinding(
                rule_id="CG-JWT-001", engine="authentication", title="JWT 'none' algorithm is accepted",
                message=f"The token validator treats alg 'none' as acceptable at {sf.path}:{i + 1}: the branch hands back the token's claims without checking a signature.",
                severity="high", confidence="potential", path=sf.path, line=i + 1, cwe=[347, 345],
                owasp=["A07:2021-Identification and Authentication Failures"], category="authentication", code=ln.strip()[:200],
                trace=[TraceStep(sf.path, i + 1, "sink", "the 'none' algorithm branch does not reject the token", ln.strip()[:200])],
                remediation="Reject tokens whose alg is 'none' (or any algorithm you did not configure) and verify the signature with a fixed algorithm list.",
                secure_example="if (header.alg !== 'RS256') throw new UnauthorizedException(); jwt.verify(token, key, { algorithms: ['RS256'] })",
                impact="Anyone can craft a token with any claims (including an administrator) by setting alg to none and omitting the signature.",
                explanation="A comparison against 'none' is followed by a branch that neither throws nor returns a failure. Read lexically: a lead to verify, not proof the validator is reachable.",
                extra={"algorithm": "none"}, anchor=f"CG-JWT-001|{sf.path}|{ln.strip()[:80]}"))
    return out
