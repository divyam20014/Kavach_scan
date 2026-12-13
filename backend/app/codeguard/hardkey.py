"""Hard-coded cryptographic keys: a literal handed to a cipher or MAC constructor, or a key variable set from a literal.

`new SecretKeySpec("0123456789abcdef".getBytes(), "AES")`, `createCipheriv('aes-256-cbc', 'literal', iv)`, `AES.new(b"...")`,
`let key = GenericArray::from([0, 1, 2, ...]); Aes128::new(&key)`: whoever can read the source (or the shipped binary) can
decrypt or forge what the key protects. Only keys are read here; passwords and tokens are the secrets engine's business,
and an initialisation vector or salt is CG-CRYPTO-005. A literal that is obviously a placeholder is still reported: it
documents how the key is expected to be supplied."""

from __future__ import annotations

import re

from app.codeguard.model import EngineFinding, SourceFile, TraceStep

_Q = r"""(?:b?r?#*["'`][^"'`\n]{4,}["'`]#*)"""
_DIRECT: dict[str, tuple[re.Pattern[str], ...]] = {
    "java": (re.compile(rf"\bnew\s+SecretKeySpec\s*\(\s*{_Q}"), re.compile(rf"\bKeys\.hmacShaKeyFor\s*\(\s*{_Q}"),
             re.compile(rf"\bAlgorithm\.HMAC\d+\s*\(\s*{_Q}")),
    "kotlin": (re.compile(rf"\bSecretKeySpec\s*\(\s*{_Q}"), re.compile(rf"\bKeys\.hmacShaKeyFor\s*\(\s*{_Q}"),
               re.compile(rf"\bAlgorithm\.HMAC\d+\s*\(\s*{_Q}")),
    "scala": (re.compile(rf"\bnew\s+SecretKeySpec\s*\(\s*{_Q}"),),
    "csharp": (re.compile(rf"\bnew\s+HMAC\w+\s*\(\s*Encoding\.\w+\.GetBytes\s*\(\s*{_Q}"),
               re.compile(rf"\b(?:aes|des|rijndael|alg)\w*\.Key\s*=\s*Encoding\.\w+\.GetBytes\s*\(\s*{_Q}", re.I)),
    "javascript": (re.compile(rf"\bcreateCipheriv\s*\(\s*{_Q}\s*,\s*{_Q}"), re.compile(rf"\bcreateHmac\s*\(\s*{_Q}\s*,\s*{_Q}"),
                   re.compile(rf"\bCryptoJS\.(?:AES|DES|TripleDES|Rabbit|RC4)\.(?:en|de)crypt\s*\([^,]+,\s*{_Q}")),
    "python": (re.compile(rf"\b(?:AES|DES|DES3|ChaCha20|Blowfish|ARC4)\.new\s*\(\s*{_Q}"), re.compile(rf"\bFernet\s*\(\s*{_Q}"),
               re.compile(rf"\bhmac\.new\s*\(\s*{_Q}")),
    "go": (re.compile(rf"\baes\.NewCipher\s*\(\s*\[\]byte\s*\(\s*{_Q}"), re.compile(rf"\bhmac\.New\s*\([^,]+,\s*\[\]byte\s*\(\s*{_Q}"),
           re.compile(rf"\bchacha20poly1305\.New\w*\s*\(\s*\[\]byte\s*\(\s*{_Q}")),
    "php": (re.compile(rf"\bopenssl_(?:en|de)crypt\s*\([^,]+,[^,]+,\s*{_Q}"), re.compile(rf"\bhash_hmac\s*\([^,]+,[^,]+,\s*{_Q}")),
    "ruby": (re.compile(rf"\bOpenSSL::HMAC\.\w+\s*\([^,]+,\s*{_Q}"), re.compile(rf"\bcipher\.key\s*=\s*{_Q}")),
    "swift": (re.compile(rf"\.hs(?:256|384|512)\s*\(\s*key\s*:\s*{_Q}"), re.compile(rf"\bSymmetricKey\s*\(\s*data\s*:\s*{_Q}"),
              re.compile(rf"\bJWTSigner\.hs\d+\s*\(\s*key\s*:\s*{_Q}")),
    "rust": (re.compile(rf"\b(?:Hmac::<[^>]*>|Aes\d*(?:Gcm|Siv)?|ChaCha20(?:Poly1305)?|Key|SecretKey|Mac|Orion\w*)::(?:new_from_slice|from_slice|new)\s*\(\s*&?{_Q}"),
             re.compile(r"\b(?:Hmac::<[^>]*>|Aes\d*(?:Gcm)?|ChaCha20Poly1305)::(?:new_from_slice|from_slice|new)\s*\(\s*&?\[\s*\d")),
}
_RUST_KEY_VAR = re.compile(
    r"""^\s*(?:let|const|static)\s+(?:mut\s+)?(\w*(?:key|secret|passphrase)\w*)\b[^=\n]*=\s*"""
    r"""(?:&?b?"[^"\n]{4,}"|(?:\w+::)*\w+\s*\(\s*&?\[\s*(?:\d|b')[^\]]*\]|&?\[\s*(?:\d|b')[^\]]*\]|&?\[\s*\w+\s*;\s*\d+\s*\])""", re.I)
_RUST_CRYPTO = re.compile(r"(?i)\b(?:Aes\d*|ChaCha\w*|Hmac|Mac|orion|SecretKey|Key|age|Encryptor|Decryptor|cipher|ring)\b")


def _finding(sf: SourceFile, line: int, code: str, how: str) -> EngineFinding:
    return EngineFinding(
        rule_id="CG-CRYPTO-010", engine="sast", title="Hard-coded cryptographic key", severity="high", confidence="potential",
        message=f"A cryptographic key is written into the source ({how}).", path=sf.path, line=line, cwe=[321, 798],
        owasp=["A02:2021-Cryptographic Failures"], category="cryptography", code=code.strip()[:200],
        trace=[TraceStep(sf.path, line, "source", "key material is a literal in the source", code.strip()[:200])],
        remediation="Load the key from a secret store or the environment at start-up (and rotate the one in the repository).",
        secure_example="let key = std::env::var(\"APP_KEY\")?; // or a KMS / secret-manager lookup",
        impact="Anyone who can read the repository or the shipped binary can decrypt the data or forge the messages the key protects.",
        explanation="A cipher or MAC constructor is given a string/byte literal, or a variable named like a key is set from a literal and used with a crypto API. The key's value is never shown.",
        extra={"how": how}, anchor=f"CG-CRYPTO-010|{sf.path}|{code.strip()[:60]}")


def analyze(files: list[SourceFile]) -> list[EngineFinding]:
    out: list[EngineFinding] = []
    for sf in files:
        pats = _DIRECT.get(sf.language if sf.language not in ("typescript",) else "javascript")
        if pats is None:
            continue
        lines = sf.text.splitlines()
        for i, ln in enumerate(lines):
            s = ln.lstrip()
            if s.startswith(("//", "#", "*", "/*")):
                continue
            if any(p.search(ln) for p in pats):
                out.append(_finding(sf, i + 1, ln, "literal passed to a cipher or MAC"))
        if sf.language == "rust" and _RUST_CRYPTO.search(sf.text):
            for i, ln in enumerate(lines):
                m = _RUST_KEY_VAR.match(ln)
                if m and re.search(rf"[(&,\s]{re.escape(m.group(1))}\b", "\n".join(lines[i + 1:])) \
                        and re.search(r"\b(?:Aes\d*\w*|ChaCha\w*|Hmac\b[^:]*|Mac|Key|SecretKey|Encryptor|Decryptor|Cipher\w*)::\w*(?:new|from_slice)\w*\s*\([^)]*\b"
                                     + re.escape(m.group(1)), sf.text):
                    out.append(_finding(sf, i + 1, ln, f"'{m.group(1)}' is set from a literal and used with a crypto API"))
    return out
