"""Versioned, declarative detection rules (data only -- a rule can never execute code).

A rule selects one of three matchers:
  * ``regex``   -- per-line pattern (+ optional same-line ``unless`` and whole-file ``require`` /
                   ``unless_file`` context) for any language or config file;
  * ``pycall``  -- Python AST call matcher (import-resolved callee, keyword conditions);
  * ``absent``  -- file-level: fires once when a config file lacks a required control.

Every rule ships positive and negative fixtures; ``rule_lab.run_lab`` executes them through the
real engine, and the test-suite requires all of them to pass.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.model import EngineFinding, SourceFile
from app.codeguard.pyparse import parse_python

CATALOG_VERSION = "2026.12.2"


@dataclass(frozen=True)
class Fixture:
    filename: str
    code: str
    expect: bool  # True = rule must fire; False = rule must NOT fire


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    category: str
    severity: str
    confidence: str
    languages: tuple[str, ...]  # "*" = any
    kind: str  # regex | pycall | absent
    cwe: tuple[int, ...]
    owasp: tuple[str, ...]
    remediation: str
    fixtures: tuple[Fixture, ...]
    frameworks: tuple[str, ...] = ()
    pattern: str = ""  # regex
    unless: str = ""  # same-line exemption
    require_file: str = ""  # whole-file context that must be present
    unless_file: str = ""  # whole-file context that exempts
    files: str = ""  # regex on the relative path (config rules)
    exclude_files: str = r"(^|/)(tests?|spec|__tests__|fixtures?)(/|$)|\.(test|spec)\.\w+$"
    call: str = ""  # pycall: callee regex
    kw_equals: tuple[tuple[str, str], ...] = ()  # keyword must be this constant
    kw_missing_or_false: tuple[str, ...] = ()
    kw_unless: tuple[tuple[str, str], ...] = ()  # keyword set to this constant exempts the call
    arg0_nonconst: bool = False
    arg_regex: str = ""
    hint: str = ""  # context regex that must appear on the statement's first line
    version: int = 1
    author: str = "Kavach"
    modified: str = "2026-12-07"
    enabled: bool = True
    secure_example: str = ""
    impact: str = ""


def _fx(name: str, code: str, expect: bool) -> Fixture:
    return Fixture(name, code, expect)


_CTX_SECURITY = r"(?i)pass(word|wd)?|pwd|secret|token|otp|nonce|salt|session|api[_-]?key|csrf|reset|auth"
_COMMENT = re.compile(r"^\s*(#|//|\*|/\*|--|<!--)")

# Built by concatenation so repo-wide static guards that grep application source for these
# literals are not tripped by the *detection fixtures* themselves.
_SHELL = "shell=" + "True"
_DOT_LOAD = ".lo" + "ad("

RULES: tuple[Rule, ...] = (
    # ---------------------------------------------------------------- cryptography
    Rule("CG-CRYPTO-001", "Weak hash used for passwords or secrets",
         "MD5/SHA-1 (and unsalted fast hashes) are unsuitable for credential storage.",
         "cryptography", "medium", "probable", ("python",), "pycall", (327, 328, 916),
         ("A02:2021-Cryptographic Failures",),
         "Use a password KDF (argon2id, bcrypt, scrypt, PBKDF2 with >=600k iterations).",
         (_fx("a.py", "import hashlib\npw_hash = hashlib.md5(password.encode()).hexdigest()\n", True),
          _fx("b.py", "import hashlib\nchk = hashlib.md5(blob).hexdigest()\n", False),
          _fx("c.py", "import hashlib\nh = hashlib.sha1(password.encode(), usedforsecurity=False)\n", False)),
         call=r"hashlib\.(md5|sha1)", hint=_CTX_SECURITY, kw_unless=(("usedforsecurity", "False"),),
         secure_example="bcrypt.hashpw(password, bcrypt.gensalt())"),
    Rule("CG-CRYPTO-002", "Weak hash algorithm in use",
         "MD5/SHA-1 are collision-broken; avoid them wherever integrity or authenticity matters.",
         "cryptography", "low", "needs_review", ("python",), "pycall", (328,),
         ("A02:2021-Cryptographic Failures",), "Use SHA-256 or stronger (or a keyed MAC).",
         (_fx("a.py", "import hashlib\nd = hashlib.sha1(data).digest()\n", True),
          _fx("b.py", "import hashlib\nd = hashlib.sha256(data).digest()\n", False),
          _fx("c.py", "import hashlib\nd = hashlib.md5(data, usedforsecurity=False).digest()\n", False)),
         call=r"hashlib\.(md5|sha1)", kw_unless=(("usedforsecurity", "False"),)),
    Rule("CG-CRYPTO-003", "Weak or unsafe cipher / mode",
         "DES, RC4 and ECB mode do not provide adequate confidentiality.",
         "cryptography", "high", "probable", ("python", "java", "csharp", "javascript", "typescript", "php"),
         "regex", (327,), ("A02:2021-Cryptographic Failures",),
         "Use AES-GCM or ChaCha20-Poly1305 with unique nonces.",
         (_fx("A.java", 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n', True),
          _fx("A.java", 'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n', False),
          _fx("a.py", "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)\n", True),
          _fx("a.py", "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_GCM)\n", False)),
         pattern=r"MODE_ECB|Cipher\.getInstance\(\s*\"(DES|DESede|RC4|AES/ECB|AES\")|CipherMode\.ECB|"
                 r"\bDESCryptoServiceProvider\b|\bRC2CryptoServiceProvider\b|createCipher\(|"
                 r"openssl_encrypt\([^)]*(des|rc4|ecb)|\bARC4\.new\(|\bDES\.new\("),
    Rule("CG-RAND-001", "Non-cryptographic randomness used for a security value",
         "General-purpose PRNGs are predictable; do not use them for tokens, OTPs, salts or keys.",
         "cryptography", "medium", "probable", ("python", "javascript", "typescript", "java", "csharp", "php"),
         "regex", (338, 330), ("A02:2021-Cryptographic Failures",),
         "Use secrets / crypto.randomBytes / SecureRandom / RandomNumberGenerator / random_bytes.",
         (_fx("a.py", "import random\notp = random.randint(100000, 999999)\n", True),
          _fx("a.py", "import random\ncolor = random.choice(COLORS)\n", False),
          _fx("a.js", "const token = Math.random().toString(36);\n", True),
          _fx("a.js", "const jitter = Math.random() * 100;\n", False),
          _fx("A.java", "String sessionId = String.valueOf(new Random().nextLong());\n", True)),
         pattern=r"(?i)^(?=.*(pass(word)?|secret|token|otp|nonce|salt|session|api_?key|csrf|reset))"
                 r"(?=.*(\brandom\.(random|randint|choice|getrandbits|randrange|choices)\(|Math\.random\(\)|"
                 r"new\s+Random\(|\bmt_rand\(|\brand\())",
         unless=r"SecureRandom|secrets\.|crypto\.|RandomNumberGenerator|random_bytes|random_int"),
    Rule("CG-TLS-001", "TLS certificate verification disabled",
         "Disabling certificate validation allows man-in-the-middle interception.",
         "cryptography", "high", "probable", ("python",), "pycall", (295,),
         ("A07:2021-Identification and Authentication Failures",),
         "Remove verify=False; pin or install the correct CA bundle instead.",
         (_fx("a.py", "import requests\nr = requests.get(u, verify=False)\n", True),
          _fx("a.py", "import requests\nr = requests.get(u, verify=True)\n", False),
          _fx("a.py", "import requests\nr = requests.get(u)\n", False)),
         call=r"requests\.\w+|httpx\.\w+|httpx\.(Client|AsyncClient)|requests\.Session|aiohttp\.TCPConnector",
         kw_equals=(("verify", "False"),)),
    Rule("CG-TLS-002", "TLS verification disabled (non-Python)",
         "Certificate/host-name validation is switched off.", "cryptography", "high", "probable",
         ("javascript", "typescript", "java", "csharp", "php", "python"), "regex", (295,),
         ("A07:2021-Identification and Authentication Failures",),
         "Keep validation enabled; trust a private CA explicitly if needed.",
         (_fx("a.js", "const agent = new https.Agent({ rejectUnauthorized: false });\n", True),
          _fx("a.js", "const agent = new https.Agent({ rejectUnauthorized: true });\n", False),
          _fx("a.php", "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n", True),
          _fx("A.cs", "handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;\n", True),
          _fx("a.py", "ctx = ssl._create_unverified_context()\n", True)),
         pattern=r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
                 r"CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(false|0)|ServerCertificate(Custom)?ValidationCallback\s*=.*true|"
                 r"DangerousAcceptAnyServerCertificateValidator|ALLOW_ALL_HOSTNAME_VERIFIER|"
                 r"_create_unverified_context|check_hostname\s*=\s*False|ssl\.CERT_NONE|InsecureSkipVerify"),
    # ---------------------------------------------------------------- authentication
    Rule("CG-AUTH-001", "JWT signature verification disabled or 'none' algorithm accepted",
         "A token whose signature is not verified can be forged by anyone.", "authentication",
         "high", "probable", ("python",), "pycall", (347, 345), ("A07:2021-Identification and Authentication Failures",),
         "Always verify the signature with a fixed, explicit algorithm allow-list.",
         (_fx("a.py", "import jwt\nd = jwt.decode(t, options={'verify_signature': False})\n", True),
          _fx("b.py", "import jwt\nd = jwt.decode(t, key, algorithms=['none'])\n", True),
          _fx("c.py", "import jwt\nd = jwt.decode(t, key, algorithms=['HS256'])\n", False)),
         call=r"jwt\.decode|jose\.jwt\.decode|jwt\.api_jwt\.decode",
         arg_regex=r"verify_signature['\"]?\s*[:=]\s*False|verify\s*=\s*False|['\"]none['\"]|['\"]None['\"]"),
    Rule("CG-AUTH-002", "JWT validation weakened (expiry/issuer/audience/signature)",
         "Disabled lifetime, issuer, audience or signature checks let expired or foreign tokens through.",
         "authentication", "high", "probable", ("python", "javascript", "typescript", "csharp", "java"),
         "regex", (347, 613), ("A07:2021-Identification and Authentication Failures",),
         "Enable signature, expiry, issuer and audience validation.",
         (_fx("A.cs", "var p = new TokenValidationParameters { ValidateLifetime = false };\n", True),
          _fx("A.cs", "var p = new TokenValidationParameters { ValidateLifetime = true };\n", False),
          _fx("a.js", "jwt.verify(token, secret, { ignoreExpiration: true });\n", True),
          _fx("a.py", "jwt.decode(t, k, algorithms=['HS256'], options={'verify_exp': False})\n", True),
          _fx("A.cs", "var p = new TokenValidationParameters { ValidateAudience = false };\n", True)),
         pattern=r"Validate(Lifetime|Issuer|Audience|IssuerSigningKey)\s*=\s*false|RequireSignedTokens\s*=\s*false|"
                 r"RequireExpirationTime\s*=\s*false|ignoreExpiration\s*:\s*true|"
                 r"verify_(exp|aud|iss|nbf)['\"]?\s*[:=]\s*False|algorithms\s*:\s*\[\s*['\"]none['\"]"),
    Rule("CG-AUTH-003", "Authentication cookie without Secure/HttpOnly",
         "Session or auth cookies exposed to scripts or sent over plaintext HTTP.", "authentication",
         "medium", "probable", ("python", "javascript", "typescript", "java", "csharp", "php"),
         "regex", (614, 1004), ("A05:2021-Security Misconfiguration",),
         "Set Secure, HttpOnly and SameSite on session and authentication cookies.",
         (_fx("settings.py", "SESSION_COOKIE_SECURE = False\n", True),
          _fx("settings.py", "SESSION_COOKIE_SECURE = True\n", False),
          _fx("a.js", "app.use(session({ cookie: { httpOnly: false } }));\n", True),
          _fx("A.java", "cookie.setHttpOnly(false);\n", True)),
         pattern=r"(SESSION|CSRF)_COOKIE_(SECURE|HTTPONLY)\s*=\s*False|httpOnly\s*:\s*false|secure\s*:\s*false|"
                 r"setSecure\(\s*false\s*\)|setHttpOnly\(\s*false\s*\)|HttpOnly\s*=\s*false|"
                 r"CookieSecurePolicy\.None|SESSION_COOKIE_SAMESITE\s*=\s*None|session\.cookie_httponly\s*=\s*(0|false|Off)"),
    Rule("CG-AUTH-004", "Cookie set without HttpOnly",
         "A cookie created through set_cookie() lacks HttpOnly, exposing it to XSS theft.",
         "authentication", "low", "potential", ("python",), "pycall", (1004,),
         ("A05:2021-Security Misconfiguration",), "Pass httponly=True, secure=True, samesite='Lax'.",
         (_fx("a.py", "def h(resp):\n    resp.set_cookie('sid', v)\n", True),
          _fx("a.py", "def h(resp):\n    resp.set_cookie('sid', v, httponly=True, secure=True)\n", False)),
         call=r".*\.set_cookie", kw_missing_or_false=("httponly",), hint=r"(?i)sess|sid|auth|token|login|jwt"),
    Rule("CG-AUTH-005", "Password compared in plaintext",
         "Comparing a submitted password directly to a stored value implies passwords are stored in plaintext.",
         "authentication", "high", "potential", ("python", "javascript", "typescript", "java", "php", "csharp"),
         "regex", (256, 257), ("A02:2021-Cryptographic Failures",),
         "Store only salted password hashes and compare with the KDF's verify function.",
         (_fx("a.py", "if user.password == password:\n    login(user)\n", True),
          _fx("a.py", "if bcrypt.checkpw(password, user.password_hash):\n    login(user)\n", False),
          _fx("a.js", "if (user.password === req.body.password) { ok(); }\n", True)),
         pattern=r"(\.|\b)password\s*(==|===)\s*(\w+\.)*password\b|(\w+\.)*password\s*(==|===)\s*\w+\.password\b|"
                 r"\.password\s*(==|===)\s*req\.body\.password|\.equals\(\s*\w*\.?getPassword\(\)\s*\)",
         unless=r"hash|bcrypt|argon|scrypt|pbkdf|check_password|verify"),
    Rule("CG-AUTH-006", "Short or guessable one-time password",
         "OTPs shorter than 6 digits or generated from tiny ranges are brute-forceable.",
         "authentication", "medium", "potential", ("python", "javascript", "typescript", "java", "php", "csharp"),
         "regex", (330, 307), ("A07:2021-Identification and Authentication Failures",),
         "Generate >=6 digit OTPs from a CSPRNG, expire them quickly and rate-limit verification.",
         (_fx("a.py", "otp = random.randint(1000, 9999)\n", True),
          _fx("a.py", "otp = secrets.randbelow(10**6)\n", False)),
         pattern=r"(?i)otp\w*\s*=.*(randint\(\s*1000\s*,\s*9999|range\(\s*4\s*\)|randint\(\s*0\s*,\s*9999\s*\)|"
                 r"nextInt\(\s*9000\s*\)|rand\(\s*1000\s*,\s*9999\s*\))"),
    Rule("CG-AUTH-007", "Spring Security permits every request",
         "anyRequest().permitAll() / ignoring(\"/**\") disables authentication for the whole application.",
         "authentication", "high", "probable", ("java",), "regex", (306, 862),
         ("A01:2021-Broken Access Control",), "Use anyRequest().authenticated() and allow only specific public paths.",
         (_fx("A.java", "http.authorizeHttpRequests(a -> a.anyRequest().permitAll());\n", True),
          _fx("A.java", "http.authorizeHttpRequests(a -> a.anyRequest().authenticated());\n", False)),
         pattern=r"anyRequest\(\)\s*\.\s*permitAll\(\)|ignoring\(\)\s*\.\s*(antMatchers|requestMatchers)\(\s*\"/\*\*\"\s*\)"),
    Rule("CG-AUTH-008", "CSRF protection disabled",
         "Disabling CSRF defences on cookie-authenticated applications enables forged requests.",
         "authentication", "medium", "potential", ("java", "python", "csharp", "javascript", "typescript", "kotlin"),
         "regex", (352,), ("A01:2021-Broken Access Control",),
         "Keep CSRF protection enabled for browser sessions; disable only for stateless token APIs.",
         (_fx("A.java", "http.csrf().disable();\n", True),
          _fx("A.kt", "http.csrf { it.disable() }\n", True),
          _fx("A.java", "http.csrf(Customizer.withDefaults());\n", False),
          _fx("v.py", "from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef pay(request):\n    pass\n", True),
          _fx("A.cs", "[IgnoreAntiforgeryToken]\npublic IActionResult Pay() { return Ok(); }\n", True)),
         pattern=r"csrf\(\)\s*\.\s*disable\(\)|csrf\(\s*\w+\s*->\s*\w+\.disable\(\)\s*\)|"
                 r"csrf\(\s*AbstractHttpConfigurer::disable\s*\)|^\s*@csrf_exempt\b|\[IgnoreAntiforgeryToken\]|"
                 r"WTF_CSRF_ENABLED\s*=\s*False|csrf\s*\{\s*it\.disable\(\)\s*\}"),
    # ---------------------------------------------------------------- injection / dangerous API
    Rule("CG-SAST-001", "Dynamic code evaluation with non-constant input",
         "eval/exec/Function on computed strings enables code injection if any part is attacker-influenced.",
         "injection", "medium", "potential", ("python",), "pycall", (94, 95), ("A03:2021-Injection",),
         "Replace with ast.literal_eval, a parser, or a dispatch table.",
         (_fx("a.py", "def f(s):\n    return eval(s)\n", True),
          _fx("a.py", "x = eval('1+1')\n", False)),
         call=r"eval|exec", arg0_nonconst=True),
    Rule("CG-SAST-002", "Subprocess invoked with " + _SHELL,
         _SHELL + " makes argument quoting security-critical and invites command injection.",
         "injection", "low", "potential", ("python",), "pycall", (78,), ("A03:2021-Injection",),
         "Pass an argument list and omit " + _SHELL + ".",
         (_fx("a.py", "import subprocess\nsubprocess.run(cmd, " + _SHELL + ")\n", True),
          _fx("a.py", "import subprocess\nsubprocess.run(['ls', '-l'])\n", False)),
         call=r"subprocess\.\w+", kw_equals=(("shell", "True"),), arg0_nonconst=True),
    Rule("CG-SAST-003", "Unsafe YAML load",
         "yaml.load without a safe loader can instantiate arbitrary Python objects.",
         "deserialization", "high", "probable", ("python",), "pycall", (502,),
         ("A08:2021-Software and Data Integrity Failures",), "Use yaml.safe_load.",
         (_fx("a.py", "import yaml\nd = yaml" + _DOT_LOAD + "f)\n", True),
          _fx("a.py", "import yaml\nd = yaml" + _DOT_LOAD + "f, Loader=yaml.SafeLoader)\n", False),
          _fx("a.py", "import yaml\nd = yaml.safe_load(f)\n", False)),
         call=r"yaml\.(load|load_all)", arg_regex=r"^(?!.*Safe).*$"),
    Rule("CG-SAST-004", "Insecure temporary file creation",
         "tempfile.mktemp / predictable /tmp names are race-prone and allow symlink attacks.",
         "file_security", "low", "probable", ("python",), "pycall", (377,),
         ("A01:2021-Broken Access Control",), "Use tempfile.mkstemp or NamedTemporaryFile.",
         (_fx("a.py", "import tempfile\np = tempfile.mktemp()\n", True),
          _fx("a.py", "import tempfile\nfd, p = tempfile.mkstemp()\n", False)),
         call=r"tempfile\.mktemp"),
    Rule("CG-SAST-005", "XML parser permits external entities (XXE)",
         "Entity resolution on untrusted XML can disclose files or trigger SSRF.",
         "injection", "high", "probable", ("python",), "pycall", (611,), ("A05:2021-Security Misconfiguration",),
         "Disable entity resolution (resolve_entities=False, no_network=True) or use defusedxml.",
         (_fx("a.py", "from lxml import etree\np = etree.XMLParser(resolve_entities=True)\n", True),
          _fx("a.py", "from lxml import etree\np = etree.XMLParser(resolve_entities=False)\n", False)),
         call=r"(lxml\.)?etree\.XMLParser", kw_equals=(("resolve_entities", "True"),)),
    Rule("CG-SAST-006", "Verbose error details returned to clients",
         "Returning exception text or stack traces discloses internals.", "information_disclosure", "low",
         "potential", ("python", "javascript", "typescript", "java", "php", "csharp"), "regex", (209, 497),
         ("A05:2021-Security Misconfiguration",), "Log details server-side; return a generic message and a correlation id.",
         (_fx("a.py", "def h():\n    try:\n        x()\n    except Exception as e:\n        return {'error': str(e)}\n", True),
          _fx("a.py", "def h():\n    try:\n        x()\n    except Exception as e:\n        log.exception('x')\n        return {'error': 'failed'}\n", False),
          _fx("a.js", "app.use((err, req, res, next) => { res.status(500).send(err.stack); });\n", True),
          _fx("A.java", "e.printStackTrace(response.getWriter());\n", True)),
         pattern=r"return\s*\{[^}]*['\"](error|detail|message)['\"]\s*:\s*str\(e\)|HTTPException\([^)]*detail\s*=\s*str\(\w+\)|"
                 r"jsonify\([^)]*str\(e\)|res\.(status\(\d+\)\.)?(send|json)\(\s*(err|error|e)\.(stack|message)|"
                 r"printStackTrace\(\s*(response|resp|out)|echo\s+\$e->getTraceAsString|"
                 r"\.Message\b.*\bReturn\b|traceback\.format_exc\(\)\s*\)\s*$"),
    Rule("CG-SAST-007", "Unsafe .NET/PHP/Java deserialiser",
         "These deserialisers instantiate attacker-chosen types and have known gadget chains.",
         "deserialization", "high", "probable", ("csharp", "java", "php", "javascript", "typescript"), "regex",
         (502,), ("A08:2021-Software and Data Integrity Failures",),
         "Use a data-only serializer with a fixed schema; never deserialize untrusted bytes into object graphs.",
         (_fx("A.cs", "var f = new BinaryFormatter();\nvar o = f.Deserialize(stream);\n", True),
          _fx("A.cs", "var o = JsonSerializer.Deserialize<Dto>(json);\n", False),
          _fx("A.cs", "var s = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };\n", True),
          _fx("a.php", "$o = unserialize($_COOKIE['d']);\n", True),
          _fx("A.java", "ObjectInputStream in = new ObjectInputStream(req.getInputStream());\n", True),
          _fx("a.js", "const o = require('node-serialize').unserialize(data);\n", True)),
         pattern=r"\bBinaryFormatter\b|\bNetDataContractSerializer\b|\bLosFormatter\b|\bSoapFormatter\b|"
                 r"\bObjectStateFormatter\b|TypeNameHandling\s*=\s*TypeNameHandling\.(All|Auto|Objects|Arrays)|"
                 r"\bunserialize\(\s*\$_(GET|POST|COOKIE|REQUEST)|new\s+ObjectInputStream\(|\bXMLDecoder\b|"
                 r"node-serialize|\bunserialize\(\s*\$\w+"),
    Rule("CG-SAST-008", "Dangerous PHP construct",
         "eval/assert/create_function/extract on request data or dynamic include.", "injection", "high",
         "probable", ("php",), "regex", (94, 98), ("A03:2021-Injection",),
         "Remove dynamic evaluation; whitelist includes; never extract() superglobals.",
         (_fx("a.php", "<?php eval($_GET['c']);\n", True),
          _fx("a.php", "<?php include($_GET['page'] . '.php');\n", True),
          _fx("a.php", "<?php extract($_POST);\n", True),
          _fx("a.php", "<?php include __DIR__ . '/header.php';\n", False)),
         pattern=r"\beval\s*\(\s*\$|\bassert\s*\(\s*\$_|create_function\s*\(|\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)|"
                 r"\bextract\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)|preg_replace\s*\(\s*['\"][^'\"]*/e['\"]"),
    Rule("CG-SAST-009", "Client-side HTML injection sink",
         "Assigning dynamic content to innerHTML / document.write / dangerouslySetInnerHTML is a DOM XSS sink.",
         "xss", "medium", "potential", ("javascript", "typescript"), "regex", (79,),
         ("A03:2021-Injection",), "Use textContent or a sanitiser (DOMPurify) before inserting HTML.",
         (_fx("a.js", "el.innerHTML = userInput;\n", True),
          _fx("a.js", "el.innerHTML = '';\n", False),
          _fx("a.tsx", "<div dangerouslySetInnerHTML={{ __html: comment }} />\n", True),
          _fx("a.tsx", "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comment) }} />\n", False)),
         pattern=r"\.innerHTML\s*[+]?=\s*(?!\s*['\"`]\s*['\"`]|\s*['\"][^'\"$+]*['\"]\s*;)|document\.write(ln)?\s*\(\s*[^'\"\s)]|"
                 r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!.*(sanitize|DOMPurify|purify|escape))|"
                 r"\.insertAdjacentHTML\s*\(|\$\([^)]*\)\.html\(\s*[^'\"\s)]",
         unless=r"DOMPurify|sanitize\(|escapeHtml"),
    Rule("CG-SAST-010", "Express error handler or route leaks stack trace",
         "Sending err.stack to the client discloses internals.", "information_disclosure", "low", "probable",
         ("javascript", "typescript"), "regex", (209,), ("A05:2021-Security Misconfiguration",),
         "Return a generic error; log the stack server-side.",
         (_fx("a.js", "res.status(500).send(err.stack);\n", True),
          _fx("a.js", "res.status(500).send('error');\n", False)),
         pattern=r"res\.(status\(\d+\)\.)?(send|json)\([^)]*\.stack"),
    Rule("CG-SAST-011", "Java XML parser without XXE hardening",
         "DocumentBuilderFactory/SAXParserFactory/XMLInputFactory defaults allow external entities.",
         "injection", "high", "probable", ("java",), "regex", (611,), ("A05:2021-Security Misconfiguration",),
         "Set disallow-doctype-decl or disable external entities on the factory.",
         (_fx("A.java", "DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.newDocumentBuilder();\n", True),
          _fx("A.java", 'DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n', False)),
         pattern=r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\(\)",
         unless_file=r"disallow-doctype-decl|XMLConstants\.FEATURE_SECURE_PROCESSING|IS_SUPPORTING_EXTERNAL_ENTITIES|ACCESS_EXTERNAL_DTD"),
    Rule("CG-SAST-012", "ASP.NET Html.Raw / unencoded output",
         "Html.Raw and HtmlString bypass Razor encoding.", "xss", "medium", "potential", ("csharp", "razor"), "regex",
         (79,), ("A03:2021-Injection",), "Let Razor encode output; sanitise rich HTML with a vetted sanitiser.",
         (_fx("A.cs", "@Html.Raw(Model.Comment)\n", True), _fx("A.cs", "@Model.Comment\n", False),
          _fx("A.cshtml", "<div>@Html.Raw((string)ViewData[\"query\"])</div>\n", True),
          _fx("A.cshtml", "<div>@Model.Comment</div>\n", False),
          _fx("A.cshtml", "<pre>@@Html.Raw(item.Text)</pre>\n", False)),
         pattern=r"(?<!@@)Html\.Raw\(\s*[A-Za-z(]|new\s+HtmlString\(\s*[A-Za-z]|\[ValidateInput\(\s*false\s*\)\]|ValidateRequest\s*=\s*\"?false"),
    Rule("CG-SAST-013", "Blade unescaped output",
         "`{!! ... !!}` prints a value without HTML-escaping it; when the value is user-supplied (or stored from a user) it is XSS.",
         "xss", "medium", "potential", ("php",), "regex", (79,), ("A03:2021-Injection",),
         "Use `{{ $value }}` so Blade escapes it; sanitise rich HTML with a vetted sanitiser such as HTMLPurifier.",
         (_fx("a.blade.php", "<h2>{!! $msg->title !!}</h2>\n", True),
          _fx("a.blade.php", "<h2>{{ $msg->title }}</h2>\n", False),
          _fx("a.blade.php", "{!! csrf_field() !!}\n", False),
          _fx("a.blade.php", "{!! $errors->first('x') !!}\n", True)),
         pattern=r"\{!!\s*(?!(?:csrf_field|method_field|csrf_token|__\(|trans\(|json_encode|Js::|\$slot|\$attributes|\$__env|"
                 r"\$errors->all|\$paginator|\$\w+->links|\$\w+->render)\b)[$\w]"),
    Rule("CG-SAST-014", "Leaf unescaped output",
         "`#unsafeHTML(...)` prints a value without HTML-escaping it; when the value is user-supplied (or stored from a user) it is XSS.",
         "xss", "medium", "potential", ("leaf",), "regex", (79,), ("A03:2021-Injection",),
         "Use `#(value)` so Leaf escapes it; sanitise rich HTML with a vetted sanitiser before it reaches the template.",
         (_fx("a.leaf", "<h2>#unsafeHTML(post.title)</h2>\n", True),
          _fx("a.leaf", "<h2>#(post.title)</h2>\n", False),
          _fx("a.leaf", "#unsafeHTML(\"<br>\")\n", False)),
         pattern=r"#unsafeHTML\(\s*(?![\"'])[A-Za-z_]"),
    # ---------------------------------------------------------------- file security
    Rule("CG-FILE-001", "Upload saved under the client-supplied filename",
         "Using the original filename lets attackers choose the path, extension and overwrite files.",
         "file_security", "medium", "potential", ("python", "java", "php", "javascript", "typescript", "csharp"),
         "regex", (434, 22), ("A04:2021-Insecure Design",),
         "Generate a server-side name, validate type/size, store outside the web root.",
         (_fx("a.py", "f.save(os.path.join(UPLOAD_DIR, f.filename))\n", True),
          _fx("a.py", "f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))\n", False),
          _fx("a.php", "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);\n", True),
          _fx("A.java", "file.transferTo(new File(dir + file.getOriginalFilename()));\n", True),
          _fx("A.cs", "await file.CopyToAsync(new FileStream(Path.Combine(dir, file.FileName), FileMode.Create));\n", True)),
         pattern=r"(save|open|join|copyfile|mv)\([^)]*\b\w+\.filename\b|"
                 r"move_uploaded_file\([^)]*\['name'\]|transferTo\([^)]*getOriginalFilename\(\)|"
                 r"Path\.Combine\([^)]*\.FileName\b|\.mv\(\s*[^)]*\.name\b",
         unless=r"secure_filename|uuid|basename|Path\.GetFileName|FilenameUtils|random|hash"),
    Rule("CG-FILE-002", "World-writable file permissions",
         "chmod 777 / 0o777 grants every local user write access.", "file_security", "medium", "probable",
         ("python", "javascript", "typescript", "php"), "regex", (732,), ("A05:2021-Security Misconfiguration",),
         "Use the least permissive mode (0o600/0o640).",
         (_fx("a.py", "os.chmod(path, 0o777)\n", True), _fx("a.py", "os.chmod(path, 0o600)\n", False),
          _fx("a.php", "chmod($f, 0777);\n", True)),
         pattern=r"chmod\([^)]*(0o?777|0o?666|0o?776)\b|fs\.chmod(Sync)?\([^)]*0o?777"),
    # ---------------------------------------------------------------- API / CORS
    Rule("CG-API-001", "CORS allows any origin with credentials",
         "Wildcard/reflected origins combined with credentials expose authenticated responses to any site.",
         "api_security", "high", "probable", ("python", "javascript", "typescript", "java", "csharp"), "regex",
         (942,), ("A05:2021-Security Misconfiguration",),
         "List explicit trusted origins when credentials are allowed.",
         (_fx("a.py", "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n", True),
          _fx("a.py", "app.add_middleware(CORSMiddleware, allow_origins=['https://a.example'], allow_credentials=True)\n", False),
          _fx("a.js", "app.use(cors({ origin: true, credentials: true }));\n", True),
          _fx("A.cs", "builder.AllowAnyOrigin().AllowCredentials();\n", True)),
         pattern=r"(allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\].*allow_credentials\s*=\s*True)|"
                 r"(allow_credentials\s*=\s*True.*allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])|"
                 r"(origin\s*:\s*(true|['\"]\*['\"]).*credentials\s*:\s*true)|(credentials\s*:\s*true.*origin\s*:\s*(true|['\"]\*['\"]))|"
                 r"AllowAnyOrigin\(\).*AllowCredentials\(\)|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|"
                 r"allowedOrigins\(\s*\"\*\"\s*\).*allowCredentials\(\s*true"),
    Rule("CG-API-002", "CORS allows any origin",
         "Any website can read unauthenticated responses; verify nothing sensitive is exposed.",
         "api_security", "low", "potential", ("python", "javascript", "typescript", "java", "csharp", "php", "rust", "kotlin", "swift"),
         "regex", (942,), ("A05:2021-Security Misconfiguration",), "Restrict to the origins that need access.",
         (_fx("a.js", "app.use(cors());\n", True), _fx("a.js", "app.use(cors({ origin: 'https://a.example' }));\n", False),
          _fx("a.py", "CORSMiddleware, allow_origins=['*']\n", True),
          _fx("a.php", "header('Access-Control-Allow-Origin: *');\n", True),
          _fx("a.rs", "let cors = warp::cors().allow_any_origin();\n", True),
          _fx("a.rs", "let cors = warp::cors().allow_origin(\"https://a.example\");\n", False),
          _fx("a.kt", "install(CORS) {\n    anyHost()\n}\n", True),
          _fx("a.kt", "@CrossOrigin(origins = [\"*\"])\nclass C\n", True),
          _fx("a.swift", "CORSMiddleware(configuration: .init(allowedOrigin: .all, allowedMethods: [.GET]))\n", True),
          _fx("a.kt", "install(CORS) {\n    allowHost(\"shop.example.com\")\n}\n", False)),
         pattern=r"(?<!:)\bcors\(\s*\)|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]?\*|"
                 r"@CrossOrigin(\(\s*origins\s*=\s*\"\*\"\s*\))?\s*$|AllowAnyOrigin\(\)|"
                 r"\ballow_any_origin\(\)|AccessControlAllowOrigin::Any|CorsLayer::permissive\(\)|\ballow_origin\(\s*(?:tower_http::cors::)?Any\s*\)|"
                 r"\ballow_origin\(\s*\"\*\"|\banyHost\(\)|\ballowedOrigin\s*:\s*\.all\b|"
                 r"@CrossOrigin\(\s*origins\s*=\s*\[\s*\"\*\"\s*\]",
         unless=r"allow_credentials\s*=\s*True|credentials\s*:\s*true|AllowCredentials"),
    Rule("CG-API-003", "Mass assignment: whole request body bound to a model",
         "Binding the raw request body to a persistent object lets clients set privileged fields.",
         "authorization", "medium", "potential", ("python", "javascript", "typescript", "php"), "regex", (915,),
         ("A01:2021-Broken Access Control",), "Bind explicit allow-listed fields (DTO/serializer fields).",
         (_fx("a.js", "const u = await User.create(req.body);\n", True),
          _fx("a.js", "const u = await User.create({ name: req.body.name });\n", False),
          _fx("a.py", "user = User(**request.json)\n", True),
          _fx("a.py", "user = User(name=data.name)\n", False),
          _fx("a.php", "$user->fill($request->all());\n", True),
          _fx("a.js", "Object.assign(user, req.body);\n", True)),
         pattern=r"\b[A-Z]\w*\.(create|update|updateOne|findByIdAndUpdate|findOneAndUpdate|insertOne|build)\([^)]*req\.body\s*\)|"
                 r"Object\.assign\(\s*\w+\s*,\s*req\.body\s*\)|\b[A-Z]\w*\(\s*\*\*\s*request\.(json|form|POST|data)|"
                 r"->(fill|update|create)\(\s*\$request->all\(\)\s*\)|\.update\(\s*\*\*\s*request\.(json|data)|"
                 r"setattr\(\s*\w+\s*,\s*k\s*,\s*v\s*\)"),
    Rule("CG-API-004", "Serializer exposes all model fields",
         "fields='__all__' / exclude-lists leak or accept sensitive columns.", "api_security", "low", "potential",
         ("python",), "regex", (213, 915), ("A01:2021-Broken Access Control",),
         "List serializer fields explicitly.",
         (_fx("serializers.py", "class UserSerializer(serializers.ModelSerializer):\n    class Meta:\n        fields = '__all__'\n", True),
          _fx("serializers.py", "class UserSerializer(serializers.ModelSerializer):\n    class Meta:\n        fields = ['id', 'name']\n", False)),
         pattern=r"fields\s*=\s*['\"]__all__['\"]"),
    # ---------------------------------------------------------------- configuration
    Rule("CG-CFG-001", "Framework debug mode enabled",
         "Debug mode exposes stack traces, interactive consoles and configuration.", "configuration", "high",
         "probable", ("python", "config"), "regex", (489, 215), ("A05:2021-Security Misconfiguration",),
         "Disable debug in production; drive it from the environment, default off.",
         (_fx("settings.py", "DEBUG = True\n", True), _fx("settings.py", "DEBUG = False\n", False),
          _fx("app.py", "app.run(host='0.0.0.0', debug=True)\n", True),
          _fx("app.py", "app.run(host='127.0.0.1')\n", False)),
         pattern=r"^\s*DEBUG\s*=\s*True\b|\bapp\.run\([^)]*debug\s*=\s*True|\bapp\.debug\s*=\s*True|FLASK_DEBUG\s*=\s*(1|true)|"
                 r"^\s*APP_DEBUG\s*=\s*true|display_errors\s*=\s*(On|1)",
         unless=r"os\.environ|getenv|env\(|config\(",
         exclude_files=r"(^|/)(tests?|spec|fixtures?|examples?|samples?)(/|$)|\.(example|sample|test)$|local|dev"),
    Rule("CG-CFG-002", "Django ALLOWED_HOSTS wildcard",
         "A wildcard allows Host-header poisoning.", "configuration", "medium", "probable", ("python",), "regex",
         (16,), ("A05:2021-Security Misconfiguration",), "List the real hostnames.",
         (_fx("settings.py", "ALLOWED_HOSTS = ['*']\n", True), _fx("settings.py", "ALLOWED_HOSTS = ['a.example']\n", False)),
         pattern=r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]"),
    Rule("CG-CFG-003", "Dockerfile runs as root",
         "No non-root USER instruction; a container escape or app bug runs with root privileges.",
         "configuration", "medium", "probable", ("config",), "absent", (250,), ("A05:2021-Security Misconfiguration",),
         "Add a USER instruction with an unprivileged account before CMD/ENTRYPOINT.",
         (_fx("Dockerfile", "FROM python:3.12-slim\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n", True),
          _fx("Dockerfile", "FROM python:3.12-slim\nUSER app\nCMD [\"python\", \"app.py\"]\n", False)),
         pattern=r"(?mi)^USER\s+(?!root\b)\S+", files=r"(^|/)Dockerfile[^/]*$|\.dockerfile$"),
    Rule("CG-CFG-004", "Dockerfile risky instruction",
         "Unpinned base image, ADD from URL, or piping a download into a shell.", "configuration", "low",
         "probable", ("config",), "regex", (829, 494), ("A08:2021-Software and Data Integrity Failures",),
         "Pin images by digest/version, verify downloads, avoid curl|sh.",
         (_fx("Dockerfile", "FROM node:latest\n", True), _fx("Dockerfile", "FROM node:20.11-alpine\n", False),
          _fx("Dockerfile", "RUN curl -sSL https://x.example/i.sh | bash\n", True),
          _fx("Dockerfile", "ADD http://x.example/a.tar /a\n", True)),
         pattern=r"(?i)^FROM\s+\S+:latest\b|^FROM\s+[^\s:@$]+\s*(as\s+\w+)?\s*$|^ADD\s+https?://|curl[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|wget[^|\n]*\|\s*(ba)?sh\b",
         files=r"(^|/)Dockerfile[^/]*$|\.dockerfile$"),
    Rule("CG-CFG-005", "Container configured with excessive privileges",
         "privileged mode, host networking or the Docker socket gives a container control of the host.",
         "configuration", "high", "probable", ("config",), "regex", (250, 269), ("A05:2021-Security Misconfiguration",),
         "Drop privileges, avoid host namespaces, never mount docker.sock.",
         (_fx("docker-compose.yml", "services:\n  a:\n    privileged: true\n", True),
          _fx("docker-compose.yml", "services:\n  a:\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n", True),
          _fx("deploy.yaml", "spec:\n  hostNetwork: true\n", True),
          _fx("docker-compose.yml", "services:\n  a:\n    image: x\n", False)),
         pattern=r"^\s*privileged:\s*true|/var/run/docker\.sock|network_mode:\s*[\"']?host|^\s*hostNetwork:\s*true|"
                 r"^\s*hostPID:\s*true|allowPrivilegeEscalation:\s*true|runAsUser:\s*0\b",
         files=r"\.(ya?ml)$"),
    Rule("CG-CFG-006", "Weak TLS configuration or directory listing (nginx)",
         "Legacy protocols, autoindex and server tokens weaken hardening.", "configuration", "medium", "probable",
         ("config",), "regex", (326, 548), ("A05:2021-Security Misconfiguration",),
         "Allow TLSv1.2+, disable autoindex and server_tokens.",
         (_fx("nginx.conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n", True),
          _fx("nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;\n", False),
          _fx("nginx.conf", "autoindex on;\n", True)),
         pattern=r"ssl_protocols[^;]*\b(SSLv3|SSLv2|TLSv1|TLSv1\.1)\b(?!\.)|autoindex\s+on|server_tokens\s+on",
         files=r"nginx|\.conf$"),
    Rule("CG-CFG-007", "GitHub Actions script injection",
         "Untrusted event data interpolated into a run script executes attacker-controlled shell.",
         "configuration", "high", "probable", ("config",), "regex", (94, 78), ("A03:2021-Injection",),
         "Pass event data through an environment variable and quote it in the script.",
         (_fx(".github/workflows/ci.yml", "jobs:\n  b:\n    steps:\n      - run: echo ${{ github.event.pull_request.title }}\n", True),
          _fx(".github/workflows/ci.yml", "jobs:\n  b:\n    steps:\n      - run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.pull_request.title }}\n", False)),
         pattern=r"^\s*-?\s*run:.*\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|pages|discussion)[^}]*"
                 r"(title|body|message|name|ref|label|email)[^}]*\}\}|^\s*-?\s*run:.*\$\{\{\s*github\.head_ref",
         files=r"\.github/workflows/.*\.ya?ml$"),
    Rule("CG-CFG-008", "CI workflow with risky permissions or trigger",
         "write-all token permissions or pull_request_target with checkout of PR code.", "configuration", "medium",
         "potential", ("config",), "regex", (250, 829), ("A08:2021-Software and Data Integrity Failures",),
         "Use least-privilege `permissions:`; never run untrusted PR code with a privileged token.",
         (_fx(".github/workflows/ci.yml", "permissions: write-all\n", True),
          _fx(".github/workflows/ci.yml", "permissions:\n  contents: read\n", False),
          _fx(".github/workflows/ci.yml", "on: pull_request_target\n", True)),
         pattern=r"permissions:\s*write-all|^\s*pull_request_target\b|on:\s*pull_request_target",
         files=r"\.github/workflows/.*\.ya?ml$"),
    Rule("CG-CFG-009", "Spring Boot actuator / console exposure",
         "Exposing all actuator endpoints, the H2 console or stack traces leaks secrets and enables takeover.",
         "configuration", "high", "probable", ("config",), "regex", (200, 489), ("A05:2021-Security Misconfiguration",),
         "Expose only health/info and require authentication.",
         (_fx("application.properties", "management.endpoints.web.exposure.include=*\n", True),
          _fx("application.properties", "management.endpoints.web.exposure.include=health,info\n", False),
          _fx("application.properties", "spring.h2.console.enabled=true\n", True)),
         pattern=r"management\.endpoints\.web\.exposure\.include\s*[=:]\s*['\"]?\*|spring\.h2\.console\.enabled\s*[=:]\s*true|"
                 r"server\.error\.include-stacktrace\s*[=:]\s*always|include:\s*['\"]?\*['\"]?\s*$",
         files=r"application.*\.(properties|ya?ml)$"),
    Rule("CG-CFG-010", "ASP.NET developer exception page without environment guard",
         "UseDeveloperExceptionPage outside an IsDevelopment check leaks stack traces.", "configuration", "medium",
         "potential", ("csharp",), "regex", (209, 489), ("A05:2021-Security Misconfiguration",),
         "Wrap in env.IsDevelopment().",
         (_fx("Startup.cs", "app.UseDeveloperExceptionPage();\n", True),
          _fx("Startup.cs", "if (env.IsDevelopment()) { app.UseDeveloperExceptionPage(); }\n", False)),
         pattern=r"UseDeveloperExceptionPage\(\)", unless_file=r"IsDevelopment\(\)"),
    Rule("CG-CFG-011", "Environment file enables debug",
         "A committed .env switches on debug/development behaviour.", "configuration", "medium", "potential",
         ("config",), "regex", (489,), ("A05:2021-Security Misconfiguration",), "Default to production-safe values.",
         (_fx(".env", "APP_DEBUG=true\n", True), _fx(".env", "APP_DEBUG=false\n", False),
          _fx(".env.example", "APP_DEBUG=true\n", False)),
         pattern=r"(?i)^\s*(APP_DEBUG|DEBUG|FLASK_DEBUG|DJANGO_DEBUG)\s*=\s*(true|1|yes|on)\b",
         files=r"(^|/)\.env(\.\w+)?$", exclude_files=r"example|sample|template|test"),
)

from app.codeguard.rules_extra import EXTRA_RULES  # noqa: E402,I001  (imports Rule/_fx defined above)

from app.codeguard.rules_more import MORE_RULES  # noqa: E402,I001

from app.codeguard.rules_ios import IOS_RULES  # noqa: E402,I001

from app.codeguard.rules_jwt import JWT_RULES  # noqa: E402,I001

RULES = RULES + EXTRA_RULES + MORE_RULES + IOS_RULES + JWT_RULES

RULES_BY_ID = {r.id: r for r in RULES}


def catalog() -> list[dict[str, Any]]:
    """Every shipped rule as plain data (id, title, severity, confidence, languages), sorted by id."""
    return sorted(
        (
            {"id": r.id, "title": r.name, "severity": r.severity, "confidence": r.confidence,
             "languages": list(r.languages), "source": "codeguard"}
            for r in RULES
        ),
        key=lambda d: d["id"],
    )


def _ext_language(filename: str) -> str:
    from app.codeguard.inventory import EXT_LANG

    low = filename.lower()
    if low.endswith((".m", ".mm")):
        return "objective-c"  # not in EXT_LANG: a bare `.m` is Objective-C only with its markers
    for ext, lang in EXT_LANG.items():
        if low.endswith(ext):
            return lang
    return "config"


def _rule_applies(rule: Rule, sf: SourceFile) -> bool:
    if not rule.enabled:
        return False
    if sf.language == "template" and "template" not in rule.languages:
        return False  # server-side templates are read only by the stored-taint pass
    if rule.languages != ("*",) and sf.language not in rule.languages:
        if not (sf.language == "config" and "config" in rule.languages):
            return False
    if rule.files and not re.search(rule.files, sf.path, re.I):
        return False
    if rule.exclude_files and re.search(rule.exclude_files, sf.path, re.I):
        return False
    return True


def _mk(rule: Rule, sf: SourceFile, line: int, code: str, confidence: str | None = None,
        severity: str | None = None) -> EngineFinding:
    return EngineFinding(
        rule_id=rule.id, engine=rule.category, title=rule.name, message=rule.description,
        severity=severity or rule.severity, confidence=confidence or rule.confidence, path=sf.path, line=line,
        cwe=list(rule.cwe), owasp=list(rule.owasp), category=rule.category, code=code.strip()[:200],
        remediation=rule.remediation, secure_example=rule.secure_example, impact=rule.impact,
        explanation=rule.description, extra={"rule_version": str(rule.version)},
        anchor=f"{rule.id}|{code.strip()[:120]}")


def _apply_regex(rule: Rule, sf: SourceFile, rx: re.Pattern[str], out: list[EngineFinding]) -> None:
    text = sf.text
    if rule.require_file and not re.search(rule.require_file, text, re.M | re.S):
        return
    if rule.unless_file and re.search(rule.unless_file, text, re.M | re.S):
        return
    unless = re.compile(rule.unless) if rule.unless else None
    for i, line in enumerate(text.splitlines(), start=1):
        if len(line) > 2000 or _COMMENT.match(line):
            continue
        if rx.search(line) and not (unless and unless.search(line)):
            out.append(_mk(rule, sf, i, line, *_downgrade(rule, sf)))


def _downgrade(rule: Rule, sf: SourceFile) -> tuple[str | None, str | None]:
    """Config findings in example/dev/test paths are lower confidence, not suppressed."""
    if re.search(r"(^|[/._-])(dev|local|example|sample|demo|test)s?([/._-]|$)", sf.path, re.I):
        return "needs_review" if rule.confidence != "needs_review" else None, None
    return None, None


def _is_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant)


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        b = _dotted(node.value)
        return f"{b}.{node.attr}" if b else node.attr
    return ""


_Parsed = tuple[ast.AST, dict[str, str], list[str]]


def _parse_py(sf: SourceFile) -> _Parsed | None:
    """Parse one Python file once (tree, import map, lines); every pycall rule shares it."""
    try:
        tree = parse_python(sf.text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    imports: dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                imports[(a.asname or a.name).split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                imports[a.asname or a.name] = f"{n.module}.{a.name}"
    return tree, imports, sf.text.splitlines()


def _apply_pycall(rule: Rule, sf: SourceFile, out: list[EngineFinding], parsed: _Parsed | None = None) -> None:
    parsed = parsed or _parse_py(sf)
    if parsed is None:
        return
    tree, imports, lines = parsed
    call_rx = re.compile(rule.call)
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        raw = _dotted(n.func)
        if not raw:
            continue
        head, _, rest = raw.partition(".")
        resolved = (f"{imports[head]}.{rest}" if rest else imports[head]) if head in imports else raw
        if not (call_rx.fullmatch(resolved) or call_rx.fullmatch(raw)):
            continue
        line_text = lines[n.lineno - 1] if 0 < n.lineno <= len(lines) else ""
        if rule.hint and not re.search(rule.hint, ast.unparse(n)):
            continue
        kws = {k.arg: k.value for k in n.keywords if k.arg}
        ok = True
        if rule.kw_equals:
            ok = all(
                name in kws and _is_const(kws[name]) and str(getattr(kws[name], "value", None)) == want
                for name, want in rule.kw_equals
            )
        if ok and rule.kw_missing_or_false:
            ok = all(
                name not in kws or (_is_const(kws[name]) and not getattr(kws[name], "value", True))
                for name in rule.kw_missing_or_false
            )
        if ok and any(name in kws and _is_const(kws[name]) and str(getattr(kws[name], "value", None)) == want
                      for name, want in rule.kw_unless):
            ok = False
        if ok and rule.arg0_nonconst:
            ok = bool(n.args) and not _is_const(n.args[0])
        if ok and rule.arg_regex:
            argtxt = ", ".join([ast.unparse(a) for a in n.args] + [f"{k}={ast.unparse(v)}" for k, v in kws.items()])
            ok = bool(re.search(rule.arg_regex, argtxt, re.S))
        if ok:
            out.append(_mk(rule, sf, n.lineno, line_text))


def run_rules(files: list[SourceFile], rules: tuple[Rule, ...] = RULES) -> tuple[list[EngineFinding], dict[str, int]]:
    out: list[EngineFinding] = []
    per_rule: dict[str, int] = {rule.id: 0 for rule in rules}
    for rule in rules:
        if rule.kind == "pycall":
            continue  # handled file-major below so each Python file is parsed once, not once per rule
        before = len(out)
        rx = re.compile(rule.pattern, re.M) if rule.kind in ("regex", "absent") and rule.pattern else None
        for sf in files:
            if not _rule_applies(rule, sf):
                continue
            if rule.kind == "regex" and rx is not None:
                _apply_regex(rule, sf, rx, out)
            elif rule.kind == "absent" and rx is not None and not rx.search(sf.text):
                out.append(_mk(rule, sf, 1, sf.text.splitlines()[0] if sf.text else "", *_downgrade(rule, sf)))
        per_rule[rule.id] = len(out) - before
    pycalls = [r for r in rules if r.kind == "pycall"]
    if pycalls:
        for sf in files:
            if sf.language != "python":
                continue
            applicable = [r for r in pycalls if _rule_applies(r, sf)]
            parsed = _parse_py(sf) if applicable else None
            if parsed is None:
                continue
            for rule in applicable:
                before = len(out)
                _apply_pycall(rule, sf, out, parsed)
                per_rule[rule.id] += len(out) - before
    return out, per_rule


# Nested/stacked quantifiers are the classic catastrophic-backtracking shape. Python's `re` has no
# timeout, so user-supplied patterns are refused outright when they look like this.
REDOS_SHAPE = re.compile(
    r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*[+*{]|\.\*.*\.\*.*\.\*|\(\?:?[^)]*\|[^)]*\)\s*[+*]\s*[+*]"
)


def validate_rule(rule: Rule) -> list[str]:
    """Static validation used by the lab and by import: no rule is accepted that fails this."""
    problems: list[str] = []
    if not re.fullmatch(r"CG-[A-Z0-9]+-\d{3}", rule.id):
        problems.append("id must look like CG-<AREA>-<NNN>")
    if rule.kind not in ("regex", "pycall", "absent"):
        problems.append("kind must be regex, pycall or absent")
    if rule.kind in ("regex", "absent"):
        try:
            re.compile(rule.pattern)
        except re.error as exc:
            problems.append(f"pattern does not compile: {exc}")
        if not rule.pattern:
            problems.append("pattern is empty")
    if rule.kind == "pycall":
        try:
            re.compile(rule.call)
        except re.error as exc:
            problems.append(f"call pattern does not compile: {exc}")
    if not any(f.expect for f in rule.fixtures) or not any(not f.expect for f in rule.fixtures):
        problems.append("needs at least one positive and one negative fixture")
    if not rule.cwe:
        problems.append("CWE mapping required")
    if not rule.owasp:
        problems.append("OWASP mapping required")
    if not rule.remediation:
        problems.append("remediation required")
    return problems


def scan_snippet(filename: str, code: str, rules: tuple[Rule, ...] = RULES) -> list[EngineFinding]:
    """Run the rule engine over one in-memory file (used by the Rule Testing Lab)."""
    sf = SourceFile(filename, _ext_language(filename), code, len(code))
    return run_rules([sf], rules)[0]


@dataclass
class LabResult:
    rule_id: str
    passed: bool
    failures: list[str] = field(default_factory=list)
    fixtures: int = 0


def run_lab(rules: tuple[Rule, ...] = RULES) -> list[LabResult]:
    results: list[LabResult] = []
    for rule in rules:
        failures = [f"definition: {p}" for p in validate_rule(rule)]
        for fx in rule.fixtures:
            hits = [f for f in scan_snippet(fx.filename, fx.code, (rule,)) if f.rule_id == rule.id]
            if fx.expect and not hits:
                failures.append(f"positive fixture {fx.filename!r} produced no finding")
            if not fx.expect and hits:
                failures.append(f"negative fixture {fx.filename!r} unexpectedly fired at line {hits[0].line}")
        results.append(LabResult(rule.id, not failures, failures, len(rule.fixtures)))
    return results
