"""JWT and token-validation rules beyond the `none` algorithm (CG-JWT-001 lives in jwtcheck.py).

Same contract as ``rules.py``: data only, a positive and a negative fixture for every rule, run through the real engine by
the rule lab. CG-AUTH-001 (verification switched off) and CG-AUTH-002 (expiry, audience or issuer checks switched off)
already cover the library flags; these rules cover tokens that are decoded and trusted without being verified, algorithm
families that can be confused, signing secrets that are guessable, and keys that the token itself selects."""

from __future__ import annotations

from app.codeguard.rules import Rule, _fx

_A02 = ("A02:2021-Cryptographic Failures",)
_A07 = ("A07:2021-Identification and Authentication Failures",)
_SERVER = ("javascript", "typescript", "python", "java", "kotlin", "csharp", "go", "php", "ruby", "scala")
_WEAK = (r"(?i:secret|password|passwd|changeme|change[-_ ]?me|jwt[-_ ]?secret|supersecret|super[-_ ]?secret|mysecret|my[-_ ]?secret(?:[-_ ]?key)?|"
         r"default|test(?:ing)?|key|123456|admin|token|jwt|abc123|qwerty|letmein|keyboard cat|your[-_ ]?(?:256[-_ ]?bit[-_ ])?secret(?:[-_ ]?key)?|"
         r"shhhhh|s3cr3t|secretkey|signingkey|private|hmac[-_ ]?secret)")

JWT_RULES: tuple[Rule, ...] = (
    Rule("CG-JWT-002", "Token decoded and trusted without verifying its signature",
         "decode() reads the claims of a token without checking who signed it, so anything built from them (the user id, the "
         "role) can be forged by anyone who can send a request.",
         "authentication", "high", "needs_review", tuple(lang for lang in _SERVER if lang != "python"), "regex", (347, 345), _A07,
         "Verify the signature and the expected algorithm first (jwt.verify, jwtVerify, ParseWithClaims, ValidateToken); use "
         "decode only to read a header before verifying.",
         (_fx("a.js", "const claims = jwt.decode(req.headers.authorization.split(' ')[1]);\n", True),
          _fx("a.go", "tok, _, err := new(jwt.Parser).ParseUnverified(raw, claims)\n", True),
          _fx("A.cs", "var jwt = new JwtSecurityTokenHandler().ReadJwtToken(raw);\n", True),
          _fx("A.java", "DecodedJWT d = JWT.decode(token);\n", True),
          _fx("A.java", "Jwts.parser().setSigningKey(key).parseClaimsJwt(token);\n", True),
          _fx("a.rb", "payload, header = JWT.decode(token, nil, false)\n", True),
          _fx("b.js", "jwt.verify(token, key);\nconst claims = jwt.decode(token);\n", False),
          _fx("A.cs", "handler.ValidateToken(raw, parameters, out var t);\nvar jwt = handler.ReadJwtToken(raw);\n", False)),
         pattern=r"\b(?:jwt|jsonwebtoken|jose|jws)\.decode\s*\(|\bParseUnverified\s*\(|\bReadJwtToken\s*\(|\bJWT\.decode\s*\(|"
                 r"\.parse(?:ClaimsJwt|PlaintextJwt|UnsecuredJwt)\s*\(|\bJWT\.decode\s*\([^)]*,\s*(?:nil|false)\s*,\s*false|"
                 r"\bJWT::jsonDecode\s*\(",
         unless_file=r"\.verify\s*\(|jwtVerify|\bverifyAsync|ValidateToken|\bParseWithClaims|\bjwt\.Parse\s*\(|decoder\.verify|"
                     r"\bJWT\.require|JWTVerifier|\.verifyWith\(|JWT::decode\s*\(",
         exclude_files=r"(^|/)(tests?|spec|__tests__|fixtures?|frontend|client|public|web|browser|static)(/|$)|\.(test|spec)\.\w+$|\.component\.\w+$"),
    Rule("CG-JWT-011", "Python token claims read without verification",
         "get_unverified_claims (python-jose) returns the payload of a token whose signature was never checked; PyJWT's decode "
         "verifies by default, so this is the explicit way to skip it.",
         "authentication", "high", "needs_review", ("python",), "regex", (347, 345), _A07,
         "Use jwt.decode with a key and algorithms=[...] so the signature is checked before any claim is used.",
         (_fx("a.py", "claims = jwt.get_unverified_claims(token)\n", True),
          _fx("a.py", "claims = jwt.decode(token, key, algorithms=['HS256'])\n", False)),
         pattern=r"\bget_unverified_claims\s*\(|\bjwt\.decode\s*\([^)]*\bverify\s*=\s*False"),
    Rule("CG-JWT-004", "Verification accepts both symmetric and asymmetric algorithms",
         "A verifier that allows HS256 together with RS256/ES256 can be handed a token signed with the HMAC algorithm using the "
         "public key as the secret; the public key is not secret, so the attacker signs whatever they like (algorithm confusion).",
         "authentication", "high", "probable", _SERVER, "regex", (327, 347), _A02,
         "Allow exactly one algorithm family per key: algorithms: ['RS256'] with the RSA public key, or ['HS256'] with a "
         "secret, never both.",
         (_fx("a.js", "jwt.verify(token, key, { algorithms: ['HS256', 'RS256'] });\n", True),
          _fx("a.py", "jwt.decode(token, key, algorithms=['RS256', 'HS256'])\n", True),
          _fx("a.js", "jwt.verify(token, key, { algorithms: ['RS256', 'RS384'] });\n", False),
          _fx("a.py", "jwt.decode(token, key, algorithms=['HS256'])\n", False)),
         pattern=r"""(?:algorithms?|allowedAlgorithms|validAlgorithms|ValidAlgorithms)\s*[:=]\s*[\[\(\{]?\s*(?:[^\]\)\}\n]*['"]HS\d{3}['"][^\]\)\}\n]*['"](?:RS|ES|PS)\d{3}['"]|"""
                 r"""[^\]\)\}\n]*['"](?:RS|ES|PS)\d{3}['"][^\]\)\}\n]*['"]HS\d{3}['"])"""),
    Rule("CG-JWT-005", "Token signed with a guessable secret",
         "A JWT signing secret that is a common word or only a few characters can be recovered offline from any token with a "
         "dictionary attack, after which the attacker can mint tokens for any user.",
         "cryptography", "high", "probable", _SERVER, "regex", (521, 798), _A02,
         "Use a random secret of at least 32 bytes from a secret store or the environment (HS256 needs 256 bits), or an asymmetric key pair.",
         (_fx("a.js", "const t = jwt.sign(payload, 'secret', { expiresIn: '1h' });\n", True),
          _fx("a.py", "token = jwt.encode(payload, 'changeme', algorithm='HS256')\n", True),
          _fx("A.java", "Algorithm alg = Algorithm.HMAC256(\"secret\");\n", True),
          _fx("A.kt", "val alg = Algorithm.HMAC256(\"test\")\n", True),
          _fx("a.js", "const t = jwt.sign(payload, process.env.JWT_SECRET);\n", False),
          _fx("a.py", "token = jwt.encode(payload, key, algorithm='RS256')\n", False)),
         pattern=r"""(?:\b(?:jwt|jsonwebtoken|jws|jose)\.(?:sign|verify|encode|decode)|\bAlgorithm\.HMAC(?:256|384|512)|\.hs(?:256|384|512)|\bHMAC(?:256|384|512))"""
                 rf"""\s*\([^\n]*?['"]{_WEAK}['"]""",
         unless=r"process\.env|os\.environ|getenv|System\.getenv|@Value"),
    Rule("CG-JWT-006", "JWT signing secret in configuration is guessable",
         "A short or well-known value for the JWT secret in a committed configuration file is the secret every deployment of "
         "this project shares.",
         "cryptography", "high", "probable", ("config",), "regex", (521, 798), _A02,
         "Read the secret from the environment or a secret store, generate a different random value (32+ bytes) per environment, "
         "and rotate the one in the repository.",
         (_fx("application.properties", "jwt.secret=secret\n", True),
          _fx(".env", "JWT_SECRET=password\n", True),
          _fx("application.properties", "jwt.secret=${JWT_SECRET}\n", False),
          _fx(".env", "JWT_SECRET=9f2c1b7a4e8d3f60a5b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d\n", False)),
         pattern=r"""(?im)^\s*(?:export\s+)?(?:[\w.-]*jwt[\w.-]*(?:secret|key|signing)[\w.-]*|jwt[_.-]?secret)\s*[:=]\s*['"]?"""
                 rf"""(?:{_WEAK}|[^'"\s#$\{{]{{1,15}})['"]?\s*(?:#.*)?$"""),
    Rule("CG-JWT-009", "JWT signing secret in a nested YAML block is guessable",
         "Same as CG-JWT-006 for the nested form (`jwt:` then `secret:` on the next line).",
         "cryptography", "high", "probable", ("config",), "regex", (521, 798), _A02,
         "Read the secret from the environment or a secret store and rotate the one in the repository.",
         (_fx("application.yml", "jwt:\n  secret: changeme\n  expiration: 3600\n", True),
          _fx("application.yml", "jwt:\n  secret: ${JWT_SECRET}\n", False),
          _fx("application.yml", "db:\n  secret: changeme\n", False)),
         pattern=r"""(?im)^\s+(?:secret|signing[-_]?key|secret[-_]?key|key)\s*:\s*['"]?"""
                 rf"""(?:{_WEAK}|[^'"\s#$\{{]{{1,15}})['"]?\s*(?:#.*)?$""",
         require_file=r"(?m)^\s*(?:[\w-]+\.)?jwt\s*:", files=r"\.ya?ml$"),
    Rule("CG-JWT-010", "Signing secret falls back to a literal when the environment variable is missing",
         "`process.env.JWT_SECRET || 'literal'` (and the same idiom in other languages) looks safe in production, but any "
         "deployment that forgets the variable silently signs with the public literal, and everyone who has read the source "
         "can forge tokens.",
         "cryptography", "high", "probable", _SERVER, "regex", (798, 1188), _A02,
         "Fail at start-up when the secret is missing instead of falling back to a default.",
         (_fx("a.ts", "private readonly jwtSecret = process.env.JWT_SECRET || 'super-secret-key-123';\n", True),
          _fx("a.py", "SECRET = os.environ.get('JWT_SECRET', 'dev-secret')\n", True),
          _fx("A.java", "@Value(\"${jwt.secret:devsecret}\") private String secret;\n", True),
          _fx("a.ts", "private readonly jwtSecret = process.env.JWT_SECRET;\n", False),
          _fx("a.py", "SECRET = os.environ['JWT_SECRET']\n", False),
          _fx("a.ts", "const port = process.env.PORT || '3000';\n", False)),
         pattern=r"""(?i)(?:jwt|token|signing|session|auth)\w*secret\w*\s*(?:\|\||\?\?)\s*['"][^'"\n]+['"]|"""
                 r"""process\.env\.\w*(?:jwt|signing|token)\w*secret\w*\s*(?:\|\||\?\?)\s*['"][^'"\n]+['"]|"""
                 r"""(?:getenv|environ\.get|os\.Getenv)\(\s*['"]\w*(?:jwt|signing|token)\w*secret\w*['"]\s*,\s*['"][^'"\n]+['"]|"""
                 r"""@Value\(\s*"\$\{[\w.-]*(?:jwt|signing|token)[\w.-]*secret[\w.-]*:[^}"\n]+\}\""""),
    Rule("CG-JWT-007", "Verification key is chosen by the token itself",
         "A token header field that points at a key (jku, x5u, jwk, x5c) lets the sender supply the key the signature is checked "
         "with: they sign with their own key and point the header at it.",
         "authentication", "high", "needs_review", _SERVER, "regex", (347, 345, 918), _A07,
         "Ignore these header fields; look the key up by kid in a fixed, server-side key set and pin the algorithm.",
         (_fx("a.ts", "const jwks = await this.httpClient.loadJSON(header.jku);\n", True),
          _fx("a.js", "const crt = await fetch(decoded.header['x5u']);\n", True),
          _fx("A.java", "String url = header.get(\"jku\").toString();\n", True),
          _fx("A.java", "RSAKey k = RSAKey.parse(header.getJSONObject(JWTUtils.JSON_WEB_KEY_HEADER).toString());\n", True),
          _fx("A.java", "String alg = header.getString(JWTUtils.JWT_ALGORITHM_KEY_HEADER);\n", False),
          _fx("a.ts", "const key = keys[header.kid];\n", False)),
         pattern=r"""\b(?:header|hdr|jwtHeader|protectedHeader|decodedHeader|decoded\.header|jwt\.header|token\.header)\s*(?:\.|\[\s*['"])\s*(?:jku|x5u|jwk|x5c)\b|"""
                 r"""\b(?:header|hdr|jwtHeader|protectedHeader)\s*\.\s*(?:has|get\w*|opt\w*)\s*\(\s*(?:["'](?:jku|x5u|jwk|x5c)["']|[\w.]*(?:JSON_WEB_KEY|JWK|JKU|X5U|X5C)\w*)\s*\)"""),
    Rule("CG-JWT-008", "Go JWT parser does not pin the signing method",
         "A key function that returns the key without checking token.Method accepts whichever algorithm the token names; an RSA "
         "public key used as an HMAC secret then verifies forged tokens.",
         "authentication", "medium", "needs_review", ("go",), "regex", (347,), _A07,
         "Check the method in the key function (`if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok { return nil, err }`) or pass "
         "jwt.WithValidMethods([]string{\"RS256\"}).",
         (_fx("a.go", "tok, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return key, nil })\n", True),
          _fx("a.go", "tok, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {\n  if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok { return nil, errBad }\n  return key, nil\n})\n", False)),
         pattern=r"\bjwt\.Parse(?:WithClaims)?\s*\(", unless_file=r"\.Method\b|WithValidMethods|SigningMethod"),
)
