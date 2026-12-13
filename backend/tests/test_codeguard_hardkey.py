"""Hard-coded cryptographic keys handed to cipher and MAC constructors."""

from __future__ import annotations

import pytest

from app.codeguard import hardkey
from app.codeguard.model import SourceFile

POSITIVE = [
    ("java", "A.java", 'SecretKeySpec k = new SecretKeySpec("0123456789abcdef".getBytes(), "AES");\n'),
    ("javascript", "a.js", "const c = crypto.createCipheriv('aes-256-cbc', 'thirty-two-byte-long-secret-key!!', iv);\n"),
    ("python", "a.py", 'c = AES.new(b"sixteen byte key", AES.MODE_GCM)\n'),
    ("go", "a.go", 'block, _ := aes.NewCipher([]byte("0123456789abcdef"))\n'),
    ("rust", "a.rs", 'let mac = Hmac::<Sha256>::new_from_slice(b"my secret key").unwrap();\n'),
    ("rust", "b.rs", "use aes::Aes128;\nfn main() {\n  let key = GenericArray::from([0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]);\n  let cipher = Aes128::new(&key);\n}\n"),
]
NEGATIVE = [
    ("java", "A.java", 'SecretKeySpec k = new SecretKeySpec(System.getenv("APP_KEY").getBytes(), "AES");\n'),
    ("javascript", "a.js", "const c = crypto.createCipheriv('aes-256-cbc', process.env.KEY, iv);\n"),
    ("python", "a.py", "c = AES.new(key, AES.MODE_GCM)\n"),
    ("rust", "a.rs", 'let key = std::env::var("APP_KEY").unwrap();\nlet cipher = Aes128::new(key.as_bytes().into());\n'),
    ("rust", "b.rs", "// let mac = Hmac::<Sha256>::new_from_slice(b\"my secret key\");\n"),
]


@pytest.mark.parametrize(("lang", "name", "code"), POSITIVE, ids=[f"{n}:{i}" for i, (_, n, _) in enumerate(POSITIVE)])
def test_literal_key_is_reported(lang: str, name: str, code: str) -> None:
    assert hardkey.analyze([SourceFile(name, lang, code, len(code))])


@pytest.mark.parametrize(("lang", "name", "code"), NEGATIVE, ids=[f"{n}:{i}" for i, (_, n, _) in enumerate(NEGATIVE)])
def test_key_from_the_environment_is_quiet(lang: str, name: str, code: str) -> None:
    assert hardkey.analyze([SourceFile(name, lang, code, len(code))]) == []
