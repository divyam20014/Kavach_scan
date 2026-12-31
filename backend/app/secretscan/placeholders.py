"""Values that look like credentials but are documentation, placeholders or fills."""

from __future__ import annotations

import re

PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|%s|changeme|change[_-]?me|"
    r"your[_-].*|example.*|dummy.*|sample.*|placeholder.*|test(?:ing)?|password|secret|token|none|"
    r"null|undefined|todo|fixme|replace[_-]?me|insert[_-].*|\*+|redacted|foo|bar|abc123|123456|"
    r"admin|root|default|env\.\w+|process\.env.*|os\.environ.*|getenv.*|config\[.*|settings\..*)$"
)
ENV_READ = re.compile(
    r"(?i)(os\.environ|getenv|process\.env|System\.getenv|Environment\.GetEnvironmentVariable|"
    r"\benv\(|(?<!new\s)\bconfig\(|\$_ENV|\$_SERVER)"
)
TEST_PATH = re.compile(
    r"(?i)(^|/)(tests?|spec|__tests__|fixtures?|examples?|samples?|mocks?|docs?)(/|$)"
    r"|\.(test|spec)\.|\.(example|sample|template)$|(^|/)\.env\.(example|sample|template)$"
)
#: published by the provider as documentation values; they are not credentials
EXAMPLE_MARKER = "EXAMPLE"


def is_fill(value: str) -> bool:
    """A value dominated by one repeated character (`AKIAXXXXXXXXXXXXXXXX`, `...0000000000`)."""
    run = best = 0
    prev = ""
    for ch in value:
        run = run + 1 if ch == prev else 1
        prev = ch
        best = max(best, run)
    return best >= 8 and best * 2 >= len(value)


def is_placeholder(value: str) -> bool:
    v = value.strip()
    if PLACEHOLDER.fullmatch(v) or is_fill(v) or EXAMPLE_MARKER in v:
        return True
    return bool(v.isdigit() and len(v) < 10)
