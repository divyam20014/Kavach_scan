"""Secret-pattern rule catalog for the custom secret scanner (replaces Gitleaks).

Each rule is a compiled regex plus a short pre-filter keyword (a plain substring checked
before the regex is tried, for speed on large repositories). Patterns mirror common
provider token formats -- the same class of signatures this repo's own pre-commit secret
scan (`scripts/check-secrets.sh`) and Gitleaks' own default ruleset already encode, ported
to Python rather than invented from scratch.

A match only means "this text is shaped like a credential"; it is never proof the
credential is live, checked in, or still valid -- the same conservative posture the
adapter this replaces always took (`Severity.HIGH` / `Confidence.POTENTIAL`, never
`CONFIRMED`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CATALOG_VERSION = "1.0.0"


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    description: str
    pattern: re.Pattern[str]
    #: a lowercase substring that must be present in the line before the regex is even
    #: tried; None means always try (reserved for rules with no reliable keyword).
    keyword: str | None


RULES: tuple[SecretRule, ...] = (
    SecretRule(
        "aws-access-key-id",
        "AWS access key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "akia",
    ),
    SecretRule(
        "aws-secret-access-key",
        "Potential AWS secret access key assignment",
        re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"),
        "aws_secret_access_key",
    ),
    SecretRule(
        "github-token",
        "GitHub personal/OAuth/app/refresh token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
        "gh",
    ),
    SecretRule(
        "github-fine-grained-pat",
        "GitHub fine-grained personal access token",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
        "github_pat_",
    ),
    SecretRule(
        "gitlab-pat",
        "GitLab personal access token",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
        "glpat-",
    ),
    SecretRule(
        "slack-token",
        "Slack token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "xox",
    ),
    SecretRule(
        "slack-webhook",
        "Slack incoming webhook URL",
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/+]{20,}"),
        "hooks.slack.com",
    ),
    SecretRule(
        "google-api-key",
        "Google API key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
        "aiza",
    ),
    SecretRule(
        "stripe-key",
        "Stripe live secret or publishable key",
        re.compile(r"\b[sp]k_live_[A-Za-z0-9]{10,}\b"),
        "k_live_",
    ),
    SecretRule(
        "stripe-restricted-key",
        "Stripe restricted key",
        re.compile(r"\brk_live_[A-Za-z0-9]{10,}\b"),
        "rk_live_",
    ),
    SecretRule(
        "npm-token",
        "npm access token",
        re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
        "npm_",
    ),
    SecretRule(
        "pem-private-key",
        "PEM-format private key block",
        re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----"),
        "private key",
    ),
    SecretRule(
        "jwt",
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "eyj",
    ),
    SecretRule(
        "generic-secret-assignment",
        "Generic secret-like assignment",
        re.compile(
            r"(?i)\b(secret|password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token)"
            r"\b\s*[=:]\s*['\"]([A-Za-z0-9+/_\-]{16,64})['\"]"
        ),
        None,
    ),
)

#: rule ids whose match needs an extra placeholder/entropy check before being reported --
#: the provider-specific formats above are precise enough on their own.
_ENTROPY_CHECKED_RULES = frozenset({"generic-secret-assignment"})

_PLACEHOLDER_RE = re.compile(
    r"^(changeme|change_me|change-me|xxx+|dummy|example|sample|test|placeholder|"
    r"password|secret|redacted|todo|fixme|your[-_].*|\$\{.*\}|\{\{.*\}\}|<.*>)$",
    re.IGNORECASE,
)


def is_placeholder_value(value: str) -> bool:
    """True when a generic-assignment match is almost certainly not a real secret."""
    if _PLACEHOLDER_RE.match(value):
        return True
    if len(set(value.lower())) <= 2:  # "aaaaaaaa", "xxxxxxxx", ...
        return True
    return False


def needs_entropy_check(rule_id: str) -> bool:
    return rule_id in _ENTROPY_CHECKED_RULES
