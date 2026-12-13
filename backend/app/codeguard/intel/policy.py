"""Configurable sensitive-data classification policy.

A policy maps *categories* to identifier patterns. Matching is done on identifier names (variables, fields,
parameters, dictionary keys, properties), never on secret values, so nothing sensitive is ever stored in a
finding. The default policy can be overridden per scan through the ``data_policy`` scan parameter:

    {"categories": {"password": {"enabled": false},
                    "loyalty_card": {"patterns": ["loyalty_?(card|no)"], "sensitivity": "medium", "label": "Loyalty card"}}}
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.rules import REDOS_SHAPE

SENSITIVITIES = ("critical", "high", "medium", "low")
MAX_CATEGORIES = 40
MAX_PATTERNS = 30
MAX_PATTERN_LEN = 200

# Identifiers carrying these tokens describe *about* a value (its hash, length, validity ...), not the value.
# A WebAuthn/passkey credential id is a public identifier, not a secret.
_PUBLIC_ID = re.compile(r"credential_?ids?")

NEUTRAL_TOKENS = frozenset({
    "hash", "hashed", "digest", "encrypted", "encrypt", "cipher", "masked", "mask", "redacted", "length", "len", "count",
    "valid", "validator", "validate", "validation", "policy", "regex", "pattern", "placeholder", "label", "hint", "expired",
    "expiry", "expires", "ttl", "type", "kind", "prefix", "suffix", "url", "uri", "path", "file", "field", "fields", "form",
    "input", "schema", "salt", "rounds", "min", "max", "required", "optional", "error", "errors", "message", "msg", "strength",
    "confirm_expected", "manager", "service", "helper", "util", "utils", "factory", "provider", "generator", "header", "name_",
    "is", "has", "can", "should", "enabled", "disabled", "flag", "status", "reset_url", "endpoint", "table", "column", "model",
})

_DEFAULTS: dict[str, dict[str, Any]] = {
    "password": {"label": "Password / credential", "sensitivity": "high",
                 "patterns": [r"pass(?:word|wd|phrase)", r"pwd", r"user_?secret", r"secret_?answer", r"credential"]},
    "auth_token": {"label": "Authentication token", "sensitivity": "high",
                   "patterns": [r"(?:access|refresh|id|auth|session|bearer|api|jwt|reset|csrf|login|oauth)_?token", r"^token$", r"jwt",
                                r"api_?key", r"session_?id", r"^otp$", r"one_?time_?(?:code|pass)", r"authorization"]},
    "payment_card": {"label": "Payment card data (PAN, CVV)", "sensitivity": "high",
                     "patterns": [r"card_?(?:number|no|num|nbr)", r"credit_?card", r"debit_?card", r"^pan$", r"cc_?(?:num|number)",
                                  r"cvv2?", r"cvc2?", r"card_?security", r"card_?expiry", r"cardholder"]},
    "identity": {"label": "Government / identity number", "sensitivity": "high",
                 "patterns": [r"aadhaar|aadhar", r"^ssn$", r"social_?security", r"passport(?:_?(?:no|number|num))?", r"national_?id",
                              r"tax_?id", r"pan_?(?:card|number|no)", r"driv(?:er|ing)_?licen[cs]e", r"voter_?id"]},
    "financial": {"label": "Financial account information", "sensitivity": "medium",
                  "patterns": [r"account_?(?:number|no|num)", r"bank_?account", r"iban", r"ifsc", r"routing_?(?:number|no)",
                               r"swift_?code", r"^salary$", r"^income$", r"net_?worth"]},
    "personal": {"label": "Personal information (PII)", "sensitivity": "low",
                 "patterns": [r"^e?mail(?:_?address)?$", r"phone(?:_?(?:number|no))?", r"mobile(?:_?(?:number|no))?", r"^dob$",
                              r"date_?of_?birth|birth_?date", r"(?:home|street|postal|billing|shipping)_?address", r"^address$",
                              r"first_?name|last_?name|full_?name|surname", r"^gender$", r"ip_?address"]},
    "private_key": {"label": "Private / signing key", "sensitivity": "critical",
                    "patterns": [r"private_?key", r"priv_?key", r"secret_?key", r"signing_?key", r"^pem$", r"client_?secret",
                                 r"encryption_?key"]},
}

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def normalize_identifier(name: str) -> str:
    n = _CAMEL.sub("_", name.lstrip("$@:_")).lower()
    return re.sub(r"[^a-z0-9]+", "_", n).strip("_")


@dataclass(frozen=True)
class Category:
    key: str
    label: str
    sensitivity: str
    patterns: tuple[re.Pattern[str], ...]
    source: str = "default"  # default | custom | modified


@dataclass
class Policy:
    categories: dict[str, Category] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    _memo: dict[str, Category | None] = field(default_factory=dict, repr=False, compare=False)
    _memo_for: tuple[str, ...] = field(default=(), repr=False, compare=False)

    def classify(self, identifier: str) -> Category | None:
        """Category for an identifier name, or None. Neutral companions (hash, length, ...) never classify.

        Results are remembered per identifier: a large repository asks about the same few thousand names millions of times."""
        keys = tuple(self.categories)
        if keys != self._memo_for:
            self._memo, self._memo_for = {}, keys
        if identifier in self._memo:
            return self._memo[identifier]
        result = self._classify(identifier)
        self._memo[identifier] = result
        return result

    def _classify(self, identifier: str) -> Category | None:
        norm = normalize_identifier(identifier)
        if not norm or len(norm) > 80:
            return None
        tokens = set(norm.split("_"))
        if tokens & NEUTRAL_TOKENS or _PUBLIC_ID.fullmatch(norm):
            return None
        for cat in self.categories.values():
            if any(p.search(norm) for p in cat.patterns):
                return cat
        return None

    def describe(self) -> list[dict[str, Any]]:
        return [{"key": c.key, "label": c.label, "sensitivity": c.sensitivity, "source": c.source,
                 "patterns": [p.pattern for p in c.patterns]} for c in self.categories.values()]


def _compile(patterns: list[str], where: str, errors: list[str]) -> tuple[re.Pattern[str], ...]:
    out: list[re.Pattern[str]] = []
    for p in patterns[:MAX_PATTERNS]:
        if not isinstance(p, str) or not p or len(p) > MAX_PATTERN_LEN:
            errors.append(f"{where}: pattern must be 1-{MAX_PATTERN_LEN} characters")
            continue
        if REDOS_SHAPE.search(p):
            errors.append(f"{where}: pattern {p[:40]!r} has a nested quantifier that risks catastrophic backtracking")
            continue
        try:
            rx = re.compile(p)
        except re.error as exc:
            errors.append(f"{where}: pattern {p[:40]!r} does not compile ({exc})")
            continue
        if rx.search(""):
            errors.append(f"{where}: pattern {p[:40]!r} matches the empty string")
            continue
        out.append(rx)
    return tuple(out)


def validate_policy(raw: Any) -> list[str]:
    """Problems with a user-supplied policy (empty list = valid). Used by scan-parameter validation."""
    errors: list[str] = []
    build_policy(raw, errors)
    return errors


def build_policy(raw: Any = None, errors: list[str] | None = None) -> Policy:
    errs = errors if errors is not None else []
    pol = Policy()
    for key, d in _DEFAULTS.items():
        pol.categories[key] = Category(key, d["label"], d["sensitivity"], _compile(d["patterns"], key, []))
    if raw in (None, {}):
        pol.errors = errs
        return pol
    if not isinstance(raw, dict) or set(raw) - {"categories"}:
        errs.append("data_policy must be an object with a 'categories' member")
        pol.errors = errs
        return pol
    cats = raw.get("categories", {})
    if not isinstance(cats, dict) or len(cats) > MAX_CATEGORIES:
        errs.append(f"data_policy.categories must be an object with at most {MAX_CATEGORIES} entries")
        pol.errors = errs
        return pol
    for key, spec in cats.items():
        if not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z0-9_]{1,30}", key) or not isinstance(spec, dict):
            errs.append(f"category key {str(key)[:30]!r} must be lowercase letters/digits/underscore and map to an object")
            continue
        unknown = set(spec) - {"enabled", "patterns", "sensitivity", "label", "replace_patterns"}
        if unknown:
            errs.append(f"{key}: unknown setting(s) {sorted(unknown)}")
            continue
        base = pol.categories.get(key)
        sens = spec.get("sensitivity", base.sensitivity if base else "medium")
        if sens not in SENSITIVITIES:
            errs.append(f"{key}: sensitivity must be one of {SENSITIVITIES}")
            continue
        if spec.get("enabled", True) is False:
            pol.categories.pop(key, None)
            continue
        pats = spec.get("patterns", [])
        if not isinstance(pats, list) or (not pats and base is None):
            errs.append(f"{key}: a new category needs a non-empty 'patterns' list")
            continue
        compiled = _compile([str(p) if not isinstance(p, str) else p for p in pats], key, errs)
        if pats and not compiled:
            continue
        merged = compiled if (base is None or spec.get("replace_patterns")) else (*base.patterns, *compiled)
        label = str(spec.get("label") or (base.label if base else key))[:60]
        pol.categories[key] = Category(key, label, sens, merged, "modified" if base else "custom")
    pol.errors = errs
    return pol
