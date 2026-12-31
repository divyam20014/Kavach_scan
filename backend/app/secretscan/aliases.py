"""Names a rule is reported under, so ignore files can use the names users actually see."""

from __future__ import annotations

#: shared rule id -> the id the repository scan has always reported
REPORTED_AS: dict[str, str] = {
    "github-pat": "github-token",
    "slack-webhook-url": "slack-webhook",
    "stripe-live-key": "stripe-key",
    "stripe-publishable-key": "stripe-key",
    "npm-access-token": "npm-token",
    "private-key": "pem-private-key",
    "private-key-block": "pem-private-key",
    "generic-password": "generic-secret-assignment",
    "generic-password-unquoted": "generic-secret-assignment",
    "generic-signing-secret": "generic-secret-assignment",
    "generic-api-key": "generic-secret-assignment",
}
