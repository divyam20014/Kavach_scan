"""Rule identity for the repository scan's secret scanner.

The detection rules live in `app/secretscan/rules.toml`, shared with CodeGuard and git history.
The repository scan keeps the rule ids it has always reported; `REPORTED_AS` maps the shared rule
ids that had an older name here. Every other rule is reported under its shared id.
"""

from __future__ import annotations

CATALOG_VERSION = "2.0.0"

REPORTED_AS: dict[str, str] = {
    "github-pat": "github-token",
    "slack-webhook-url": "slack-webhook",
    "stripe-live-key": "stripe-key",
    "npm-access-token": "npm-token",
    "private-key": "pem-private-key",
    "private-key-block": "pem-private-key",
    "generic-password": "generic-secret-assignment",
    "generic-password-unquoted": "generic-secret-assignment",
    "generic-signing-secret": "generic-secret-assignment",
    "generic-api-key": "generic-secret-assignment",
}
