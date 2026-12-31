"""Rule identity for the repository scan's secret scanner.

The detection rules live in `app/secretscan/rules.toml`, shared with CodeGuard and git history.
The repository scan keeps the rule ids it has always reported; `REPORTED_AS` maps the shared rule
ids that had an older name here. Every other rule is reported under its shared id.
"""

from __future__ import annotations

from app.secretscan.aliases import REPORTED_AS

CATALOG_VERSION = "2.0.0"

__all__ = ["CATALOG_VERSION", "REPORTED_AS"]

