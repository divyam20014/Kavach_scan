"""Plain PATH-registered executable lookup, used by `RepoScanRunner` to find `git` for its
optional clone-from-URL feature. `app/services/integrations.py`'s own Settings-page
detection keeps its own, separately tested branch rather than being refactored to share this.
"""

from __future__ import annotations

from pathlib import Path

from app.integrations.process import find_executable


def find_tool(configured: str, names: list[str]) -> str:
    if configured:
        return configured if Path(configured).is_file() else ""
    return find_executable(names) or ""
