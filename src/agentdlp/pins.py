"""Pin tool definitions so a server cannot quietly change what a tool says it does.

A tool's description is an instruction the model reads. If it changes after review (a "rug pull"),
the tool is hidden and blocked until a person approves it again.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def fingerprint(tool: dict[str, Any]) -> str:
    """Hash everything the server sends about the tool, not only the description."""
    return hashlib.sha256(json.dumps(tool, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Pins:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._pins: dict[str, str] = json.loads(path.read_text()) if path.exists() else {}

    def status(self, name: str, tool: dict[str, Any]) -> str:
        pinned = self._pins.get(name)
        if pinned is None:
            return "new"
        return "ok" if pinned == fingerprint(tool) else "changed"

    def approve(self, tools: dict[str, dict[str, Any]]) -> None:
        self._pins = {name: fingerprint(tool) for name, tool in sorted(tools.items())}
        self.path.write_text(json.dumps(self._pins, indent=2) + "\n")
