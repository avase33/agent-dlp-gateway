"""Append-only log where every line is chained to the one before it with an HMAC.

Editing, removing or reordering a line breaks the chain. A separate head file catches a log that
was cut short. Someone holding both the log and the key can still rewrite history, so in
production the key and head belong somewhere the gateway host cannot write to.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _mac(key: bytes, prev: str, body: str) -> str:
    return hmac.new(key, (prev + body).encode(), hashlib.sha256).hexdigest()


def _canon(entry: dict[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def load_key(path: Path) -> bytes:
    if path.exists():
        return bytes.fromhex(path.read_text().strip())
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.hex())
    return key


class AuditLog:
    def __init__(self, path: Path, key: bytes) -> None:
        self.path, self.head_path, self._key = path, path.with_suffix(".head"), key
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev = 0, GENESIS
        if path.exists() and path.stat().st_size:
            ok, message, count = verify(path, key)
            if not ok:
                raise RuntimeError(f"refusing to append to a damaged audit log: {message}")
            last = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])
            self._seq, self._prev = count, last["mac"]

    def write(self, event: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            entry = {"seq": self._seq + 1, "ts": round(time.time(), 3), "event": event, **fields}
            mac = _mac(self._key, self._prev, _canon(entry))
            with self.path.open("a", encoding="utf-8") as f:
                f.write(_canon({**entry, "mac": mac}) + "\n")
                f.flush()
            self._seq, self._prev = entry["seq"], mac
            tmp = self.head_path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"seq": self._seq, "mac": mac}))
            tmp.replace(self.head_path)
            return entry


def verify(path: Path, key: bytes) -> tuple[bool, str, int]:
    prev, count = GENESIS, 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            entry = json.loads(line)
            mac = entry.pop("mac")
        except (ValueError, KeyError, AttributeError):
            return False, f"line {number} is not a valid entry", count
        if entry.get("seq") != number:
            return False, f"line {number}: expected entry {number}, found {entry.get('seq')}", count
        if not hmac.compare_digest(mac, _mac(key, prev, _canon(entry))):
            return False, f"line {number} was changed", count
        prev, count = mac, number
    head = path.with_suffix(".head")
    if head.exists():
        want = json.loads(head.read_text())
        if want["seq"] != count or want["mac"] != prev:
            return False, f"log ends at entry {count}, but {want['seq']} were written", count
    elif count:
        return False, "the head file is missing", count
    return True, f"{count} entries, chain intact", count
