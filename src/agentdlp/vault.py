"""Swap real values for sealed tokens, and back again only where policy allows it.

The model works with `[CARD:k7x2m9qd]`. The real number stays in this process's memory. Each token
remembers which record it came from, so the gateway can tell "this customer's own address" from
"some address that arrived in an email".
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

TOKEN_RE = re.compile(r"\[([A-Z_]{2,20}):([a-z2-9]{8})\]")
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


@dataclass(frozen=True)
class Sealed:
    token: str
    kind: str
    value: str
    source_tool: str
    trusted_source: bool  # came from a system of record, not from outside content
    record: str           # which record it belongs to


class Vault:
    """One vault per session. Tokens from another session mean nothing here."""

    def __init__(self) -> None:
        self._by_token: dict[str, Sealed] = {}
        self._by_identity: dict[tuple[str, str, str, bool], Sealed] = {}

    def seal(self, kind: str, value: str, *, source_tool: str, trusted: bool, record: str) -> str:
        key = (kind, value, record, trusted)
        found = self._by_identity.get(key)
        if found:
            return found.token
        ref = "".join(secrets.choice(_ALPHABET) for _ in range(8))
        item = Sealed(f"[{kind}:{ref}]", kind, value, source_tool, trusted, record)
        self._by_token[item.token] = item
        self._by_identity[key] = item
        return item.token

    def get(self, token: str) -> Sealed | None:
        return self._by_token.get(token)

    def tokens_in(self, text: str) -> list[tuple[str, Sealed | None]]:
        return [(m.group(), self.get(m.group())) for m in TOKEN_RE.finditer(text)]

    def __len__(self) -> int:
        return len(self._by_token)
