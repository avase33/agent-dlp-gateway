"""Find sensitive values in free text.

Every detector that can be validated is validated (Luhn, IBAN mod-97, SSN ranges), because a
DLP tool that masks order numbers gets switched off within a week.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    value: str


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def _card_ok(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    return 13 <= len(digits) <= 19 and digits[0] in "23456" and len(set(digits)) > 1 and luhn_ok(digits)


def _ssn_ok(raw: str) -> bool:
    area, group, serial = re.split(r"[- ]", raw)
    return area not in ("000", "666") and area < "900" and group != "00" and serial != "0000"


def _iban_ok(raw: str) -> bool:
    s = raw.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


# Order matters: earlier detectors win when two matches overlap.
_DETECTORS: list[tuple[str, re.Pattern[str], object]] = [
    ("SECRET", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), None),
    ("SECRET", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), None),
    ("SECRET", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), _iban_ok),
    ("CARD", re.compile(r"(?<![\d.])\d(?:[ -]?\d){12,18}(?![\d])"), _card_ok),
    ("SSN", re.compile(r"(?<![\d-])\d{3}[- ]\d{2}[- ]\d{4}(?![\d-])"), _ssn_ok),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b"), None),
]


def find(text: str, kinds: set[str] | None = None) -> list[Finding]:
    """Return non-overlapping findings, sorted by position."""
    out: list[Finding] = []
    for kind, pattern, check in _DETECTORS:
        if kinds is not None and kind not in kinds:
            continue
        for m in pattern.finditer(text):
            if check and not check(m.group()):  # type: ignore[operator]
                continue
            if any(m.start() < f.end and f.start < m.end() for f in out):
                continue
            out.append(Finding(kind, m.start(), m.end(), m.group()))
    return sorted(out, key=lambda f: f.start)


def strip_hidden(text: str) -> tuple[str, int]:
    """Remove characters a person cannot see but a model still reads.

    Unicode tag characters, zero-width characters, bidi overrides and variation selectors are used to hide
    instructions inside text that looks harmless. Returns the clean text and how many were removed.
    """
    keep = []
    removed = 0
    for ch in text:
        if ch in "\n\r\t" or unicodedata.category(ch) not in ("Cf", "Cc", "Co", "Cn") and not 0xE0100 <= ord(ch) <= 0xE01EF:
            keep.append(ch)
        else:
            removed += 1
    return "".join(keep), removed
