"""The decision engine. No network, no MCP, no model: plain data in, a decision out.

It assumes the model is already compromised. It never asks "does this look like an attack?".
It asks "given what this session has read, may this data go there?".
"""
from __future__ import annotations

import base64
import binascii
import fnmatch
import json
import re
import time
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from . import detect
from .config import Policy, ToolRule
from .vault import TOKEN_RE, Vault

ADDRESS_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")


@dataclass
class Session:
    agent: str
    vault: Vault = field(default_factory=Vault)
    labels: dict[str, str] = field(default_factory=dict)  # label -> the call that brought it
    records: set[str] = field(default_factory=set)
    calls: deque[float] = field(default_factory=deque)
    totals: dict[str, float] = field(default_factory=dict)  # tool -> amount already let through
    count: int = 0
    last_used: float = field(default_factory=time.monotonic)


@dataclass(frozen=True)
class Decision:
    action: str               # allow | ask | deny
    rule: str
    reason: str
    args: dict[str, Any] | None = None  # what the upstream tool really receives


@dataclass
class Cleaned:
    value: Any
    sealed: dict[str, int] = field(default_factory=dict)
    hidden_removed: int = 0


def _strings(value: Any, path: str = ""):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield f"{path}.{k}" if path else str(k), str(k)
            yield from _strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _strings(v, f"{path}[{i}]")
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        yield path, str(value)


def _views(text: str):
    """The text itself, plus the same text with common disguises removed."""
    yield text
    plain = urllib.parse.unquote_plus(text)
    if plain != text:
        yield plain
    for chunk in re.findall(r"[A-Za-z0-9+/_=-]{16,}", text):
        for decode in (lambda c: base64.b64decode(c.translate(str.maketrans("-_", "+/")) + "=" * (-len(c) % 4)), binascii.unhexlify):
            try:
                yield decode(chunk).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                pass


class Engine:
    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    # ---------------------------------------------------------------- calls going out
    def visible(self, agent: str, tool: str) -> bool:
        a = self.policy.agents.get(agent)
        return bool(a and tool in self.policy.tools and any(fnmatch.fnmatchcase(tool, p) for p in a.allow))

    def check_call(self, s: Session, tool: str, args: dict[str, Any], now: float | None = None) -> Decision:
        now = time.monotonic() if now is None else now
        s.last_used = now
        s.count += 1
        if not self.visible(s.agent, tool):
            return Decision("deny", "allow-list", f"{s.agent} is not allowed to use {tool}")
        agent, rule = self.policy.agents[s.agent], self.policy.tools[tool]

        while s.calls and now - s.calls[0] >= 60:
            s.calls.popleft()
        if len(s.calls) >= agent.calls_per_minute:
            return Decision("deny", "rate-limit", f"more than {agent.calls_per_minute} calls in a minute")
        s.calls.append(now)
        if len(s.records) >= agent.records_per_session and rule.brings:
            return Decision("deny", "record-limit", f"this session already read {len(s.records)} records")

        if rule.sink == "external" and (extra := sorted(set(args) - rule.args)):
            return Decision("deny", "extra-argument", f"{extra[0][:40]} is not an argument this tool may be given")

        for name in rule.require_token:
            item = s.vault.get(args.get(name)) if isinstance(args.get(name), str) else None
            if not item or not item.trusted_source or item.kind not in rule.reveal.get(name, ()):
                return Decision("deny", "must-come-from-record", f"{name} must be a value from our own records, not typed in")

        outside, dest_record = False, None
        if rule.sink == "external":
            outside, dest_record, problem = self._destination(s, rule, args.get(rule.to_arg or ""))
            if problem:
                return Decision("deny", "destination", problem)

        bad = self._check_tokens(s, rule, args, dest_record)
        if bad:
            return bad
        if rule.sink == "external":
            for path, text in _strings(args):
                if path == rule.to_arg:
                    continue
                for view in _views(TOKEN_RE.sub("", text)):
                    hits = detect.find(view, {"CARD", "SSN", "IBAN", "SECRET"})
                    if hits:
                        return Decision("deny", "raw-data", f"{path} contains a real {hits[0].kind}")
        verdict = None
        if outside:
            for flow in self.policy.flows:
                if flow.session_has <= s.labels.keys():
                    why = " and ".join(f"{label} data ({s.labels[label]})" for label in sorted(flow.session_has))
                    d = Decision(flow.action, flow.name, f"this session has read {why}, so nothing may go to an outside destination")
                    if flow.action == "deny":
                        return d
                    verdict = verdict or d
        if rule.ask_over:
            amount = args.get(rule.ask_over.arg)
            if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not 0 < amount < float("inf"):
                return Decision("deny", "approval-limit", f"{rule.ask_over.arg} must be a positive number")
            # Counted across the session, so ten small amounts are treated like one big one.
            total = s.totals.get(tool, 0) + amount
            if total > rule.ask_over.over:
                verdict = verdict or Decision("ask", "approval-limit", f"{rule.ask_over.arg} adds up to {total:g} in this session, over {rule.ask_over.over:g}")
        real = self._reveal(s, rule, args, dest_record)
        if verdict:
            return Decision(verdict.action, verdict.rule, verdict.reason, real)
        self.passed(s, tool, args)
        return Decision("allow", "ok", "within policy", real)

    def passed(self, s: Session, tool: str, args: dict[str, Any]) -> None:
        """Remember an amount that was let through, by policy or by a person."""
        ask = self.policy.tools[tool].ask_over
        if ask:
            s.totals[tool] = s.totals.get(tool, 0) + args[ask.arg]

    def _destination(self, s: Session, rule: ToolRule, raw: Any) -> tuple[bool, str | None, str | None]:
        """Returns (is it outside?, the record it belongs to, a problem that blocks the call)."""
        if not isinstance(raw, str) or not raw.strip():
            return True, None, f"{rule.to_arg} must be a single destination"
        item = s.vault.get(raw)
        if item:
            if not item.trusted_source:
                return True, None, None if item.kind in rule.reveal.get(rule.to_arg or "", ()) else "unknown destination"
            return False, item.record, None
        if TOKEN_RE.search(raw):
            return True, None, "the destination token is not from this session"
        if "://" in raw:
            url = urllib.parse.urlsplit(raw)
            if url.scheme != "https" or url.username or url.password or "\\" in raw or re.search(r"\s", raw):
                return True, None, "only plain https addresses are allowed"
            host = (url.hostname or "").lower()
        else:
            if not ADDRESS_RE.match(raw):
                return True, None, f"{rule.to_arg} must be exactly one plain address"
            host = raw.lower()
        return not any(fnmatch.fnmatchcase(host, p.lower()) for p in rule.trusted_to), None, None

    def _check_tokens(self, s: Session, rule: ToolRule, args: dict[str, Any], dest_record: str | None) -> Decision | None:
        for path, text in _strings(args):
            top = re.split(r"[.\[]", path, maxsplit=1)[0]
            for _, item in s.vault.tokens_in(text):
                if item is None:
                    return Decision("deny", "forged-token", f"{path} contains a token this session never received")
                if item.kind in rule.reveal.get(top, ()) and top != rule.to_arg and dest_record is not None and item.record != dest_record:
                    return Decision("deny", "wrong-person", f"{path} contains data about someone other than the recipient")
        return None

    def _reveal(self, s: Session, rule: ToolRule, value: Any, dest_record: str | None, top: str | None = None) -> Any:
        """Put real values back, only in arguments that policy names.

        When data leaves, only the recipient's own details go back in. Everyone else, our own
        team included, sees the token.
        """
        if isinstance(value, dict):
            return {k: self._reveal(s, rule, v, dest_record, top or k) for k, v in value.items()}
        if isinstance(value, list):
            return [self._reveal(s, rule, v, dest_record, top) for v in value]
        if isinstance(value, str):
            kinds = rule.reveal.get(top or "", frozenset())

            def put_back(m: re.Match[str]) -> str:
                item = s.vault.get(m.group())
                ok = item and item.kind in kinds and (rule.sink != "external" or top == rule.to_arg or item.record == dest_record)
                return item.value if ok else m.group()
            return TOKEN_RE.sub(put_back, value)
        return value

    # ---------------------------------------------------------------- results coming back
    def clean_result(self, s: Session, tool: str, value: Any) -> Cleaned:
        """Seal sensitive values before the model sees them, and label the session."""
        rule = self.policy.tools[tool]
        for label in rule.brings:
            s.labels.setdefault(label, f"call {s.count}, {tool}")
        out = Cleaned(None)
        base = f"{tool}#{s.count}"
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except ValueError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                out.value = json.dumps(self._walk(s, rule, tool, parsed, base, out), ensure_ascii=False)
                return out
        out.value = self._walk(s, rule, tool, value, base, out)
        return out

    def _walk(self, s: Session, rule: ToolRule, tool: str, value: Any, record: str, out: Cleaned, key: str | None = None) -> Any:
        trusted = "untrusted" not in rule.brings
        if isinstance(value, dict):
            if "id" in value and isinstance(value["id"], (str, int)):
                record = f"{tool.split('.')[0]}:{value['id']}"
                if rule.fields:
                    s.records.add(record)
            return {self._text(s, tool, str(k), record, trusted, out): self._walk(s, rule, tool, v, record, out, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [self._walk(s, rule, tool, v, record, out, key) for v in value]
        if value is None or isinstance(value, bool):
            return value
        kind = rule.fields.get(key or "")
        if kind is None and rule.other_fields == "seal":
            kind = "FIELD"
        if kind and kind != "clear":
            text = str(value)
            if not text:
                return value
            out.sealed[kind] = out.sealed.get(kind, 0) + 1
            return s.vault.seal(kind, text, source_tool=tool, trusted=trusted, record=record)
        if isinstance(value, str):
            return self._text(s, tool, value, record, trusted, out)
        cleaned = self._text(s, tool, str(value), record, trusted, out)
        return value if cleaned == str(value) else cleaned

    def _text(self, s: Session, tool: str, text: str, record: str, trusted: bool, out: Cleaned) -> str:
        text, removed = detect.strip_hidden(text)
        out.hidden_removed += removed
        parts, at = [], 0
        for f in detect.find(text):
            if f.kind == "EMAIL" and not trusted:
                continue  # an outside address is not a secret; it stays readable and untrusted
            out.sealed[f.kind] = out.sealed.get(f.kind, 0) + 1
            parts += [text[at:f.start], s.vault.seal(f.kind, f.value, source_tool=tool, trusted=trusted, record=record)]
            at = f.end
        return "".join(parts) + text[at:]
