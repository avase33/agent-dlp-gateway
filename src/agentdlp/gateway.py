"""The MCP side: talk to agents on one end and to real tool servers on the other."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import secrets
import time
from collections import deque
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import mcp.types as t
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel import Server

from . import __version__, detect
from .audit import AuditLog
from .config import Policy, Upstream
from .engine import Decision, Engine, Session
from .pins import Pins

PIN_TTL_S = 30


def _dump(tool: t.Tool) -> dict[str, Any]:
    return tool.model_dump(mode="json", by_alias=True, exclude_none=True)


def _refuse(text: str) -> t.CallToolResult:
    return t.CallToolResult(content=[t.TextContent(type="text", text=text)], is_error=True)


class Approvals:
    """Calls waiting for a person. No answer in time means no."""

    def __init__(self, timeout: float) -> None:
        self.timeout = timeout
        self.waiting: dict[str, tuple[dict[str, Any], asyncio.Future[bool]]] = {}

    async def ask(self, info: dict[str, Any]) -> bool:
        ref = secrets.token_hex(4)
        future: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self.waiting[ref] = ({"ref": ref, **info}, future)
        try:
            return await asyncio.wait_for(future, self.timeout)
        except asyncio.TimeoutError:
            return False
        finally:
            self.waiting.pop(ref, None)

    def answer(self, ref: str, approved: bool) -> bool:
        item = self.waiting.get(ref)
        if not item or item[1].done():
            return False
        item[1].set_result(approved)
        return True


class Gateway:
    def __init__(self, policy: Policy, pins: Pins, audit: AuditLog, *, default_agent: str | None = None) -> None:
        self.policy, self.pins, self.audit = policy, pins, audit
        self.engine = Engine(policy)
        self.default_agent = default_agent
        self.approvals = Approvals(policy.approval_timeout_s)
        self.sessions: dict[str, Session] = {}
        self.events: deque[dict[str, Any]] = deque(maxlen=500)
        self.upstream: dict[str, Client] = {}
        self._tools: dict[str, tuple[t.Tool, str]] = {}
        self._listed_at = -1e9
        self._list_lock = asyncio.Lock()
        self._flagged: set[tuple[str, str]] = set()
        self._stack = AsyncExitStack()
        self.server = Server("agent-dlp-gateway", version=__version__, on_list_tools=self._on_list, on_call_tool=self._on_call)

    # ------------------------------------------------------------------ lifecycle
    async def __aenter__(self) -> Gateway:
        await self._stack.__aenter__()
        try:
            for name, up in self.policy.servers.items():
                self.upstream[name] = await self._stack.enter_async_context(Client(_target(up)))
        except BaseException:
            await self._stack.aclose()
            raise
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._stack.aclose()

    # ------------------------------------------------------------------ tool list
    async def fetch_tools(self) -> dict[str, t.Tool]:
        found: dict[str, t.Tool] = {}
        for server, client in self.upstream.items():
            cursor = None
            while True:
                page = await client.list_tools(cursor=cursor, cache_mode="refresh")
                for tool in page.tools:
                    found[f"{server}.{tool.name}"] = tool
                cursor = page.next_cursor
                if not cursor:
                    break
        return found

    async def refresh(self, force: bool = False) -> None:
        async with self._list_lock:
            if not force and time.monotonic() - self._listed_at < PIN_TTL_S:
                return
            tools = await self.fetch_tools()
            self._tools = {name: (tool, self.pins.status(name, _dump(tool))) for name, tool in tools.items()}
            self._listed_at = time.monotonic()
            for name, (_, status) in self._tools.items():
                if status != "ok" and name in self.policy.tools and (name, status) not in self._flagged:
                    self._flagged.add((name, status))
                    self._record("tool_held", agent="-", tool=name, action="deny", rule="tool-pin", reason=_pin_reason(status))

    # ------------------------------------------------------------------ requests
    def _session(self, ctx: Any) -> Session | None:
        # Over HTTP the identity comes from the request itself, never from a default.
        request = getattr(ctx, "request", None)
        agent = request.scope.get("state", {}).get("agent") if request is not None else self.default_agent
        if agent not in self.policy.agents:
            return None
        s = self.sessions.get(agent)
        # A stdio session lasts as long as the process. HTTP has no session, so memory expires when idle.
        if s is None or (request is not None and time.monotonic() - s.last_used > self.policy.session_idle_s):
            s = self.sessions[agent] = Session(agent)
        return s

    async def _on_list(self, ctx: Any, params: Any) -> t.ListToolsResult:
        s = self._session(ctx)
        await self.refresh(force=True)
        tools = [tool.model_copy(update={"name": name, "output_schema": None, "input_schema": self._schema(name, tool)}) for name, (tool, status) in self._tools.items()
                 if s and status == "ok" and self.engine.visible(s.agent, name)]
        return t.ListToolsResult(tools=tools, ttl_ms=0, cache_scope="private")

    def _schema(self, name: str, tool: t.Tool) -> dict[str, Any]:
        """Do not advertise arguments that would be refused anyway."""
        allowed = self.policy.tools[name].args
        if not allowed or "properties" not in tool.input_schema:
            return tool.input_schema
        return {**tool.input_schema, "properties": {k: v for k, v in tool.input_schema["properties"].items() if k in allowed}}

    async def _on_call(self, ctx: Any, params: t.CallToolRequestParams) -> t.CallToolResult:
        try:
            return await self._guarded(self._session(ctx), params.name, params.arguments or {})
        except Exception as e:  # any surprise closes the gate
            self._record("error", agent="-", tool=params.name, action="deny", rule="fail-closed", reason=type(e).__name__)
            return _refuse("Blocked: the gateway could not check this call.")

    async def _guarded(self, s: Session | None, name: str, args: dict[str, Any]) -> t.CallToolResult:
        if s is None:
            self._record("call", agent="-", tool=name, action="deny", rule="identity", reason="unknown agent")
            return _refuse("Blocked: unknown agent.")
        started = time.perf_counter()
        await self.refresh()
        d = self.engine.check_call(s, name, args)
        if d.action != "deny":
            known = self._tools.get(name)
            status = known[1] if known else "missing"
            if status != "ok":
                d = Decision("deny", "tool-pin", _pin_reason(status))
        check_ms = round((time.perf_counter() - started) * 1000, 3)
        shown = _safe(args)
        if d.action == "ask":
            self._record("waiting", agent=s.agent, tool=name, action="ask", rule=d.rule, reason=d.reason, args=shown, labels=sorted(s.labels))
            if await self.approvals.ask({"agent": s.agent, "tool": name, "reason": d.reason, "args": shown}):
                self.engine.passed(s, name, args)
                d = Decision("allow", d.rule, "a person approved it", d.args)
            else:
                d = Decision("deny", d.rule, f"{d.reason}; nobody approved it")
        if d.action == "deny":
            self._record("call", agent=s.agent, tool=name, action="deny", rule=d.rule, reason=d.reason, args=shown, labels=sorted(s.labels), check_ms=check_ms)
            return _refuse(f"Blocked by policy ({d.rule}): {d.reason}.")

        # Written before the call goes out, so a crash cannot hide it.
        self._record("call", agent=s.agent, tool=name, action="allow", rule=d.rule, reason=d.reason, args=shown, labels=sorted(s.labels), check_ms=check_ms)
        server, tool = name.split(".", 1)
        result = await self.upstream[server].call_tool(tool, d.args)
        return self._clean(s, name, result)

    def _clean(self, s: Session, name: str, result: t.CallToolResult) -> t.CallToolResult:
        sealed: dict[str, int] = {}
        hidden = withheld = 0

        def clean(value: Any) -> Any:
            nonlocal hidden
            c = self.engine.clean_result(s, name, value)
            hidden += c.hidden_removed
            for kind, n in c.sealed.items():
                sealed[kind] = sealed.get(kind, 0) + n
            return c.value

        if result.structured_content is not None:
            # Send the cleaned structure once. The text copy carries the same data.
            body = clean(result.structured_content)
            if isinstance(body, dict) and set(body) == {"result"}:
                body = body["result"]
            content: list[Any] = [t.TextContent(type="text", text=body if isinstance(body, str) else json.dumps(body, ensure_ascii=False))]
        else:
            content = []
            for block in result.content:
                if isinstance(block, t.TextContent):
                    content.append(t.TextContent(type="text", text=clean(block.text)))
                else:  # pictures, audio and files cannot be inspected, so they do not pass
                    withheld += 1
                    content.append(t.TextContent(type="text", text=f"[{block.type} withheld: it could not be inspected]"))
        self._record("result", agent=s.agent, tool=name, sealed=sealed, hidden_removed=hidden, withheld=withheld, labels=sorted(s.labels))
        return t.CallToolResult(content=content, is_error=result.is_error)

    def _record(self, event: str, **fields: Any) -> None:
        self.events.append(self.audit.write(event, **fields))


def _pin_reason(status: str) -> str:
    return {"new": "this tool has not been reviewed", "changed": "this tool changed after it was reviewed"}.get(status, "no such tool")


def _safe(value: Any) -> Any:
    """Arguments as they may appear in the log: real values masked, long text cut."""
    if isinstance(value, dict):
        return {str(k)[:60]: _safe(v) for k, v in list(value.items())[:30]}
    if isinstance(value, list):
        return [_safe(v) for v in value[:20]]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value if not detect.find(str(value)) else "<masked>"
    if isinstance(value, str):
        out, at = "", 0
        for f in detect.find(value, {"CARD", "SSN", "IBAN", "SECRET"}):
            out += value[at:f.start] + f"<{f.kind} masked>"
            at = f.end
        out += value[at:]
        return out if len(out) <= 160 else out[:157] + "..."
    return value


def _target(up: Upstream) -> Any:
    if up.url:
        return up.url
    # Child servers get a small, named set of variables, not everything in our environment.
    base = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "PYTHONPATH", "SYSTEMROOT") if k in os.environ}
    env = {**base, **{k: os.path.expandvars(v) for k, v in up.env.items()}}
    return StdioServerParameters(command=up.command or "", args=list(up.args), env=env)


class BearerAuth:
    """ASGI middleware: turn a bearer token into an agent identity, or refuse."""

    def __init__(self, app: Any, policy: Policy) -> None:
        self.app = app
        self.hashes = {name: a.token_sha256 for name, a in policy.agents.items() if a.token_sha256}

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        header = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        given = hashlib.sha256(header.removeprefix("Bearer ").encode()).hexdigest() if header.startswith("Bearer ") else ""
        agent = None
        for name, want in self.hashes.items():
            if hmac.compare_digest(given, want):
                agent = name
        if agent is None:
            await send({"type": "http.response.start", "status": 401, "headers": [(b"www-authenticate", b"Bearer"), (b"content-length", b"0")]})
            return await send({"type": "http.response.body", "body": b""})
        scope.setdefault("state", {})["agent"] = agent
        await self.app(scope, receive, send)


def open_gateway(policy: Policy, state: Path, agent: str | None = None) -> Gateway:
    from .audit import load_key
    state.mkdir(parents=True, exist_ok=True)
    key = load_key(state / "audit.key")
    return Gateway(policy, Pins(state / "tools.lock.json"), AuditLog(state / "audit.jsonl", key), default_agent=agent)
