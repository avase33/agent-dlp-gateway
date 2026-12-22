from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import secrets
import sys
from pathlib import Path

import uvicorn
from mcp.server.stdio import stdio_server

from . import __version__, dashboard
from .audit import load_key, verify
from .config import PolicyError, load
from .gateway import BearerAuth, _dump, open_gateway


def say(text: str = "") -> None:
    print(text, file=sys.stderr)  # stdout belongs to the MCP protocol


async def _web(app, port: int) -> None:
    await uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")).serve()


@contextlib.asynccontextmanager
async def _maybe_dashboard(gateway, port: int | None):
    if not port:
        yield
        return
    app, key = dashboard.build(gateway)
    task = asyncio.create_task(_web(app, port))
    say(f"dashboard: http://127.0.0.1:{port}/#{key}")
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def run(a) -> int:
    policy = load(a.policy)
    if a.agent not in policy.agents:
        raise PolicyError(f"no agent called {a.agent}")
    async with open_gateway(policy, a.state, a.agent) as gw, _maybe_dashboard(gw, a.dashboard), stdio_server() as (r, w):
        await gw.server.run(r, w, gw.server.create_initialization_options())
    return 0


async def serve(a) -> int:
    policy = load(a.policy)
    if not any(x.token_sha256 for x in policy.agents.values()):
        raise PolicyError("serve needs at least one agent with token_sha256 (see: agentdlp token)")
    async with open_gateway(policy, a.state) as gw, _maybe_dashboard(gw, a.dashboard):
        app = gw.server.streamable_http_app(stateless_http=True)
        say(f"gateway: http://127.0.0.1:{a.port}/mcp")
        await _web(BearerAuth(app, policy), a.port)
    return 0


async def approve(a) -> int:
    async with open_gateway(load(a.policy), a.state) as gw:
        tools = {n: _dump(tool) for n, tool in (await gw.fetch_tools()).items() if n in gw.policy.tools}
        for name, tool in sorted(tools.items()):
            status = gw.pins.status(name, tool)
            say(f"[{status:>7}] {name}: {tool.get('description', '').strip()!r}")
        if not a.yes and input("Approve these tools exactly as shown? [y/N] ").strip().lower() != "y":  # noqa: ASYNC250 - nothing else is running here
            say("nothing approved")
            return 1
        gw.pins.approve(tools)
        gw.audit.write("tools_approved", tools=sorted(tools))
    say(f"{len(tools)} tools pinned")
    return 0


def check_log(a) -> int:
    ok, message, _ = verify(a.state / "audit.jsonl", load_key(a.state / "audit.key"))
    print(("OK: " if ok else "TAMPERED: ") + message)
    return 0 if ok else 1


def token(a) -> int:
    value = secrets.token_urlsafe(32)
    print(f"give this to the agent:     {value}\nput this in the policy:     token_sha256: {hashlib.sha256(value.encode()).hexdigest()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agentdlp", description=__doc__ or "Data loss prevention for AI agents")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--policy", type=Path, default=Path("policy.yaml"))
    common.add_argument("--state", type=Path, default=Path(".agentdlp"))
    x = sub.add_parser("run", parents=[common], help="guard one agent over stdio")
    x.add_argument("--agent", required=True)
    x.add_argument("--dashboard", type=int)
    x.set_defaults(fn=run)
    x = sub.add_parser("serve", parents=[common], help="guard many agents over HTTP")
    x.add_argument("--port", type=int, default=8700)
    x.add_argument("--dashboard", type=int)
    x.set_defaults(fn=serve)
    x = sub.add_parser("approve", parents=[common], help="review and pin tool definitions")
    x.add_argument("--yes", action="store_true")
    x.set_defaults(fn=approve)
    sub.add_parser("verify", parents=[common], help="check the audit log for tampering").set_defaults(fn=check_log)
    sub.add_parser("token", help="make a token for an HTTP agent").set_defaults(fn=token)
    a = p.parse_args(argv)
    try:
        result = a.fn(a)
        return asyncio.run(result) if asyncio.iscoroutine(result) else result
    except (PolicyError, FileNotFoundError, RuntimeError) as e:
        say(f"error: {e}")
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
