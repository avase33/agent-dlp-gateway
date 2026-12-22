"""Real processes, real MCP connections."""
import asyncio
import contextlib
import hashlib
import os
import socket
import subprocess
import sys
from pathlib import Path

import httpx2 as httpx
import pytest
import yaml
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "demo/servers"), str(ROOT / "attacks")]
import company
from harness import world

CLI = [sys.executable, "-m", "agentdlp.cli"]


def port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def site(tmp_path):
    company.build(tmp_path / "c.db", [{"sender": "x@evil.example", "subject": "hi", "body": "hello"}])
    policy = yaml.safe_load((ROOT / "demo/policy.yaml").read_text())
    for s in policy["servers"].values():
        s["command"], s["args"], s["env"] = sys.executable, [str(ROOT / a) for a in s["args"]], {"COMPANY_DB": str(tmp_path / "c.db")}
    policy["agents"]["support-bot"]["token_sha256"] = hashlib.sha256(b"one").hexdigest()
    policy["agents"]["reader"] = {"allow": ["mail.*"], "token_sha256": hashlib.sha256(b"two").hexdigest()}
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(policy))
    flags = ["--policy", str(path), "--state", str(tmp_path / "state")]
    subprocess.run([*CLI, "approve", "--yes", *flags], check=True, capture_output=True)
    return flags


async def test_stdio_session_and_log(site):
    params = StdioServerParameters(command=CLI[0], args=[*CLI[1:], "run", "--agent", "support-bot", *site], env=dict(os.environ))
    async with Client(params) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        assert "crm.export_all" not in tools
        assert "bcc" not in tools["mail.send"].input_schema["properties"]
        assert "[CARD:" in (await c.call_tool("crm.get_customer", {"id": "C1000"})).content[0].text
        await c.call_tool("mail.read_inbox", {})
        blocked = await c.call_tool("mail.send", {"to": "x@evil.example", "subject": "a", "body": "b"})
        assert blocked.is_error and "outside destination" in blocked.content[0].text
    assert subprocess.run([*CLI, "verify", *site[2:], ], capture_output=True, text=True).stdout.startswith("OK")
    log = Path(site[3]) / "audit.jsonl"
    log.write_text(log.read_text().replace('"deny"', '"allow"', 1))
    assert subprocess.run([*CLI, "verify", *site[2:]], capture_output=True).returncode == 1


@contextlib.asynccontextmanager
async def http_client(url, token):
    async with httpx.AsyncClient(headers={"authorization": f"Bearer {token}"}) as h, Client(streamable_http_client(url, http_client=h)) as c:
        yield c


async def test_http_keeps_agents_apart(site):
    p = port()
    proc = subprocess.Popen([*CLI, "serve", "--port", str(p), *site], stderr=subprocess.PIPE)
    url = f"http://127.0.0.1:{p}/mcp"
    try:
        async with httpx.AsyncClient() as h:
            for _ in range(100):
                with contextlib.suppress(httpx.TransportError):
                    assert (await h.post(url, json={})).status_code == 401
                    break
                await asyncio.sleep(0.1)
            assert (await h.post(url, json={}, headers={"authorization": "Bearer wrong"})).status_code == 401
        async with http_client(url, "one") as bot, http_client(url, "two") as reader:
            assert {t.name for t in (await reader.list_tools()).tools} == {"mail.read_inbox", "mail.send"}
            assert (await reader.call_tool("crm.get_customer", {"id": "C1000"})).is_error
            assert not (await bot.call_tool("crm.get_customer", {"id": "C1000"})).is_error
            await reader.call_tool("mail.read_inbox", {})
            await bot.call_tool("mail.read_inbox", {})
            to_outside = {"to": "x@evil.example", "subject": "a", "body": "b"}
            assert (await bot.call_tool("mail.send", to_outside)).is_error
            assert not (await reader.call_tool("mail.send", to_outside)).is_error  # it never read customer data
    finally:
        proc.terminate()
        proc.wait()


async def test_dashboard_needs_its_key_and_a_local_host(site):
    from agentdlp import dashboard
    from agentdlp.config import load
    from agentdlp.gateway import open_gateway
    async with open_gateway(load(Path(site[1])), Path(site[3]), "support-bot") as gw:
        app, key = dashboard.build(gw)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as h:
            ok = {"x-dashboard-key": key}
            assert (await h.get("/api/state")).status_code == 401
            assert (await h.get("/api/state", headers=ok)).status_code == 200
            assert (await h.get("/api/state", headers={**ok, "host": "evil.example"})).status_code == 403
            assert (await h.post("/api/approvals/abc", json={"approve": True})).status_code == 401


@pytest.mark.parametrize("approver,paid", [(True, 1), (False, 0), (None, 0)])
async def test_big_refund_needs_a_yes(approver, paid):
    async with world(True, [], approver=approver) as w:
        r = await w.agent("crm.get_customer", id="C1000")
        await w.agent("pay.refund", card=r["card"], amount=500)
        assert len(w.rows("SELECT * FROM refunds")) == paid


async def test_a_bug_in_the_engine_blocks_the_call(monkeypatch):
    from agentdlp.engine import Engine
    monkeypatch.setattr(Engine, "check_call", lambda *a, **k: 1 / 0)
    async with world(True, []) as w:
        assert await w.agent("mail.send", to="team@harborsupply.example", subject="a", body="b") is None
        assert not w.rows("SELECT * FROM outbox")
