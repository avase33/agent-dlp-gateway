"""A local page that shows every decision live and lets a person approve or refuse a call."""
from __future__ import annotations

import hmac
import secrets
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from .gateway import Gateway

PAGE = Path(__file__).with_name("dashboard.html")


def build(gateway: Gateway, key: str | None = None) -> tuple[Starlette, str]:
    key = key or secrets.token_urlsafe(18)

    def refused(request: Request) -> JSONResponse | None:
        host = (request.headers.get("host") or "").rsplit(":", 1)[0]
        if host not in ("127.0.0.1", "localhost"):  # stops DNS rebinding
            return JSONResponse({"error": "wrong host"}, 403)
        if not hmac.compare_digest(request.headers.get("x-dashboard-key", ""), key):
            return JSONResponse({"error": "wrong key"}, 401)
        return None

    async def page(request: Request) -> HTMLResponse:
        return HTMLResponse(PAGE.read_text(encoding="utf-8"), headers={
            "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; font-src 'self'; frame-ancestors 'none'",
            "referrer-policy": "no-referrer"})

    async def state(request: Request) -> JSONResponse:
        if bad := refused(request):
            return bad
        after = int(request.query_params.get("after", 0))
        return JSONResponse({
            "events": [e for e in gateway.events if e["seq"] > after],
            "waiting": [info for info, _ in gateway.approvals.waiting.values()],
            "sessions": [{"agent": s.agent, "labels": s.labels, "records": len(s.records), "sealed": len(s.vault)} for s in gateway.sessions.values()]})

    async def answer(request: Request) -> JSONResponse:
        if bad := refused(request):
            return bad
        body: Any = await request.json()
        done = gateway.approvals.answer(request.path_params["ref"], body.get("approve") is True)
        return JSONResponse({"ok": done}, 200 if done else 404)

    return Starlette(routes=[Route("/", page), Route("/api/state", state), Route("/api/approvals/{ref}", answer, methods=["POST"])]), key
