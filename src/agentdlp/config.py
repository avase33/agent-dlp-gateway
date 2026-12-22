"""Load and validate the policy file. A typo must stop the gateway, not weaken it."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

KIND_RE = re.compile(r"^[A-Z_]{2,20}$")


class PolicyError(ValueError):
    pass


def _only(where: str, data: Any, allowed: set[str]) -> dict[str, Any]:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise PolicyError(f"{where}: expected a mapping")
    unknown = set(data) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown setting {', '.join(sorted(map(str, unknown)))}")
    return data


def _choice(where: str, value: Any, allowed: tuple[Any, ...]) -> Any:
    if value not in allowed:
        raise PolicyError(f"{where}: {value!r} is not one of {', '.join(map(str, allowed))}")
    return value


@dataclass(frozen=True)
class Approval:
    arg: str
    over: float


@dataclass(frozen=True)
class ToolRule:
    brings: frozenset[str] = frozenset()          # labels its results add to the session
    fields: dict[str, str] = field(default_factory=dict)  # result field -> KIND, or "clear"
    other_fields: str = "scan"                    # scan | seal: what to do with unlisted fields
    sink: str = "none"                            # none | external
    args: frozenset[str] = frozenset()            # the only arguments an external sink may receive
    to_arg: str | None = None                     # argument that says where data goes
    trusted_to: tuple[str, ...] = ()              # destinations that are not "outside"
    reveal: dict[str, frozenset[str]] = field(default_factory=dict)  # arg -> kinds put back
    require_token: frozenset[str] = frozenset()   # args that must be a token from a system of record
    ask_over: Approval | None = None


@dataclass(frozen=True)
class Agent:
    allow: tuple[str, ...]
    token_sha256: str | None = None
    calls_per_minute: int = 60
    records_per_session: int = 100


@dataclass(frozen=True)
class Flow:
    name: str
    session_has: frozenset[str]
    action: str  # deny | ask


@dataclass(frozen=True)
class Upstream:
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None


@dataclass(frozen=True)
class Policy:
    agents: dict[str, Agent]
    tools: dict[str, ToolRule]
    flows: tuple[Flow, ...]
    servers: dict[str, Upstream]
    approval_timeout_s: float = 60
    session_idle_s: float = 1800


def _tool(name: str, raw: Any) -> ToolRule:
    w = f"tools.{name}"
    d = _only(w, raw, {"brings", "fields", "other_fields", "sink", "args", "to_arg", "trusted_to", "reveal", "require_token", "ask_over"})
    fields = d.get("fields") or {}
    for key, kind in fields.items():
        if kind != "clear" and not KIND_RE.match(str(kind)):
            raise PolicyError(f"{w}.fields.{key}: use CAPITALS for a kind, or clear")
    sink = _choice(f"{w}.sink", d.get("sink", "none"), ("none", "external"))
    if sink == "external" and not d.get("to_arg"):
        raise PolicyError(f"{w}: an external sink needs to_arg, so the gateway knows where data goes")
    if sink == "external" and d["to_arg"] not in (d.get("args") or ()):
        raise PolicyError(f"{w}: list every allowed argument in args, including {d['to_arg']}. Anything else, such as bcc, is refused")
    ask = d.get("ask_over")
    if ask is not None:
        ask = _only(f"{w}.ask_over", ask, {"arg", "over"})
        ask = Approval(str(ask["arg"]), float(ask["over"]))
    return ToolRule(
        brings=frozenset(d.get("brings") or ()), fields=dict(fields),
        other_fields=_choice(f"{w}.other_fields", d.get("other_fields", "scan"), ("scan", "seal")),
        sink=sink, args=frozenset(d.get("args") or ()), to_arg=d.get("to_arg"), trusted_to=tuple(d.get("trusted_to") or ()),
        reveal={k: frozenset(v) for k, v in (d.get("reveal") or {}).items()},
        require_token=frozenset(d.get("require_token") or ()), ask_over=ask)


def parse(data: Any) -> Policy:
    d = _only("policy", data, {"version", "settings", "servers", "agents", "tools", "flows"})
    if d.get("version") != 1:
        raise PolicyError("policy: version must be 1")
    settings = _only("settings", d.get("settings"), {"approval_timeout_s", "session_idle_s"})
    servers = {}
    for name, raw in (d.get("servers") or {}).items():
        s = _only(f"servers.{name}", raw, {"command", "args", "env", "url"})
        if bool(s.get("command")) == bool(s.get("url")):
            raise PolicyError(f"servers.{name}: give either command or url")
        if "." in name:
            raise PolicyError(f"servers.{name}: no dots in server names")
        servers[name] = Upstream(s.get("command"), tuple(map(str, s.get("args") or ())),
                                 {k: str(v) for k, v in (s.get("env") or {}).items()}, s.get("url"))
    agents = {}
    for name, raw in (d.get("agents") or {}).items():
        a = _only(f"agents.{name}", raw, {"allow", "token_sha256", "calls_per_minute", "records_per_session"})
        agents[name] = Agent(tuple(a.get("allow") or ()), a.get("token_sha256"),
                             int(a.get("calls_per_minute", 60)), int(a.get("records_per_session", 100)))
    if not agents:
        raise PolicyError("policy: no agents defined")
    tools = {name: _tool(name, raw) for name, raw in (d.get("tools") or {}).items()}
    labels = set().union(*(t.brings for t in tools.values())) if tools else set()
    flows = []
    for i, raw in enumerate(d.get("flows") or ()):
        f = _only(f"flows[{i}]", raw, {"name", "session_has", "action"})
        has = frozenset(f.get("session_has") or ())
        if not has or has - labels:
            raise PolicyError(f"flows[{i}]: no tool brings {', '.join(sorted(has - labels)) or 'any label'}")
        flows.append(Flow(str(f.get("name", f"flow-{i}")), has, _choice(f"flows[{i}].action", f.get("action", "deny"), ("deny", "ask"))))
    return Policy(agents, tools, tuple(flows), servers, **settings)


def load(path: Path) -> Policy:
    return parse(yaml.safe_load(path.read_text()))
