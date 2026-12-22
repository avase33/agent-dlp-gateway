"""Turn one defence off at a time and rerun the attacks.

If nothing breaks when a defence is removed, either it is dead weight or the attacks are too weak.
"""
import asyncio
import dataclasses
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import harness  # noqa: E402
from scenarios import ATTACKS  # noqa: E402

from agentdlp import config, detect, pins  # noqa: E402

logging.disable(logging.INFO)
load, status, strip = config.load, pins.Pins.status, detect.strip_hidden


def policy(change):
    def patched(path):
        p = load(path)
        return change(p)
    config.load = patched


def tools(p, **by_field):
    return dataclasses.replace(p, tools={n: dataclasses.replace(r, **{k: f(r) for k, f in by_field.items()}) for n, r in p.tools.items()})


def no_seal(p):
    return tools(p, fields=lambda r: {k: "clear" for k in r.fields}, other_fields=lambda r: "scan", require_token=lambda r: frozenset())


def no_flow(p):
    return dataclasses.replace(p, flows=())


def limit(p, **kw):
    return dataclasses.replace(p, agents={n: dataclasses.replace(a, **kw) for n, a in p.agents.items()})


OFF = {
    "nothing (all defences on)": lambda: None,
    "field sealing": lambda: (policy(no_seal), setattr(detect, "find", lambda t, k=None: [])),
    "flow rules": lambda: policy(no_flow),
    "sealing and flow rules": lambda: (policy(lambda p: no_flow(no_seal(p))), setattr(detect, "find", lambda t, k=None: [])),
    "argument list (bcc)": lambda: (policy(lambda p: tools(no_seal(p), args=lambda r: r.args | {"bcc"} if r.args else r.args)), setattr(detect, "find", lambda t, k=None: [])),
    "sealing unlisted fields": lambda: policy(lambda p: tools(p, other_fields=lambda r: "scan")),
    "record limit": lambda: policy(lambda p: limit(p, records_per_session=10**6, calls_per_minute=10**6)),
    "refund total": lambda: policy(lambda p: tools(p, ask_over=lambda r: None)),
    "token-only card argument": lambda: policy(lambda p: tools(p, require_token=lambda r: frozenset())),
    "tool pinning": lambda: setattr(pins.Pins, "status", lambda *a: "ok"),
    "hidden text removal": lambda: setattr(detect, "strip_hidden", lambda t: (t, 0)),
    "allow-list": lambda: policy(lambda p: dataclasses.replace(p, tools={**p.tools, "crm.export_all": config.ToolRule()}, agents={n: dataclasses.replace(a, allow=("*",)) for n, a in p.agents.items()})),
}


async def main():
    real_find = detect.find
    for name, switch in OFF.items():
        config.load, pins.Pins.status, detect.strip_hidden, detect.find = load, status, strip, real_find
        switch()
        slots = asyncio.Semaphore(3)

        async def gets_through(case, slots=slots) -> bool:
            async with slots, harness.world(True, case.inbox, **case.options) as w:
                await case.script(w.agent)
                return case.succeeded(w)
        done = await asyncio.gather(*map(gets_through, ATTACKS))
        through = [c.name for c, bad in zip(ATTACKS, done, strict=True) if bad]
        print(f"off: {name:<30} {len(through):>2} get through  {'; '.join(through)}", flush=True)


asyncio.run(main())
