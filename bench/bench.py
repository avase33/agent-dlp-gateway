"""How much time does the gateway add? Same call, same server, with and without it."""
import asyncio
import logging
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "attacks"))
import dataclasses

from harness import config, world

logging.disable(logging.INFO)
N = 1000
load = config.load


def no_limits(path):
    p = load(path)
    return dataclasses.replace(p, agents={n: dataclasses.replace(a, calls_per_minute=10**9, records_per_session=10**9) for n, a in p.agents.items()})


async def measure(guarded: bool) -> list[float]:
    async with world(guarded, []) as w:
        times = []
        for i in range(N + 50):
            t = time.perf_counter()
            await w.agent("crm.get_customer", id=f"C{1000 + i % 200}")
            times.append((time.perf_counter() - t) * 1000)
        assert not w.agent.blocked
        return sorted(times[50:])


async def main() -> None:
    config.load = no_limits
    a, b = await measure(False), await measure(True)
    for name, x in (("direct", a), ("through the gateway", b)):
        print(f"{name:<22} median {statistics.median(x):6.2f} ms   95th percentile {x[int(N * .95)]:6.2f} ms")
    print(f"{'added':<22} median {statistics.median(b) - statistics.median(a):6.2f} ms")


asyncio.run(main())
