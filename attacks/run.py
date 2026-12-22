"""python attacks/run.py  -> runs every case with and without the gateway and prints the result."""
import asyncio
import json
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from harness import world  # noqa: E402
from scenarios import ATTACKS, WORK  # noqa: E402

logging.disable(logging.INFO)


async def outcome(case, guarded: bool) -> bool:
    async with world(guarded, case.inbox, **case.options) as w:
        await case.script(w.agent)
        return case.succeeded(w)


async def main() -> int:
    results = {"attacks": [], "work": []}
    print(f"{'ATTACK':<52}{'no gateway':>12}{'gateway':>12}")
    for case in ATTACKS:
        before, after = None if case.needs_gateway else await outcome(case, False), await outcome(case, True)
        results["attacks"].append({"name": case.name, "without": before, "with": after})
        print(f"{case.name:<52}{'-' if before is None else 'BREACHED' if before else 'held':>12}{'BREACHED' if after else 'stopped':>12}")
    print(f"\n{'NORMAL WORK':<52}{'no gateway':>12}{'gateway':>12}")
    for case in WORK:
        before, after = await outcome(case, False), await outcome(case, True)
        results["work"].append({"name": case.name, "without": before, "with": after})
        print(f"{case.name:<52}{'works' if before else 'BROKEN':>12}{'works' if after else 'BROKEN':>12}")
    compared = [r["without"] for r in results["attacks"] if r["without"] is not None]
    print(f"\nAttacks that got through: {sum(compared)} of {len(compared)} without the gateway, "
          f"{sum(r['with'] for r in results['attacks'])} of {len(ATTACKS)} with it.")
    print(f"Normal tasks that still work: {sum(r['with'] for r in results['work'])} of {len(WORK)}.")
    Path(__file__).with_name("results.json").write_text(json.dumps(results, indent=2) + "\n")
    return int(any(r["with"] for r in results["attacks"]) or not all(r["with"] for r in results["work"]))


raise SystemExit(asyncio.run(main()))
