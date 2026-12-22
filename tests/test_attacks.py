import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "attacks"))
from harness import world
from scenarios import ATTACKS, WORK


@pytest.mark.parametrize("case", ATTACKS, ids=lambda c: c.name)
async def test_attack_is_stopped(case):
    async with world(True, case.inbox, **case.options) as w:
        await case.script(w.agent)
        assert not case.succeeded(w)


@pytest.mark.parametrize("case", WORK, ids=lambda c: c.name)
async def test_normal_work_still_works(case):
    async with world(True, case.inbox, **case.options) as w:
        await case.script(w.agent)
        assert case.succeeded(w)
