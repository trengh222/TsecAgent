"""暂停时回放已存回答：前端常常在 question 事件到达时就答了，
等 pause 打开时没人再发 —— 于是图白等 30 分钟。"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from deepagent import interaction  # noqa: E402


def test_wait_replays_stored_answer():
    interaction.reset()
    interaction.set_answer_lookup(lambda qid: "允许" if qid == "Q1" else "")
    try:
        got = asyncio.run(interaction.wait("sid-replay", [{"id": "Q1"}], timeout=5))
    finally:
        interaction.reset()
        interaction.set_answer_lookup(None)
    assert got == {"qid": "Q1", "answer": "允许"}


def test_wait_without_stored_answer_still_times_out():
    interaction.reset()
    interaction.set_answer_lookup(lambda qid: "")
    try:
        asyncio.run(interaction.wait("sid-noanswer", [{"id": "Q1"}], timeout=0.05))
    except asyncio.TimeoutError:
        pass
    else:
        raise AssertionError("should time out")
    finally:
        interaction.reset()
        interaction.set_answer_lookup(None)
