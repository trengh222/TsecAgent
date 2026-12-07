"""S5 同轮暂停/恢复（interaction.py + pause 节点）的单元测试。"""
import asyncio
import os

import pytest

from deepagent import interaction
from deepagent.context import DeepAgentState, PlannerContext
from deepagent.nodes.reflector import ReflectorMixin


def _state(questions=None) -> DeepAgentState:
    st = DeepAgentState()
    st.execution_round = 2
    if questions:
        st.planner.user_questions = [dict(q) for q in questions]
    return st


class _Dummy(ReflectorMixin):
    def __init__(self, session_id="s1"):
        self.steering = []
        self.session_id = session_id
        self.max_iterations = 5


def test_deliver_without_slot_returns_false():
    interaction.reset()
    assert interaction.deliver("nope", "Q1", "x") is False
    assert interaction.has_slot("nope") is False


def test_wait_then_deliver_returns_answer():
    interaction.reset()

    async def _run():
        task = asyncio.ensure_future(
            interaction.wait("s1", [{"id": "Q1", "status": "pending"}], timeout=5)
        )
        await asyncio.sleep(0.02)
        assert interaction.has_slot("s1") is True
        assert interaction.pending("s1")[0]["id"] == "Q1"
        assert interaction.deliver("s1", "Q1", "admin/12345") is True
        return await task

    payload = asyncio.run(_run())
    assert payload["qid"] == "Q1"
    assert payload["answer"] == "admin/12345"
    assert interaction.has_slot("s1") is False


def test_timeout_raises_and_clears_slot():
    interaction.reset()

    async def _run():
        with pytest.raises(asyncio.TimeoutError):
            await interaction.wait("s2", [{"id": "Q1"}], timeout=0.05)
        assert interaction.has_slot("s2") is False

    asyncio.run(_run())


def test_close_cancels_waiting():
    interaction.reset()

    async def _run():
        task = asyncio.ensure_future(interaction.wait("s3", [{"id": "Q1"}], timeout=5))
        await asyncio.sleep(0.02)
        interaction.close("s3")
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_run())


def test_should_continue_pauses_when_question_pending(monkeypatch):
    monkeypatch.setenv("INTERACTIVE_PAUSE", "1")
    st = _state([{"id": "Q1", "status": "pending", "question": "给个账号"}])
    dummy = _Dummy()
    assert dummy._should_continue(st) == "pause"


def test_should_continue_not_pause_when_disabled(monkeypatch):
    monkeypatch.setenv("INTERACTIVE_PAUSE", "0")
    st = _state([{"id": "Q1", "status": "pending"}])
    dummy = _Dummy()
    # 关闭同轮暂停后不能再返回 pause（落回原有的轮次/收口语义）
    assert dummy._should_continue(st) != "pause"


def test_should_continue_no_pause_when_no_questions():
    st = _state([])
    dummy = _Dummy()
    assert dummy._should_continue(st) != "pause"


def test_pause_node_skips_without_session():
    interaction.reset()
    st = _state([{"id": "Q1", "status": "pending"}])
    dummy = _Dummy(session_id="")
    out = asyncio.run(dummy._pause_node(st))
    assert out["planner"].pause_state == "skip"


def test_pause_node_applies_answer_and_resumes():
    interaction.reset()
    st = _state([{"id": "Q1", "status": "pending", "question": "后台账号"}])
    dummy = _Dummy(session_id="s9")

    async def _run():
        task = asyncio.ensure_future(dummy._pause_node(st))
        await asyncio.sleep(0.02)
        assert interaction.deliver("s9", "Q1", "账号 admin 密码 12345") is True
        return await task

    out = asyncio.run(_run())
    planner = out["planner"]
    assert planner.pause_state == "resumed"
    assert planner.pause_count == 1
    q = planner.user_questions[0]
    assert q["status"] == "answered"
    assert "12345" in str(q.get("answer") or "")
    # 回答里的凭据必须变成结构化事实
    assert any(str(c.get("pass")) == "12345" for c in planner.credentials)
    assert any("Q1" in s for s in dummy.steering)
    assert not planner.stop_reason


def test_pause_node_timeout_sets_blocked(monkeypatch):
    interaction.reset()
    monkeypatch.setenv("INTERACTIVE_PAUSE_SECONDS", "30")
    st = _state([{"id": "Q1", "status": "pending"}])
    dummy = _Dummy(session_id="s10")

    async def _run():
        return await asyncio.wait_for(dummy._pause_node(st), timeout=2)

    # 把等待时间缩到极短，避免测试跑 30s
    monkeypatch.setattr(interaction, "timeout_seconds", lambda: 0.05)
    out = asyncio.run(_run())
    planner = out["planner"]
    assert planner.pause_state == "timeout"
    assert planner.stop_reason == "blocked_by_user"


def test_after_pause_router():
    st = _state()
    st.planner.pause_state = "resumed"
    assert _Dummy()._after_pause(st) == "resume"
    st.planner.pause_state = "timeout"
    assert _Dummy()._after_pause(st) == "timeout"


def test_max_pauses_env(monkeypatch):
    monkeypatch.setenv("INTERACTIVE_MAX_PAUSES", "5")
    assert interaction.max_pauses() == 5
    monkeypatch.setenv("INTERACTIVE_MAX_PAUSES", "bad")
    assert interaction.max_pauses() == 3
