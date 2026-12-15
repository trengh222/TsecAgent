# -*- coding: utf-8 -*-
"""子代理运行时（P5）：代理自己执行任务并回写 AgentResult。"""
from types import SimpleNamespace

import pytest

from deepagent.nodes.executor import _route_execute
from deepagent.subagents import runtime


class _FakeExecutor:
    """模拟 MetaToolExecutor：call 是代理网关，execute 是旧路径。"""

    timeout = 30

    def __init__(self, output=None):
        self.output = output or {"status": 200, "text": "ok"}
        self.called = []
        self.executed = []

    async def call(self, tool, args, timeout=None):
        self.called.append((tool, args))
        return {"ok": True, "output": self.output, "elapsed_ms": 5}

    async def execute(self, task):
        self.executed.append(task)
        return {"success": True, "output": {"fallback": True}}


def _state():
    return SimpleNamespace(planner=SimpleNamespace(subagent_results=[]))


@pytest.mark.asyncio
async def test_runtime_executes_through_agent():
    ex = _FakeExecutor()
    st = _state()
    out = await runtime.execute(ex, {
        "agent": "auth", "tool": "login_session", "source": "subagent",
        "arguments": {"login_url": "http://t/login"},
    }, timeout=10, state=st)
    assert out and out["success"] is True
    assert out["agent_result"]["agent"] == "auth"
    assert ex.executed and ex.executed[0]["tool"] == "login_session"
    assert len(st.planner.subagent_results) == 1


@pytest.mark.asyncio
async def test_runtime_rejects_tool_outside_allowlist():
    ex = _FakeExecutor()
    out = await runtime.execute(ex, {
        "agent": "auth", "tool": "http_fuzz", "source": "subagent",
        "arguments": {},
    }, state=_state())
    assert out is None
    assert not ex.called


@pytest.mark.asyncio
async def test_runtime_unknown_agent_returns_none():
    out = await runtime.execute(_FakeExecutor(), {
        "agent": "nobody", "tool": "http_request", "source": "subagent",
        "arguments": {},
    }, state=_state())
    assert out is None


@pytest.mark.asyncio
async def test_runtime_collects_agent_next_tasks():
    st = _state()
    st.planner.subagent_next = []
    payload = {
        "agent": "deser",
        "next": [{"tool": "confirm_deser", "arguments": {"url": "http://t/x"},
                  "goal": "验证反序列化", "agent": "deser"}],
    }
    runtime._remember(st, payload)
    assert len(st.planner.subagent_next) == 1
    assert st.planner.subagent_next[0]["tool"] == "confirm_deser"
    assert st.planner.subagent_next[0]["source"] == "subagent"


@pytest.mark.asyncio
async def test_route_execute_keeps_legacy_path():
    ex = _FakeExecutor()
    task = {"tool": "http_request", "arguments": {"url": "http://t"}}
    out = await _route_execute(ex, task, timeout=5, state=_state())
    assert out["output"] == {"fallback": True}
    assert ex.executed and not ex.called


@pytest.mark.asyncio
async def test_route_execute_falls_back_when_runtime_errors(monkeypatch):
    async def _boom(*a, **kw):
        raise RuntimeError("runtime down")

    monkeypatch.setattr(runtime, "execute", _boom)
    ex = _FakeExecutor()
    task = {"agent": "deser", "tool": "confirm_deser", "source": "subagent",
            "arguments": {"url": "http://t"}}
    out = await _route_execute(ex, task, timeout=5, state=_state())
    assert out["output"] == {"fallback": True}
