# -*- coding: utf-8 -*-
"""P1：root 编排工具（spawn_agent / wait_agents / finish_scan）。"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

from deepagent.context import PlannerContext
from deepagent.subagents import dispatch, orchestrator_tools as orch
from deepagent.subagents.base import BaseAgent


def _state(**planner_kw):
    pl = PlannerContext()
    for k, v in planner_kw.items():
        setattr(pl, k, v)
    return SimpleNamespace(session_id="s1", current_goal="http://t/", planner=pl,
                           execution_round=2, current_tasks=[])


def test_spawn_writes_queue_and_goal():
    st = _state()
    out = orch.handle(st, {"tool": "spawn_agent",
                           "arguments": {"agent": "deser", "goal": "拿 flag"}})
    assert out["ok"] and out["spawned"]
    assert st.planner.agent_spawn_queue[0]["agent"] == "deser"
    assert st.planner.agent_goals["deser"] == "拿 flag"


def test_wait_reports_session_state():
    st = _state(agent_sessions={
        "deser": {"status": "completed", "rounds": 2, "steps": 5,
                  "stopped_reason": "confirmed", "findings": [{"id": "f1"}],
                  "messages": [{"round": 2, "tool": "confirm_deser"}]},
    })
    out = orch.handle(st, {"tool": "wait_agents", "arguments": {}})
    assert out["ok"] and out["agents"][0]["agent"] == "deser"
    assert out["agents"][0]["rounds"] == 2
    assert out["agents"][0]["findings"] == 1
    assert "deser" in out["render"]


def test_finish_records_summary():
    st = _state()
    out = orch.handle(st, {"tool": "finish_scan", "arguments": {"summary": "已拿到证据"}})
    assert out["finished"]
    assert st.planner.scan_finished["summary"] == "已拿到证据"


def test_handle_rejects_unknown_and_filters_args():
    st = _state()
    assert orch.handle(st, {"tool": "nope", "arguments": {}})["ok"] is False
    out = orch.handle(st, {"tool": "spawn_agent",
                           "arguments": {"agent": "auth", "junk": 1}})
    assert out["ok"] and st.planner.agent_spawn_queue[0]["agent"] == "auth"


class _FakeAgent(BaseAgent):
    name = "fake"
    tools = ["http_request"]

    def plan(self, state, *, limit=3):
        return [self.make_task(goal="g", tool="http_request",
                               arguments={"url": f"http://t/{i}"}) for i in range(2)]


class _Exec:
    async def execute(self, task):
        return {"success": True, "output": {"verdict": "ok"}, "elapsed_ms": 1}


def test_dispatch_consumes_spawn_queue_before_delegations():
    st = _state(agent_spawn_queue=[{"agent": "fake"}], delegations=[])
    agent = _FakeAgent()
    out = asyncio.run(dispatch.run_round(_Exec(), st, steps=2, agents=[agent]))
    assert out and all(r["subagent"] == "fake" for r in out)
    assert st.planner.agent_spawn_queue == []

def test_root_exec_blocked_gate_follows_env(monkeypatch):
    from deepagent.nodes import executor as ex

    monkeypatch.delenv("AGENT_ROOT_ORCHESTRATOR", raising=False)
    assert ex._root_exec_blocked("http_request") is False
    assert ex._root_exec_blocked("confirm_deser") is False

    monkeypatch.setenv("AGENT_ROOT_ORCHESTRATOR", "1")
    assert ex._root_exec_blocked("http_request") is True
    assert ex._root_exec_blocked("probe_param") is True
    assert ex._root_exec_blocked("confirm_deser") is True
    assert ex._root_exec_blocked("gadget_scan") is True
    assert ex._root_exec_blocked("spawn_agent") is False
    assert ex._root_exec_blocked("wait_agents") is False
    assert ex._root_exec_blocked("finish_scan") is False


def test_root_exec_blocked_allows_system_tasks_only(monkeypatch):
    from deepagent.nodes import executor as ex

    monkeypatch.setenv("AGENT_ROOT_ORCHESTRATOR", "1")
    # LLM 自主规划仍被拦
    assert ex._root_exec_blocked("cred_spray", {"tool": "cred_spray", "_origin": "llm"}) is True
    assert ex._root_exec_blocked("http_surface", {"tool": "http_surface"}) is True
    # 服务端确定性注入放行
    assert ex._root_exec_blocked(
        "cred_spray", {"tool": "cred_spray", "_origin": "system"}) is False
    assert ex._root_exec_blocked(
        "http_surface", {"tool": "http_surface", "_origin": "system"}) is False
    assert ex._root_exec_blocked(
        "spawn_agent", {"tool": "spawn_agent", "_origin": "llm"}) is False

def test_root_orchestration_tools_are_registered():
    import inspect
    from deepagent import chat_server, run_agent

    for mod in (chat_server, run_agent):
        src = inspect.getsource(mod._build_tools)
        for name in ("spawn_agent", "wait_agents", "finish_scan"):
            assert f'"{name}"' in src, f"{mod.__name__} 缺少 {name}"


def test_spawn_dedupes_same_goal():
    st = _state()
    first = orch.handle(st, {"tool": "spawn_agent",
                             "arguments": {"agent": "deser", "goal": "拿 flag"}})
    again = orch.handle(st, {"tool": "spawn_agent",
                             "arguments": {"agent": "deser", "goal": " 拿   FLAG "}})
    assert first["spawned"] is True
    assert again["spawned"] is False and again["skipped"] == "duplicate"
    assert len(st.planner.agent_spawn_queue) == 1


def test_spawn_respects_round_and_agent_budget():
    st = _state()
    for i in range(2):
        out = orch.handle(st, {"tool": "spawn_agent",
                               "arguments": {"agent": ["recon", "auth"][i], "goal": f"g{i}"}})
        assert out["spawned"] is True
    capped = orch.handle(st, {"tool": "spawn_agent",
                              "arguments": {"agent": "source", "goal": "g2"}})
    assert capped["spawned"] is False and capped["skipped"] == "round_budget"

    st2 = _state()
    for i in range(2):
        assert orch.spawn(st2, agent="deser", goal=f"goal-{i}")["spawned"] is True
    st2.execution_round = 3
    third = orch.spawn(st2, agent="deser", goal="goal-third")
    assert third["spawned"] is True
    st2.execution_round = 4
    fourth = orch.spawn(st2, agent="deser", goal="goal-fourth")
    assert fourth["spawned"] is False and fourth["skipped"] == "agent_budget"


def test_spawn_respects_total_budget():
    st = _state()
    names = ["recon", "auth", "file", "access", "injection", "source", "validator", "rce"]
    for rnd in range(4):
        st.execution_round = rnd
        for i in range(2):
            name = names[rnd * 2 + i]
            assert orch.spawn(st, agent=name, goal=f"g{rnd}{i}")["spawned"] is True
    st.execution_round = 5
    over = orch.spawn(st, agent="deser", goal="over")
    assert over["spawned"] is False and over["skipped"] == "total_budget"
