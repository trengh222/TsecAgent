# -*- coding: utf-8 -*-
"""P1 子代理与影子模式单测（不联网、不调 LLM）。"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from deepagent.subagents.base import BaseAgent
from deepagent.subagents.orchestrator import Orchestrator
from deepagent.subagents.recon import ReconAgent
from deepagent.subagents.validator import ValidatorAgent
from deepagent.subagents import shadow
from deepagent.runtime.contracts import STATUS_FAILED, STATUS_OK, TaskSpec


def _state(findings=None, target="http://t.example"):
    return SimpleNamespace(
        session_id="s1",
        current_goal=target + "/",
        current_tasks=[],
        planner=SimpleNamespace(surface={"target": target}, findings=list(findings or []),
                                shadow_stats={}),
    )


def test_recon_plan_from_tree(monkeypatch):
    from deepagent import tree as tree_mod

    tree = {
        "entries": [{"id": "e1", "method": "GET", "path": "/api/users", "auth": False},
                    {"id": "e2", "method": "GET", "path": "/admin", "auth": True}],
        "sinks": [],
        "coverage": {"e1": "unverified", "e2": "unverified"},
    }
    monkeypatch.setattr(tree_mod, "load", lambda sid: tree)
    monkeypatch.setattr(tree_mod, "next_tasks",
                        lambda t, origin="", limit=4: [{
                            "tool": "http_request",
                            "arguments": {"method": "GET", "url": origin + "/api/users",
                                          "session": "anon"},
                            "description": "覆盖未鉴权入口 /api/users"}])
    tasks = ReconAgent().plan(_state(), limit=2)
    assert len(tasks) == 1
    assert tasks[0].agent == "recon"
    assert tasks[0].arguments["url"] == "http://t.example/api/users"


def test_recon_fallback_uses_surface_routes(monkeypatch):
    from deepagent import tree as tree_mod

    monkeypatch.setattr(tree_mod, "load", lambda sid: {})
    state = _state()
    state.planner.surface = {"target": "http://t.example", "routes": [
        {"url": "http://t.example/a", "status": 200, "method": "GET"},
        {"url": "/b", "status": 404, "method": "GET"},
        {"url": "/c", "status": 200, "method": "GET"},
    ]}
    tasks = ReconAgent().plan(state, limit=3)
    assert [t.arguments["url"] for t in tasks] == ["http://t.example/a",
                                                   "http://t.example/c"]


def test_validator_plan_skips_verified_and_missing_url():
    findings = [
        {"id": "F-1", "status": "CONFIRMED", "evidence": {"entry": {"url": "http://t.example/a.php"}}},
        {"id": "F-2", "status": "CONFIRMED", "verification": [{"kind": "replay"}],
         "evidence": {"entry": {"url": "http://t.example/b.php"}}},
        {"id": "F-3", "status": "REFUTED", "evidence": {"entry": {"url": "http://t.example/c.php"}}},
        {"id": "F-4", "status": "SURVIVED", "evidence": {}},
    ]
    tasks = ValidatorAgent().plan(_state(findings), limit=3)
    assert [t.goal.split()[1] for t in tasks] == ["F-1"]
    assert tasks[0].arguments["url"] == "http://t.example/a.php"


def test_orchestrator_dedupes_and_limits():
    class A(BaseAgent):
        name = "a"

        def plan(self, state, *, limit=3):
            return [TaskSpec(goal="1", agent="a", tool="http_request",
                             arguments={"method": "GET", "url": "http://t/x"}),
                    TaskSpec(goal="2", agent="a", tool="http_request",
                             arguments={"method": "GET", "url": "http://t/y"})]

    class B(BaseAgent):
        name = "b"

        def plan(self, state, *, limit=3):
            return [TaskSpec(goal="3", agent="b", tool="http_request",
                             arguments={"method": "GET", "url": "http://t/x"})]

    plan = Orchestrator([A(), B()]).plan(_state(), limit=5)
    assert len(plan) == 2
    assert {p["agent"] for p in plan} == {"a"}


def test_shadow_compare_numbers():
    legacy = [{"tool": "http_request", "arguments": {"method": "GET", "url": "http://t/a?x=1"}},
              {"tool": "http_request", "arguments": {"method": "GET", "url": "http://t/b"}}]
    planned = [{"tool": "http_request", "arguments": {"method": "GET", "url": "http://t/a"}},
               {"tool": "confirm_sqli", "arguments": {"url": "http://t/c"}}]
    st = shadow.compare(legacy, planned)
    assert st["legacy_tasks"] == 2
    assert st["shadow_tasks"] == 2
    assert st["overlap"] == 1
    assert st["overlap_rate"] == 0.333
    assert st["only_shadow"][0].startswith("confirm_sqli")


def test_record_shadow_writes_stats_without_touching_tasks(monkeypatch):
    from deepagent import tree as tree_mod

    monkeypatch.setattr(tree_mod, "load", lambda sid: {})
    state = _state()
    state.current_tasks = [{"tool": "http_request", "arguments": {"url": "http://t.example/a"}}]
    stats = shadow.record_shadow(object(), state)
    assert stats is not None
    assert state.planner.shadow_stats == stats
    assert len(state.current_tasks) == 1


def test_base_agent_handle_uses_gateway():
    class GW:
        async def call(self, tool, args, timeout=None):
            return {"ok": True, "output": {"status": 200}, "elapsed_ms": 12}

    class AG(BaseAgent):
        name = "g"
        tools = ["http_request"]

    res = asyncio.run(AG(GW()).handle(TaskSpec(goal="x", tool="http_request",
                                               arguments={"url": "http://t"})))
    assert res.status == STATUS_OK
    assert res.elapsed_ms == 12

    res2 = asyncio.run(AG(GW()).handle(TaskSpec(goal="x", tool="execute_shell",
                                                arguments={})))
    assert res2.status == STATUS_FAILED
    assert "不在" in res2.error
