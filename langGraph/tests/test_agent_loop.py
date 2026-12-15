# -*- coding: utf-8 -*-
"""P0：子代理独立循环（AgentSession + BaseAgent.run）单元测试。"""
from __future__ import annotations

import asyncio

from deepagent.runtime.contracts import STATUS_OK
from deepagent.subagents.base import BaseAgent, task_key
from deepagent.subagents.session import TERMINAL, session_of


class _Planner:
    surface = {}
    source_audit = {}
    findings = []


class _State:
    def __init__(self):
        self.planner = _Planner()
        self.session_id = "sess-1"
        self.current_goal = "http://t/"


class _Gateway:
    """按调用序号返回预置结果；同时记录收到的参数。"""

    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    async def call(self, tool, arguments, timeout=None):
        self.calls.append(dict(arguments))
        out = self.results.pop(0) if self.results else {"ok": True, "output": {"verdict": "ok"}}
        return out


class _Agent(BaseAgent):
    name = "fake"
    tools = ["http_request"]

    def __init__(self, gateway, per_round=2):
        super().__init__(gateway)
        self.per_round = per_round
        self.plan_calls = 0

    def plan(self, state, *, limit=3):
        self.plan_calls += 1
        n = min(self.per_round, limit)
        return [
            self.make_task(goal=f"g{i}", tool="http_request",
                           arguments={"url": f"http://t/p{self.plan_calls}/{i}"})
            for i in range(n)
        ]


def _run(agent, state, **kw):
    return asyncio.run(agent.run(state, **kw))


def test_run_two_rounds_two_steps_each():
    gw = _Gateway([{"ok": True, "output": {"verdict": "ok"}} for _ in range(4)])
    agent = _Agent(gw)
    out = _run(agent, _State(), max_rounds=2, max_steps_per_round=2)
    assert out["rounds"] == 2
    assert out["steps"] == 4
    assert len(out["results"]) == 4
    assert out["stop_reason"] == "rounds_exhausted"
    assert "rounds=2" in out["report"]


def test_confirmed_stops_agent_immediately():
    gw = _Gateway([{"ok": True, "output": {
        "verdict": "confirmed", "vuln_type": "反序列化",
        "url": "http://t/x", "evidence": "marker hit",
    }}])
    agent = _Agent(gw)
    out = _run(agent, _State(), max_rounds=2, max_steps_per_round=2)
    assert out["stop_reason"] == "confirmed"
    assert len(out["results"]) == 1
    assert out["findings"], "confirmed 结论必须由代理带出来"
    assert out["session"]["status"] == "completed"


def test_no_progress_stops_after_first_round():
    gw = _Gateway([{"ok": False, "output": None, "error": "boom"} for _ in range(2)])
    agent = _Agent(gw)
    out = _run(agent, _State(), max_rounds=2, max_steps_per_round=2)
    assert out["stop_reason"] == "no_progress"
    assert out["steps"] == 2
    assert out["session"]["status"] == "stopped"


def test_tried_tasks_are_not_repeated():
    state = _State()
    gw = _Gateway([])
    agent = _Agent(gw)
    sess = session_of(state.planner, agent.name)
    sess.tried[task_key(agent.make_task(goal="g", tool="http_request",
                                        arguments={"url": "http://t/p1/0"}))] = 2
    state.planner.agent_sessions[agent.name] = sess.to_dict()
    out = _run(agent, state, max_rounds=1, max_steps_per_round=1)
    assert out["stop_reason"] == "no_plan"
    assert out["results"] == []
    assert gw.calls == []


def test_second_activation_gets_fresh_step_budget():
    gw = _Gateway([{"ok": True, "output": {"verdict": "ok"}} for _ in range(4)])
    agent = _Agent(gw)
    state = _State()
    first = _run(agent, state, max_rounds=1, max_steps_per_round=2, max_steps_total=2)
    assert len(first["results"]) == 2
    second = _run(agent, state, max_rounds=1, max_steps_per_round=2, max_steps_total=2)
    assert len(second["results"]) == 2, "第二次激活要拿到新的步数预算"


def test_second_activation_resets_round_budget():
    gw = _Gateway([{"ok": True, "output": {"verdict": "ok"}} for _ in range(4)])
    agent = _Agent(gw)
    state = _State()
    first = _run(agent, state, max_rounds=1, max_steps_per_round=2)
    assert first["stop_reason"] == "rounds_exhausted"
    second = _run(agent, state, max_rounds=1, max_steps_per_round=2)
    assert second["results"], "第二次激活应重新获得轮次预算"
    assert second["session"]["status"] == "running" or second["stop_reason"]
    assert second["session"]["status"] not in TERMINAL or second["results"]


def test_task_key_separates_gadget_payloads():
    """回归：confirm_deser 同一 URL、不同 payload 是不同任务。

    2026-12-13 24310：URL 级去重把第 3 个 gadget 候选判成“已试 2 次”，
    候选再也不执行，升级链路卡死。
    """
    agent = _Agent(_Gateway([]))
    a = agent.make_task(goal="g", tool="confirm_deser",
                        arguments={"url": "http://t/api/list", "method": "POST",
                                   "payload": 'O:1:"A":0:{}'})
    b = agent.make_task(goal="g", tool="confirm_deser",
                        arguments={"url": "http://t/api/list", "method": "POST",
                                   "payload": 'O:1:"B":0:{}'})
    c = agent.make_task(goal="g", tool="confirm_deser",
                        arguments={"url": "http://t/api/list", "method": "POST",
                                   "payload": 'O:1:"A":0:{}'})
    assert task_key(a) != task_key(b), "不同 payload 必须各自计次"
    assert task_key(a) == task_key(c), "同一 payload 仍要能去重"
    plain = agent.make_task(goal="g", tool="http_request",
                            arguments={"url": "http://t/x"})
    plain2 = agent.make_task(goal="g", tool="http_request",
                             arguments={"url": "http://t/x", "session": "auth"})
    assert task_key(plain) == task_key(plain2), "没有 payload 的工具保持 URL 级去重"
