# -*- coding: utf-8 -*-
"""P3：goal → TaskSpec —— root 用 GoalSpec.steps 把目标拆成显式工具调用。

子代理是确定性 planner，读不懂自由文本；root 是链路里唯一的 LLM，它能给出
``[{"tool": "...", "arguments": {...}}]``。两者用 ``planner.agent_steps`` 交接：
dispatch 派发时挂上，代理下一轮先跑这些步骤，跑完清理。
"""
from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deepagent.subagents import dispatch, orchestrator_tools, specs  # noqa: E402
from deepagent.subagents.base import BaseAgent  # noqa: E402


def _planner(**kw):
    base = dict(goal_specs={}, goal_spec_seq=0, agent_spawn_queue=[], agent_spawn_keys=[],
                agent_spawn_round={}, agent_spawn_counts={}, agent_goals={},
                agent_sessions={}, delegations=[], subagent_attempts={},
                agent_steps={})
    base.update(kw)
    return SimpleNamespace(**base)


def _state(pl, rnd=1):
    return SimpleNamespace(planner=pl, execution_round=rnd, session_id="s1",
                           current_goal="http://t/")


class _Gateway:
    def __init__(self):
        self.calls = []

    async def call(self, tool, arguments, timeout=None):
        self.calls.append((tool, dict(arguments)))
        return {"ok": True, "output": {"verdict": "ok"}}


class _NamedGateway(_Gateway):
    def names(self):
        return ["execute_python", "spawn_agent"]


class _NarrowActor(BaseAgent):
    name = "deser"
    tools = ["confirm_deser"]


class _Actor(BaseAgent):
    """只记录 plan 是否被调用；显式步骤应该完全替代第一轮计划。"""

    name = "deser"
    tools = ["execute_python", "confirm_deser"]

    def __init__(self, gateway):
        super().__init__(gateway)
        self.plans = 0

    def plan(self, state, *, limit=3):
        self.plans += 1
        return [self.make_task(goal="plan", tool="execute_python",
                               arguments={"code": "print('plan')"})]


class StepNormalizationTests(unittest.TestCase):
    def test_spawn_keeps_tool_steps_and_text_hints(self):
        pl = _planner()
        out = orchestrator_tools.spawn(
            _state(pl), agent="deser", goal="确认反序列化",
            steps=[{"tool": "confirm_deser", "arguments": {"url": "/api/list"}},
                   "先看基线"],
        )
        spec = specs.get(pl, out["spec_id"])
        self.assertEqual(spec["steps"][0]["tool"], "confirm_deser")
        self.assertEqual(spec["steps"][0]["arguments"], {"url": "/api/list"})
        self.assertEqual(spec["steps"][1], {"hint": "先看基线"})

    def test_spawn_caps_steps_and_drops_invalid(self):
        pl = _planner()
        steps = [{"tool": "execute_python", "arguments": {"code": str(i)}} for i in range(12)]
        steps += [{"nope": 1}, {"tool": ""}]
        out = orchestrator_tools.spawn(_state(pl), agent="deser", goal="g", steps=steps)
        spec = specs.get(pl, out["spec_id"])
        self.assertEqual(len(spec["steps"]), 8)


class ExplicitStepRunTests(unittest.TestCase):
    def test_explicit_step_replaces_first_plan(self):
        pl = _planner(agent_steps={"deser": [
            {"tool": "execute_python", "arguments": {"code": "print('go')"}},
            {"tool": "not_in_tools", "arguments": {}},
        ]})
        gw = _Gateway()
        agent = _Actor(gw)
        out = asyncio.run(agent.run(_state(pl), max_rounds=1, max_steps_per_round=2))
        self.assertEqual(gw.calls, [("execute_python", {"code": "print('go')"})])
        self.assertEqual(agent.plans, 0, "有显式步骤时不应调用代理自己的 plan")
        self.assertEqual(out["steps"], 1)
        self.assertEqual(pl.agent_steps["deser"], [], "执行过的步骤要出队")

    def test_explicit_step_allows_gateway_tool_outside_agent_tools(self):
        pl = _planner(agent_steps={"deser": [
            {"tool": "execute_python", "arguments": {"code": "print('go')"}},
            {"tool": "spawn_agent", "arguments": {}},
            {"tool": "not_in_tools", "arguments": {}},
        ]})
        gw = _NamedGateway()
        agent = _NarrowActor(gw)
        asyncio.run(agent.run(_state(pl), max_rounds=1, max_steps_per_round=3))
        self.assertEqual(gw.calls, [("execute_python", {"code": "print('go')"})],
                         "显式步骤可用网关普通工具；编排工具/未知工具仍丢弃")

    def test_autonomous_task_still_limited_to_agent_tools(self):
        pl = _planner()
        gw = _NamedGateway()
        agent = _NarrowActor(gw)
        task = agent.make_task(goal="x", tool="execute_python", arguments={})
        res = asyncio.run(agent.handle(task))
        self.assertFalse(res.ok)
        self.assertIn("不在", res.error)
        self.assertEqual(gw.calls, [])

    def test_falls_back_to_plan_when_steps_exhausted(self):
        pl = _planner(agent_steps={"deser": [
            {"tool": "execute_python", "arguments": {"code": "once"}},
        ]})
        gw = _Gateway()
        agent = _Actor(gw)
        asyncio.run(agent.run(_state(pl), max_rounds=2, max_steps_per_round=2))
        self.assertEqual(gw.calls[0], ("execute_python", {"code": "once"}))
        self.assertGreaterEqual(agent.plans, 1, "步骤用完后回落到代理计划")
        self.assertEqual(gw.calls[-1], ("execute_python", {"code": "print('plan')"}))


class FakeAgent:
    name = "deser"

    def __init__(self, pl, confirmed=False):
        self.pl = pl
        self.confirmed = confirmed
        self.seen = None
        self.gateway = None

    async def run(self, state, **kw):
        self.seen = dict(getattr(self.pl, "agent_steps", {}) or {})
        findings = [{"status": "CONFIRMED", "vuln_type": "反序列化"}] if self.confirmed else []
        return {"results": [{"success": True, "subagent": "deser",
                             "agent_result": {"findings": findings},
                             "output": {"verdict": "confirmed" if self.confirmed else "inconclusive"}}],
                "rounds": 1, "stop_reason": "confirmed" if self.confirmed else "no_plan",
                "report": "代理结论"}


class DispatchStepTests(unittest.TestCase):
    def test_dispatch_attaches_steps_then_clears(self):
        pl = _planner()
        spawned = orchestrator_tools.spawn(
            _state(pl), agent="deser", goal="确认反序列化",
            steps=[{"tool": "confirm_deser", "arguments": {"url": "/api/list"}}],
        )
        agent = FakeAgent(pl)
        asyncio.run(dispatch.run_round(object(), _state(pl), agents=[agent]))
        self.assertEqual(agent.seen, {"deser": [{"tool": "confirm_deser",
                                                 "arguments": {"url": "/api/list"}}]},
                         "代理执行时必须已经挂上 GoalSpec.steps")
        self.assertEqual(pl.agent_steps, {}, "执行完要清理，避免污染下一轮")
        self.assertEqual(specs.get(pl, spawned["spec_id"])["status"], "failed")

    def test_text_only_steps_are_not_attached(self):
        pl = _planner()
        orchestrator_tools.spawn(_state(pl), agent="deser", goal="g", steps=["先侦察"])
        agent = FakeAgent(pl)
        asyncio.run(dispatch.run_round(object(), _state(pl), agents=[agent]))
        self.assertEqual(agent.seen, {}, "纯文本步骤不执行、也不挂给代理")


class SchedulingAdviceTests(unittest.TestCase):
    """确定性代理读不懂 goal：没给 steps 要回 advice，wait 要提示 no_plan 的补救方式。"""

    def test_spawn_without_steps_returns_advice(self):
        pl = _planner()
        out = orchestrator_tools.spawn(_state(pl), agent="deser", goal="确认反序列化")
        self.assertTrue(out["spawned"])
        self.assertEqual(out["steps"], 0)
        self.assertIn("steps", out["advice"])
        self.assertIn("未给 steps", out["render"])

    def test_spawn_with_steps_has_no_advice(self):
        pl = _planner()
        out = orchestrator_tools.spawn(
            _state(pl), agent="deser", goal="确认反序列化",
            steps=[{"tool": "confirm_deser", "arguments": {"url": "/api/list"}}],
        )
        self.assertEqual(out["steps"], 1)
        self.assertEqual(out["advice"], "")

    def test_wait_renders_no_plan_hint(self):
        pl = _planner(agent_sessions={"deser": {
            "status": "stopped", "rounds": 1, "steps": 1, "stopped_reason": "no_plan",
            "findings": [], "messages": [{"round": 1, "note": "no_plan"}],
        }})
        out = orchestrator_tools.wait(_state(pl))
        self.assertEqual(out["agents"][0]["stop_reason"], "no_plan")
        self.assertIn("steps", out["agents"][0]["hint"])
        self.assertIn("no_plan", out["render"])

    def test_wait_shows_spec_next_hint_after_failure(self):
        pl = _planner()
        spec = specs.create(pl, "deser", "确认反序列化")
        specs.finish(pl, spec["id"], False, reason="no_plan")
        out = orchestrator_tools.wait(_state(pl))
        self.assertEqual(out["specs"][0]["status"], "failed")
        self.assertIn("parent=", out["specs"][0]["next_hint"])
        self.assertIn("重新 spawn", out["render"])


    def test_status_digest_summarizes_sessions_and_specs(self):
        pl = _planner(agent_sessions={"deser": {
            "status": "stopped", "stopped_reason": "no_plan", "findings": [], "steps": 3,
        }})
        specs.create(pl, "deser", "确认反序列化")
        txt = orchestrator_tools.status_digest(pl)
        self.assertIn("deser(stopped/no_plan/0f/3s)", txt)
        self.assertIn("spec: 总1", txt)
        self.assertEqual(orchestrator_tools.status_digest(_planner()), "")


if __name__ == "__main__":
    unittest.main()
