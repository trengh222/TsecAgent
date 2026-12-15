# -*- coding: utf-8 -*-
"""独立子代理派发：代理自己跑 loop、预算独立、结果回写；root 不再决定其顺序。"""
import asyncio
import unittest
from types import SimpleNamespace

from deepagent.context import PlannerContext
from deepagent.subagents import dispatch
from deepagent.subagents.base import BaseAgent


class FakeAgent(BaseAgent):
    name = "fake"
    tools = ["http_request"]

    def __init__(self, gateway=None, n=2):
        super().__init__(gateway)
        self.n = n
        self.calls = 0

    def plan(self, state, *, limit=3):
        return [self.make_task(goal=f"step {i}", tool="http_request",
                               arguments={"url": f"http://t/{i}"})
                for i in range(self.n)]

    async def handle(self, task, *, timeout=None):
        self.calls += 1
        return await super().handle(task, timeout=timeout)


class FakeExec:
    async def execute(self, task):
        return {"success": True, "output": {"verdict": "refuted", "ok": True}, "elapsed_ms": 1}


def _state():
    pl = PlannerContext()
    pl.delegations = ["fake"]
    return SimpleNamespace(session_id="s1", current_goal="http://t/", planner=pl,
                           current_tasks=[])


class DispatchTest(unittest.TestCase):
    def test_agent_runs_own_plan_steps(self):
        agent = FakeAgent()
        state = _state()
        # P0 后每个代理按自己的轮次跑：2 轮 × 每轮 2 步
        out = asyncio.run(dispatch.run_round(FakeExec(), state, steps=3,
                                             agents=[agent]))
        self.assertEqual(len(out), 4)
        self.assertEqual(agent.calls, 4)
        self.assertTrue(all(r["subagent"] == "fake" for r in out))
        self.assertEqual(len(state.planner.subagent_results), 4)
        # 同一任务累计尝试上限 2 次：第二轮激活不再重排
        asyncio.run(dispatch.run_round(FakeExec(), state, steps=3, agents=[agent]))
        self.assertEqual(agent.calls, 4)

    def test_step_budget_caps_each_round(self):
        agent = FakeAgent(n=5)
        state = _state()
        out = asyncio.run(dispatch.run_round(FakeExec(), state, steps=2, agents=[agent]))
        self.assertEqual(len(out), 4)
        self.assertEqual(agent.calls, 4)

    def test_total_budget_caps_all_agents(self):
        agent = FakeAgent(n=5)
        state = _state()
        out = asyncio.run(dispatch.run_round(FakeExec(), state, steps=3,
                                             budget=2, agents=[agent]))
        self.assertEqual(len(out), 2)
        self.assertEqual(agent.calls, 2)

    def test_disabled_switch(self):
        import os
        old = os.environ.get("AGENT_INDEPENDENT")
        os.environ["AGENT_INDEPENDENT"] = "0"
        try:
            self.assertFalse(dispatch.enabled())
            self.assertEqual(asyncio.run(dispatch.run_round(FakeExec(), _state())), [])
        finally:
            if old is None:
                os.environ.pop("AGENT_INDEPENDENT", None)
            else:
                os.environ["AGENT_INDEPENDENT"] = old


if __name__ == "__main__":
    unittest.main()
