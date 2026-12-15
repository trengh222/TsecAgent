# -*- coding: utf-8 -*-
"""P3：goal → GoalSpec（结构化、可追踪、可恢复的重规划单元）。"""
import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deepagent.subagents import dispatch, orchestrator_tools, specs  # noqa: E402


def _planner(**kw):
    base = dict(goal_specs={}, goal_spec_seq=0, agent_spawn_queue=[], agent_spawn_keys=[],
                agent_spawn_round={}, agent_spawn_counts={}, agent_goals={},
                agent_sessions={}, delegations=[], subagent_attempts={})
    base.update(kw)
    return SimpleNamespace(**base)


def _state(pl, rnd=1):
    return SimpleNamespace(planner=pl, execution_round=rnd)


class GoalSpecUnitTests(unittest.TestCase):
    def test_create_mark_finish_and_summary(self):
        pl = _planner()
        spec = specs.create(pl, "deser", "确认存储型反序列化", steps=["基线", "写入", "回读"],
                            success="读取响应出现标记", round_no=2)
        self.assertEqual(spec["id"], "G1")
        self.assertIn("G1", specs._specs(pl))
        specs.start(pl, "G1")
        self.assertEqual(specs.get(pl, "G1")["status"], "running")
        specs.finish(pl, "G1", True, reason="confirmed", report="标记回显")
        self.assertEqual(specs.get(pl, "G1")["status"], "done")
        self.assertEqual(specs.get(pl, "G1")["report"], "标记回显")
        tally = specs.summary(pl)
        self.assertEqual((tally["total"], tally["done"], tally["failed"]), (1, 1, 0))
        self.assertIn("G1 deser [done]", specs.render(pl))

    def test_failed_spec_has_next_hint_and_recovers_once(self):
        pl = _planner()
        specs.create(pl, "deser", "g")
        specs.finish(pl, "G1", False, reason="no_plan")
        self.assertIn("parent=G1", specs.get(pl, "G1")["next_hint"])
        back = specs.recover(pl, "G1")
        self.assertIsNotNone(back)
        self.assertEqual((back["attempts"], back["parent"]), (2, "G1"))
        # 第二次尝试也失败后不允许再派生
        specs.finish(pl, back["id"], False, reason="budget")
        self.assertIsNone(specs.recover(pl, back["id"]))
        self.assertIn("已失败", specs.get(pl, back["id"])["next_hint"])


class SpawnSpecTests(unittest.TestCase):
    def test_spawn_creates_spec_and_queue_entry(self):
        pl = _planner()
        out = orchestrator_tools.spawn(_state(pl), agent="deser", goal="确认反序列化",
                                       steps=["读基线", "写 payload"], success="标记回显")
        self.assertTrue(out["spawned"])
        sid = out["spec_id"]
        spec = specs.get(pl, sid)
        self.assertEqual(spec["status"], "pending")
        self.assertEqual([s.get("hint") for s in spec["steps"]], ["读基线", "写 payload"])
        self.assertEqual(spec["success_criteria"], "标记回显")
        self.assertEqual(pl.agent_spawn_queue[0]["spec_id"], sid)

    def test_duplicate_spawn_reuses_spec(self):
        pl = _planner()
        first = orchestrator_tools.spawn(_state(pl), agent="deser", goal="确认反序列化")
        pl.agent_sessions["deser"] = {"report": "上次结论"}
        again = orchestrator_tools.spawn(_state(pl), agent="deser", goal="确认反序列化")
        self.assertFalse(again["spawned"])
        self.assertEqual(again["skipped"], "duplicate")
        self.assertEqual(again["spec_id"], first["spec_id"])
        self.assertEqual(again["report"], "上次结论")

    def test_failed_goal_can_be_respawned_with_parent(self):
        pl = _planner()
        first = orchestrator_tools.spawn(_state(pl), agent="deser", goal="确认反序列化")
        specs.finish(pl, first["spec_id"], False, reason="no_plan")
        retry = orchestrator_tools.spawn(_state(pl, 2), agent="deser", goal="确认反序列化")
        self.assertTrue(retry["spawned"])
        self.assertEqual(retry["attempts"], 2)
        spec = specs.get(pl, retry["spec_id"])
        self.assertEqual(spec["parent"], first["spec_id"])
        self.assertEqual(spec["attempts"], 2)

    def test_attempts_exhausted_blocks_third_spawn(self):
        pl = _planner()
        first = orchestrator_tools.spawn(_state(pl), agent="deser", goal="g")
        specs.finish(pl, first["spec_id"], False, reason="no_plan")
        second = orchestrator_tools.spawn(_state(pl, 2), agent="deser", goal="g")
        specs.finish(pl, second["spec_id"], False, reason="budget")
        third = orchestrator_tools.spawn(_state(pl, 3), agent="deser", goal="g")
        self.assertFalse(third["spawned"])
        self.assertEqual(third["skipped"], "attempts_exhausted")

    def test_wait_and_finish_expose_spec_state(self):
        pl = _planner()
        out = orchestrator_tools.spawn(_state(pl), agent="deser", goal="确认反序列化")
        specs.finish(pl, out["spec_id"], True, reason="confirmed")
        seen = orchestrator_tools.wait(_state(pl), agent="deser")
        self.assertEqual(seen["specs"][0]["status"], "done")
        self.assertEqual(seen["spec_summary"]["done"], 1)
        done = orchestrator_tools.finish(_state(pl), summary="拿到确证")
        self.assertEqual(done["spec_summary"]["total"], 1)


class FakeAgent:
    name = "deser"

    def __init__(self, confirmed=True):
        self.confirmed = confirmed
        self.gateway = None

    async def run(self, state, **kw):
        findings = [{"status": "CONFIRMED", "vuln_type": "反序列化"}] if self.confirmed else []
        return {"results": [{"success": True, "subagent": "deser",
                             "agent_result": {"findings": findings},
                             "output": {"verdict": "confirmed" if self.confirmed else "inconclusive"}}],
                "rounds": 1, "stop_reason": "confirmed" if self.confirmed else "no_plan",
                "report": "代理结论"}


class DispatchSpecTests(unittest.TestCase):
    def test_dispatch_marks_spec_done_on_confirmed(self):
        pl = _planner()
        spawned = orchestrator_tools.spawn(_state(pl), agent="deser", goal="确认反序列化")
        asyncio.run(dispatch.run_round(object(), _state(pl), agents=[FakeAgent(True)]))
        spec = specs.get(pl, spawned["spec_id"])
        self.assertEqual(spec["status"], "done")
        self.assertIn("代理结论", spec["report"])

    def test_dispatch_marks_spec_failed_without_evidence(self):
        pl = _planner()
        spawned = orchestrator_tools.spawn(_state(pl), agent="deser", goal="确认反序列化")
        asyncio.run(dispatch.run_round(object(), _state(pl), agents=[FakeAgent(False)]))
        spec = specs.get(pl, spawned["spec_id"])
        self.assertEqual(spec["status"], "failed")
        self.assertEqual(spec["reason"], "no_plan")
        self.assertTrue(spec["next_hint"])


if __name__ == "__main__":
    unittest.main()
