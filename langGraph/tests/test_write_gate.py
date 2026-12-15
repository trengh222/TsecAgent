# -*- coding: utf-8 -*-
"""写门：执行期统一 hook（覆盖确定性路径）+ 计划期任务拦截。"""
import asyncio
import unittest
from unittest import mock

from deepagent import tree as tree_lib
from deepagent.mcp.executors.meta_executor import MetaToolExecutor
from deepagent.nodes import planner as planner_mod


class _Plan:
    session_id = "s1"


class GatewayHookTest(unittest.TestCase):
    def test_hook_blocks_before_tool_runs(self):
        called = []

        async def _http(method="GET", url="", data=None, session="", **kwargs):
            called.append(url)
            return {"ok": True}

        ex = MetaToolExecutor({"http_request": _http})
        ex.write_guard = lambda task: "存储型 sink 禁止手工写"
        r = asyncio.run(ex.execute({
            "tool": "http_request",
            "arguments": {"method": "POST", "url": "http://t/api/update", "data": "x"},
        }))
        self.assertFalse(r["success"])
        self.assertTrue(r.get("skipped_stored_sink"))
        self.assertIn("禁止手工写", r["error"])
        self.assertEqual(called, [])

    def test_hook_allows_when_empty(self):
        called = []

        async def _http(method="GET", url="", data=None, session="", **kwargs):
            called.append(url)
            return {"ok": True}

        ex = MetaToolExecutor({"http_request": _http})
        ex.write_guard = lambda task: ""
        r = asyncio.run(ex.execute({
            "tool": "http_request",
            "arguments": {"method": "GET", "url": "http://t/api/list"},
        }))
        self.assertTrue(r["success"])
        self.assertEqual(called, ["http://t/api/list"])


class PlanGateTest(unittest.TestCase):
    def test_drops_stored_sink_write_keeps_read_and_confirm(self):
        tasks = [
            {"tool": "http_request", "arguments": {"method": "POST", "url": "http://t/api/update"}},
            {"tool": "http_request", "arguments": {"method": "GET", "url": "http://t/api/list"}},
            {"tool": "confirm_deser", "arguments": {"url": "http://t/api/list", "write_url": "http://t/api/update"}},
        ]
        with mock.patch.object(tree_lib, "write_urls", return_value=["/api/update"]):
            kept, dropped = planner_mod._plan_write_gate(tasks, "s1")
        self.assertEqual(len(dropped), 1)
        self.assertIn("stored_sink_write", dropped[0]["reason"])
        self.assertEqual([t["tool"] for t in kept], ["http_request", "confirm_deser"])

    def test_keeps_everything_without_write_edge(self):
        tasks = [{"tool": "http_request", "arguments": {"method": "POST", "url": "http://t/api/login"}}]
        with mock.patch.object(tree_lib, "write_urls", return_value=["/api/update"]):
            kept, dropped = planner_mod._plan_write_gate(tasks, "s1")
        self.assertEqual(len(kept), 1)
        self.assertEqual(dropped, [])


if __name__ == "__main__":
    unittest.main()
