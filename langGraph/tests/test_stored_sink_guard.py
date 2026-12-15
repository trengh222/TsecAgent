# -*- coding: utf-8 -*-
"""存储型 sink 写入保护：手工写接口必须被拦，confirm_deser 之外的写入不允许。"""
import unittest
from unittest import mock

from deepagent import tree as tree_lib
from deepagent.nodes import executor as ex


class _P:
    session_id = "s1"


STEP = {"write_url": "/api/update", "trigger_url": "/api/list", "field": "data"}


class StoredSinkGuardTest(unittest.TestCase):
    def _guard(self, task, step=None):
        with mock.patch.object(tree_lib, "write_urls", return_value=["/api/update"]):
            return ex._stored_sink_write_guard(task, _P())

    def test_blocks_post_to_write_url(self):
        # 树里是相对路径、任务是绝对 URL，也必须拦住（2026-12-13 25602 漏拦事故）
        r = self._guard({"tool": "http_request", "arguments": {"method": "POST", "url": "http://t/api/update", "data": "x"}})
        self.assertIn("confirm_deser", r)
        r2 = self._guard({"tool": "http_request", "arguments": {"method": "POST", "url": "http://t/api/update", "data": "x"}},
                         {"write_url": "http://t/api/update", "trigger_url": "http://t/api/list"})
        self.assertIn("confirm_deser", r2)

    def test_allows_get_and_other_paths(self):
        self.assertEqual(self._guard({"tool": "http_request", "arguments": {"method": "GET", "url": "http://t/api/update"}}), "")
        self.assertEqual(self._guard({"tool": "http_request", "arguments": {"method": "POST", "url": "http://t/api/login"}}), "")
        self.assertEqual(self._guard({"tool": "confirm_deser", "arguments": {"write_url": "http://t/api/update"}}), "")

    def test_loads_tree_by_state_session_id(self):
        """会话号在 state 上：按 state 的 session_id 加载本会话树，不能永远读 default。"""
        seen = []

        def _urls(sid="", url="", limit=80):
            seen.append(sid)
            return ["/api/update"]

        task = {"tool": "http_request",
                "arguments": {"method": "POST", "url": "http://t/api/update", "data": "x"}}
        with mock.patch.object(tree_lib, "write_urls", side_effect=_urls):
            r = ex._stored_sink_write_guard(task, _P(), "flow-abc")
        self.assertIn("confirm_deser", r)
        self.assertEqual(seen, ["flow-abc"])

    def test_fail_closed_without_tree_but_deser_evidence(self):
        """2026-12-13 25421：树取不到时不能静默放行；有反序列化证据就禁写非认证接口。"""
        class _Plan:
            source_audit = {"deser": [{"file": "app/controller/Api.php", "line": 61}]}

        with mock.patch.object(tree_lib, "write_urls", return_value=[]):
            blocked = ex._stored_sink_write_guard(
                {"tool": "http_request",
                 "arguments": {"method": "POST", "url": "http://t/api/update", "data": "x"}}, _Plan())
            login_ok = ex._stored_sink_write_guard(
                {"tool": "http_request",
                 "arguments": {"method": "POST", "url": "http://t/api/login", "data": "u=a"}}, _Plan())
        self.assertIn("fail-closed", blocked)
        self.assertEqual(login_ok, "")


    def test_state_session_id_reads_object_and_dict(self):
        """2026-12-13 25421：state 是对象时 state.get(...) 抛异常被吞掉 → 守卫 0 次拦截。
        统一用 _state_session_id 后，对象/字典两种状态都能取到会话号。"""
        from types import SimpleNamespace

        self.assertEqual(ex._state_session_id(SimpleNamespace(session_id="f1")), "f1")
        self.assertEqual(ex._state_session_id({"session_id": "f2"}), "f2")
        self.assertEqual(ex._state_session_id({}), "")


if __name__ == "__main__":
    unittest.main()
