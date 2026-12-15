# -*- coding: utf-8 -*-
"""二段式写脏防护：写后触发端变坏要能识别、冻结写链、计划期也不再放行写入。"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deepagent import confirm  # noqa: E402
from deepagent.nodes import executor as ex  # noqa: E402
from deepagent.nodes import planner as pl_mod  # noqa: E402


class FakeClient:
    def request(self, *a, **kw):
        return {"ok": True, "status": 200, "text": "", "len": 0}


def _patch(reads, write=None):
    calls = {"read": 0, "write": 0}

    def _send(client, method, url, session="", timeout=15.0, data=None, headers=None):
        if method.upper() in ("POST", "PUT", "PATCH"):
            calls["write"] += 1
            return write or {"ok": True, "status": 200, "text": "saved", "len": 5}
        idx = min(calls["read"], len(reads) - 1)
        calls["read"] += 1
        return reads[idx]

    return _send, calls


ROWS = '{"data":[{"id":1,"name":"a","score1":0}],"count":1}'
BROKEN = 'ErrorException: unserialize(): Error at offset 0 of 0 bytes'


class StoreIntegrityTests(unittest.TestCase):
    def test_integrity_flags_damage_only_when_baseline_was_fine(self):
        ok = {"status": 200, "text": ROWS, "len": len(ROWS)}
        bad = {"status": 500, "text": BROKEN, "len": len(BROKEN)}
        self.assertTrue(confirm._store_integrity(ok, bad)["damaged"])
        # 基线本来就 500：不知道是不是我们弄坏的，不能算 damage
        self.assertFalse(confirm._store_integrity(bad, bad)["damaged"])
        self.assertFalse(confirm._store_integrity(ok, ok)["damaged"])

    def test_json_baseline_that_stops_parsing_is_damage(self):
        ok = {"status": 200, "text": ROWS, "len": len(ROWS)}
        html = {"status": 200, "text": "<html>error</html>", "len": 20}
        self.assertTrue(confirm._store_integrity(ok, html)["damaged"])

    def test_write_breaking_baseline_returns_store_damaged(self):
        generic = "Internal Server Error"
        send, calls = _patch([{"status": 200, "text": ROWS, "len": len(ROWS)},
                              {"status": 500, "text": generic, "len": len(generic)}])
        old_send, old_pre = confirm._send, confirm.preflight
        confirm._send = send
        confirm.preflight = lambda *a, **k: {"ok": True, "status": 200,
                                             "url": a[1] if len(a) > 1 else ""}
        try:
            r = confirm.confirm_deser(FakeClient(), "http://t/api/list", "",
                                      write_url="http://t/api/update",
                                      write_param="data", marker="MK")
        finally:
            confirm._send, confirm.preflight = old_send, old_pre
        self.assertEqual(r["verdict"], confirm.INCONCLUSIVE)
        self.assertTrue(r.get("store_damaged"))
        self.assertEqual(r.get("precondition"), "store_damaged")
        self.assertEqual(calls["write"], 1)

    def test_unserialize_error_after_write_is_confirmed_but_marks_damage(self):
        # 读取端出现反序列化错误特征本身就是“触发”的强证据；但基线同时从
        # 200 变 500，必须带上 store_damaged，让调用方停止继续写。
        send, _calls = _patch([{"status": 200, "text": ROWS, "len": len(ROWS)},
                               {"status": 500, "text": BROKEN, "len": len(BROKEN)}])
        old_send, old_pre = confirm._send, confirm.preflight
        confirm._send = send
        confirm.preflight = lambda *a, **k: {"ok": True, "status": 200,
                                             "url": a[1] if len(a) > 1 else ""}
        try:
            r = confirm.confirm_deser(FakeClient(), "http://t/api/list", "",
                                      write_url="http://t/api/update",
                                      write_param="data", marker="MK")
        finally:
            confirm._send, confirm.preflight = old_send, old_pre
        self.assertEqual(r["verdict"], confirm.CONFIRMED)
        self.assertTrue(r.get("store_damaged"))

    def test_frozen_confirmation_never_writes(self):
        send, calls = _patch([{"status": 200, "text": ROWS, "len": len(ROWS)}])
        old_send, old_pre = confirm._send, confirm.preflight
        confirm._send = send
        confirm.preflight = lambda *a, **k: {"ok": True, "status": 200, "url": ""}
        try:
            r = confirm.confirm_deser(FakeClient(), "http://t/api/list", "",
                                      write_url="http://t/api/update",
                                      write_param="data", freeze=True)
        finally:
            confirm._send, confirm.preflight = old_send, old_pre
        self.assertEqual(calls["write"], 0)
        self.assertEqual(r.get("precondition"), "store_dirty_frozen")

    def test_planner_health_sets_freeze(self):
        p = SimpleNamespace(store_dirty=False, deser_write_budget=3, store_writes=0,
                            deser_confirmed=False)
        ex._note_store_health(p, "confirm_deser",
                              {"store_damaged": True, "evidence": "x"})
        self.assertTrue(p.store_dirty)
        self.assertEqual(p.deser_write_budget, 0)

    def test_planner_health_marks_deser_confirmed_and_counts_writes(self):
        p = SimpleNamespace(store_dirty=False, deser_write_budget=3, store_writes=0,
                            deser_confirmed=False)
        ex._note_store_health(p, "confirm_deser", {
            "verdict": "confirmed", "vuln_type": "反序列化",
            "rows": [{"stage": "write", "status": 200}]})
        self.assertTrue(p.deser_confirmed)
        self.assertEqual(p.store_writes, 1)
        self.assertFalse(p.store_dirty)

    def test_guard_blocks_writes_when_store_dirty(self):
        p = SimpleNamespace(store_dirty=True)
        reason = ex._stored_sink_write_guard(
            {"tool": "http_request",
             "arguments": {"method": "POST", "url": "http://t/api/update"}}, p)
        self.assertIn("冻结", reason)

    def test_plan_gate_drops_writes_when_store_dirty(self):
        p = SimpleNamespace(store_dirty=True)
        kept, dropped = pl_mod._plan_write_gate([
            {"tool": "http_request", "arguments": {"method": "POST", "url": "http://t/api/update"}},
            {"tool": "http_request", "arguments": {"method": "POST", "url": "http://t/api/login"}},
        ], "", p)
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["reason"], "store_dirty_frozen")
        self.assertEqual(len(kept), 1)


class DeserSkipTests(unittest.TestCase):
    def test_deser_plan_skips_when_store_dirty(self):
        from deepagent.subagents import deser as deser_mod
        pl = SimpleNamespace(store_dirty=True, session_id="s1", run_id="r1",
                             findings=[], source_audit={})
        state = SimpleNamespace(planner=pl, session_id="s1")
        old_load, old_step = deser_mod.tree_mod.load, deser_mod.tree_mod.stored_chain_step
        deser_mod.tree_mod.load = lambda sid: {"sinks": [{"file": "Api.php"}]}
        deser_mod.tree_mod.stored_chain_step = lambda t, target: {
            "trigger_url": "http://t/api/list", "write_url": "http://t/api/update",
            "field": "data", "write_method": "POST"}
        try:
            agent = deser_mod.DeserAgent()
            tasks = agent.plan(state, limit=3)
        finally:
            deser_mod.tree_mod.load, deser_mod.tree_mod.stored_chain_step = old_load, old_step
        self.assertEqual(tasks, [])


if __name__ == "__main__":
    unittest.main()
