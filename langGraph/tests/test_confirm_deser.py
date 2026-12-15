# -*- coding: utf-8 -*-
"""confirm_deser 判据测试：标记回显/错误特征=confirmed，无差异=refuted，仅变化=inconclusive。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deepagent import confirm  # noqa: E402


class FakeClient:
    def request(self, *a, **kw):  # 本测试 patch 掉 _send，不会走到这里
        return {"ok": True, "status": 200, "text": "", "len": 0}


def _run(reads, write=None, marker="MKTEST", preflight_resp=None):
    """reads: 依次返回的读取响应列表（baseline 在前，回读在后）。"""
    calls = {"read": 0}

    def _fake_send(client, method, url, session="", timeout=15.0, data=None, headers=None):
        if method.upper() in ("POST", "PUT", "PATCH"):
            return write or {"ok": True, "status": 200, "text": "saved", "len": 5}
        idx = min(calls["read"], len(reads) - 1)
        calls["read"] += 1
        return reads[idx]

    old_send, old_pre = confirm._send, confirm.preflight
    confirm.preflight = lambda *a, **k: (preflight_resp or
                                         {"ok": True, "status": 200, "url": a[1] if len(a) > 1 else ""})
    confirm._send = _fake_send
    try:
        return confirm.confirm_deser(
            FakeClient(), "http://t/api/list", "data",
            write_url="http://t/api/update", write_param="data", marker=marker,
        )
    finally:
        confirm._send, confirm.preflight = old_send, old_pre


class DeserTests(unittest.TestCase):
    def test_marker_reflected_is_confirmed(self):
        r = _run([{"status": 200, "text": "base", "len": 4},
                  {"status": 200, "text": "row: MKTEST", "len": 11}])
        self.assertEqual(r["verdict"], confirm.CONFIRMED)
        self.assertIn("MKTEST", r["evidence"])

    def test_unserialize_error_is_confirmed_weak(self):
        r = _run([{"status": 200, "text": "base", "len": 4},
                  {"status": 500, "text": "ErrorException: unserialize(): Error at offset 0",
                   "len": 46}])
        self.assertEqual(r["verdict"], confirm.CONFIRMED)
        self.assertTrue(r["weak"])

    def test_same_as_baseline_is_refuted(self):
        r = _run([{"status": 200, "text": "base", "len": 4},
                  {"status": 200, "text": "base", "len": 4}])
        self.assertEqual(r["verdict"], confirm.REFUTED)

    def test_changed_without_marker_is_inconclusive(self):
        r = _run([{"status": 200, "text": "base", "len": 4},
                  {"status": 200, "text": "y" * 400, "len": 400}])
        self.assertEqual(r["verdict"], confirm.INCONCLUSIVE)
        self.assertIn("疑似触发", r["probe"])

    def test_write_unreachable_is_inconclusive(self):
        r = _run([{"status": 200, "text": "base", "len": 4}],
                 write={"ok": False, "status": 0, "error": "connect refused", "len": 0})
        self.assertEqual(r["verdict"], confirm.INCONCLUSIVE)
        self.assertIn("不可达", r["probe"])

    def test_marker_only_in_write_is_inconclusive(self):
        r = _run([{"status": 200, "text": "base", "len": 4},
                  {"status": 200, "text": "base", "len": 4}],
                 write={"ok": True, "status": 200, "text": "echo MKTEST", "len": 11})
        self.assertEqual(r["verdict"], confirm.INCONCLUSIVE)
        self.assertIn("回显", r["probe"])


    def test_object_probe_uses_baseline_fields(self):
        body = confirm._deser_body_from_baseline(
            "object", "MK9", '{"code":0,"data":[{"id":1,"name":"x","avg":90}]}')
        self.assertIn('s:4:"name"', body)
        self.assertIn("MK9", body)
        # 每个属性后面必须有分号，否则 PHP unserialize 直接失败（曾因此把目标表写脏）
        self.assertIn('s:2:"id";i:1;s:4:"name";', body)
        self.assertNotIn('s:1:"m"', body)

    def test_marker_in_read_with_json_baseline_is_confirmed(self):
        r = _run([{"status": 200, "text": '{"data":[{"id":1,"name":"x"}]}', "len": 60},
                  {"status": 200, "text": '{"data":[{"id":9,"name":"MKTEST"}]}', "len": 60}])
        self.assertEqual(r["verdict"], confirm.CONFIRMED)
        self.assertIn("MKTEST", r["evidence"])

    def test_login_redirect_is_inconclusive_not_refuted(self):
        r = _run([{"status": 302, "text": "", "len": 0},
                  {"status": 302, "text": "", "len": 0}])
        self.assertEqual(r["verdict"], confirm.INCONCLUSIVE)
        self.assertEqual(r["precondition"], confirm.PRECONDITION_LOGIN)

    def test_trigger_500_baseline_is_inconclusive_baseline_error(self):
        # 触发端基线就 500（脏数据/反序列化失败）时不能判 refuted，也不能判 confirmed
        r = _run([{"status": 500, "text": "error page", "len": 10},
                  {"status": 500, "text": "error page", "len": 10}],
                 preflight_resp={"ok": False, "precondition": confirm.PRECONDITION_HTTP_ERROR,
                                 "status": 500})
        self.assertEqual(r["verdict"], confirm.INCONCLUSIVE)
        self.assertEqual(r["precondition"], "baseline_error")


    def test_preflight_accepts_json_api_with_session(self):
        old = confirm._send
        confirm._send = lambda *a, **k: {"status": 200, "text": '{"code":0}', "len": 9}
        try:
            r = confirm.preflight(FakeClient(), "http://t/api/list", session="auth")
        finally:
            confirm._send = old
        self.assertTrue(r.get("ok"))
        self.assertTrue(r.get("json"))


    def test_relogin_posts_json_for_api_endpoint(self):
        class _C:
            def __init__(self):
                self.calls = []

            def request(self, method, url, **kw):
                self.calls.append((method, url, kw))
                return {"ok": True, "status": 200,
                        "text": '{"msg":"登陆成功!","code":200}',
                        "set_cookies": ["PHPSESSID"]}

        c = _C()
        out = confirm._relogin(c, "http://t/api/login", "u", "p", "auth")
        self.assertTrue(out["ok"])
        self.assertEqual(c.calls[0][2].get("json_body"),
                         {"username": "u", "password": "p"})

    def test_deser_relogins_when_session_missing_then_confirms(self):
        # 24706 实测：preflight 因会话丢失判 session_missing → 带凭据重登 →
        # 重试 preflight 通过 → 继续基线/写入/回读并拿到标记。
        pres = [{"ok": False, "precondition": confirm.PRECONDITION_SESSION, "status": 302},
                {"ok": True, "status": 200, "json": True}]
        state = {"n": 0}

        def _pre(*a, **k):
            i = min(state["n"], len(pres) - 1)
            state["n"] += 1
            return pres[i]

        class _C:
            def __init__(self):
                self.calls = []

            def request(self, method, url, **kw):
                self.calls.append((method, url, kw))
                return {"ok": True, "status": 200,
                        "text": '{"msg":"登陆成功!"}', "set_cookies": ["PHPSESSID"]}

        old_pre, old_send = confirm.preflight, confirm._send
        confirm.preflight = _pre
        confirm._send = lambda *a, **k: {"status": 200, "text": "row MKTEST", "len": 10}
        c = _C()
        try:
            r = confirm.confirm_deser(
                c, "http://t/api/list", "", write_url="http://t/api/update",
                write_param="data", session="auth", marker="MKTEST",
                username="u", password="p", login_url="http://t/api/login")
        finally:
            confirm.preflight, confirm._send = old_pre, old_send
        self.assertEqual(r["verdict"], confirm.CONFIRMED)
        self.assertEqual(state["n"], 2)
        self.assertTrue(c.calls and "/api/login" in c.calls[0][1])


    def test_paged_list_widens_read_before_marker_check(self):
        """回归：count=13 但默认 limit=10，新写入行在页外 → 标记看不到。

        2026-12-13 24310：表里堆了多条历史 payload 行后，confirm_deser 从
        confirmed 退回 inconclusive，就是因为只读了第一页。
        """
        import json

        page_small = json.dumps({"code": 0, "count": 13, "msg": "ok",
                                 "data": [{"id": i, "name": "x"} for i in range(10)]})
        page_full = json.dumps({"code": 0, "count": 13, "msg": "ok",
                                "data": [{"id": i, "name": "MKTEST"} for i in range(13)]})
        seen = []

        def _fake_send(client, method, url, session="", timeout=15.0, data=None, headers=None):
            if method.upper() in ("POST", "PUT", "PATCH"):
                return {"ok": True, "status": 200, "text": '{"code":200}', "len": 12}
            seen.append(url)
            return {"ok": True, "status": 200,
                    "text": page_full if "limit=" in url else page_small,
                    "len": len(page_full if "limit=" in url else page_small)}

        old_send, old_pre = confirm._send, confirm.preflight
        confirm.preflight = lambda *a, **k: {"ok": True, "status": 200}
        confirm._send = _fake_send
        try:
            r = confirm.confirm_deser(
                FakeClient(), "http://t/api/list", "", write_url="http://t/api/update",
                write_param="data", marker="MKTEST")
        finally:
            confirm._send, confirm.preflight = old_send, old_pre
        self.assertEqual(r["verdict"], confirm.CONFIRMED)
        self.assertTrue(any("limit=" in u for u in seen), seen)
        self.assertIn("MKTEST", r.get("evidence", ""))


if __name__ == "__main__":
    unittest.main()
