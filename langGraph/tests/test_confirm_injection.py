# -*- coding: utf-8 -*-
"""注入类确证的判据测试：标记命中=CONFIRMED，只有差异=INCONCLUSIVE，全一致=REFUTED。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deepagent import confirm  # noqa: E402


class FakeClient:
    """按 URL 参数值决定响应：含 marker 原样回显 / 只改变长度 / 完全一致。"""

    def __init__(self, mode: str, marker: str = ""):
        self.mode = mode
        self.marker = marker
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append(url)
        if self.mode == "marker":
            return {"status": 200, "text": "ok " + self.marker + " done", "content": b""}
        if self.mode == "diff":
            return {"status": 200, "text": "x" * 300, "content": b""}
        return {"status": 200, "text": "same", "content": b""}


def _run(mode, marker="", payloads=None):
    c = FakeClient(mode, marker)
    payloads = payloads or [("v1", "1{marker}")]
    base = {"ok": True, "status": 200, "len": 4}
    # preflight 与基线请求也走 fake：patch 掉里层发送，只验证判据分支
    old_send, old_pre = confirm._send, confirm.preflight
    confirm.preflight = lambda *a, **k: {"ok": True, "status": 200, "url": a[1] if len(a) > 1 else ""}
    def _fake_send(client, method, url, session="", timeout=15.0):
        if mode == "marker" and marker and marker in url:
            return {"status": 200, "text": "ok " + marker + " done", "len": 200}
        if mode == "same" or url.endswith("p=1"):
            return {"status": 200, "text": "same", "len": 4}
        return {"status": 200, "text": "x" * 300, "len": 300}

    confirm._send = _fake_send
    try:
        return confirm.confirm_injection(c, "http://t/a?p=1", "p", payloads, "测试",
                                         marker=marker or "MK")
    finally:
        confirm._send, confirm.preflight = old_send, old_pre


class InjectionTests(unittest.TestCase):
    def test_marker_hit_confirmed(self):
        r = _run("marker", marker="MK123")
        self.assertEqual(r["verdict"], confirm.CONFIRMED)

    def test_only_difference_inconclusive(self):
        r = _run("diff", marker="MK123")
        self.assertEqual(r["verdict"], confirm.INCONCLUSIVE)
        self.assertIn("换编码", r["probe"])

    def test_same_refuted(self):
        r = _run("same", marker="MK123")
        self.assertEqual(r["verdict"], confirm.REFUTED)

    def test_missing_param_guard(self):
        r = confirm.confirm_injection(FakeClient("same"), "", "", [])
        self.assertFalse(r["ok"])
        self.assertEqual(r["verdict"], confirm.INCONCLUSIVE)


if __name__ == "__main__":
    unittest.main()
