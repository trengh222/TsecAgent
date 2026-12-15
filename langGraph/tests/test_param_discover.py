# -*- coding: utf-8 -*-
"""param_discover：隐藏参数发现（不判定注入）。"""
from deepagent import param_discover


class FakeClient:
    def __init__(self, hit_name="id", status=200, base_len=100):
        self.hit_name = hit_name
        self.status = status
        self.base_len = base_len
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        data = kw.get("data") or {}
        # GET 探针：url 里带 hit_name 时长度变化
        probe = (self.hit_name + "=") in str(url) or (self.hit_name in data)
        text = "x" * (self.base_len + (40 if probe else 0))
        return {"ok": True, "status": self.status, "text": text, "length": len(text)}


def test_param_discover_finds_changed_param():
    c = FakeClient(hit_name="id")
    out = param_discover.discover(c, "http://t/x.php?a=1", method="GET", max_candidates=6)
    assert out["ok"] is True
    names = [h["name"] for h in out["hits"]]
    assert "id" in names
    assert out["tried"] >= 1


def test_param_discover_no_change_no_hits():
    class Same(FakeClient):
        def request(self, method, url, **kw):
            return {"ok": True, "status": 200, "text": "x" * 100, "length": 100}
    out = param_discover.discover(Same(), "http://t/", max_candidates=6)
    assert out["ok"] is True and out["count"] == 0


def test_param_discover_unreachable():
    class Dead(FakeClient):
        def request(self, method, url, **kw):
            return {"ok": False, "status": 0, "error": "拒绝连接"}
    out = param_discover.discover(Dead(), "http://t/", max_candidates=4)
    assert out["ok"] is False and "拒绝" in out["error"]
