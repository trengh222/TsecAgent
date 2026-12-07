"""补两例：Caido 流量按 host:port 隔离（2026-12-04 线上串端口问题）。"""
from __future__ import annotations

from deepagent import caido_intel as ci


def test_netloc_adds_default_ports():
    assert ci._netloc("http://t:8080/a") == "t:8080"
    assert ci._netloc("https://t/") == "t:443"
    assert ci._netloc("http://t/") == "t:80"
    assert ci._netloc("不是 URL") == ""


def test_rows_keeps_only_same_host_and_port(monkeypatch):
    class FakeHistory:
        def recent(self, **kw):
            return [
                {"url": "http://t:8080/a", "status": 200, "length": 10},
                {"url": "http://t:9090/b", "status": 200, "length": 10},
                {"url": "http://t/", "status": 200, "length": 10},
            ]

    import deepagent.mcp.executors.caido_history as ch

    monkeypatch.setattr(ch, "CaidoHistory", lambda: FakeHistory(), raising=False)
    ci._CACHE.update({"host": "", "rows": [], "ts": 0.0})
    rows = ci._rows("t", 60, "t:8080")
    assert [r["url"] for r in rows] == ["http://t:8080/a"]
