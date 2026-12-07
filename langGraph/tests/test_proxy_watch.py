"""代理错误页识别 + Caido 交叉验证的单元测试。"""
from __future__ import annotations

import pytest

from deepagent import proxy_watch as pw


@pytest.fixture(autouse=True)
def _clean():
    pw.reset_cache()
    yield
    pw.reset_cache()


def test_sniff_detects_caido_error_page():
    res = pw.sniff(
        502,
        {"Server": "Caido", "Content-Type": "text/html"},
        "<html><title>Caido</title><body>Proxy Error: upstream connection refused</body></html>",
    )
    assert res["proxy_like"] is True
    assert res["brand"] == "caido"
    assert "caido" in res["reason"].lower() or "品牌词" in res["reason"]


def test_sniff_ignores_normal_page():
    res = pw.sniff(200, {"Server": "nginx"}, "<html><body>welcome to chanzhi</body></html>")
    assert res["proxy_like"] is False
    assert res["reason"] == ""


def test_sniff_does_not_flag_plain_200_with_word_gateway():
    res = pw.sniff(200, {}, "<html>our gateway product docs</html>")
    assert res["proxy_like"] is False


def test_reconcile_flags_proxy_error_without_caido_record(monkeypatch):
    monkeypatch.setattr(pw, "lookup", lambda *a, **k: None)
    out = {"ok": True, "status": 502, "len": 900,
           "headers": {"server": "caido"},
           "text": "Caido Proxy Error: upstream unavailable"}
    res = pw.reconcile(out, "http://t/admin.php", "GET", via_proxy=True)
    assert res["verdict"] == "proxy_error"
    assert "没有该请求的记录" in res["reason"]
    assert pw.is_proxy_error({"proxy": res}) is True
    assert "代理" in pw.note({"proxy": res})


def test_reconcile_uses_caido_record_as_truth(monkeypatch):
    monkeypatch.setattr(pw, "lookup", lambda *a, **k: {
        "id": 7, "status": 200, "length": 547, "time": "2026-12-01 12:00:00"})
    out = {"ok": True, "status": 502, "len": 900,
           "headers": {"server": "caido"},
           "text": "Caido Proxy Error: upstream unavailable"}
    res = pw.reconcile(out, "http://t/admin.php", "GET", via_proxy=True)
    assert res["verdict"] == "proxy_shadow"
    assert res["canonical"] == {"status": 200, "len": 547,
                                "time": "2026-12-01 12:00:00", "id": 7}
    assert "真实响应是 200/547B" in pw.note({"proxy": res})


def test_reconcile_real_response_untouched(monkeypatch):
    called = {"n": 0}

    def _lookup(*a, **k):
        called["n"] += 1
        return None

    monkeypatch.setattr(pw, "lookup", _lookup)
    out = {"ok": True, "status": 200, "len": 500, "headers": {"server": "nginx"},
           "text": "<html>ok</html>"}
    res = pw.reconcile(out, "http://t/", "GET", via_proxy=True)
    assert res["verdict"] == "real"
    assert called["n"] == 0           # 正常页面不应该去翻 Caido 库
    assert pw.is_proxy_error({"proxy": res}) is False
    assert pw.note({"proxy": res}) == ""


def test_lookup_matches_same_path(monkeypatch):
    rows = [
        {"id": 1, "method": "GET", "url": "http://t:8080/a/b?x=1", "status": 200, "length": 10},
        {"id": 2, "method": "GET", "url": "http://t:8080/c", "status": 301, "length": 0},
    ]
    monkeypatch.setattr(pw, "_recent", lambda *a, **k: rows)
    hit = pw.lookup("http://t:8080/a/b", "GET")
    assert hit and hit["id"] == 1
    assert pw.lookup("http://t:8080/none", "GET") is None
