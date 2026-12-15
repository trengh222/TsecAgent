# -*- coding: utf-8 -*-
"""web_search 的离线单测：解析 + 供应商回退 + 空查询（不访问网络）。"""
from deepagent import websearch as W


DDG_HTML = """
<div class="result">
  <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fx%3D1">CVE-2024-1234 利用 &amp; 说明</a>
  <a class="result__snippet">示例摘要一</a>
</div>
<div class="result">
  <a class="result__a" href="https://example.org/b">ThinkPHP 反序列化</a>
  <a class="result__snippet">示例摘要二</a>
</div>
"""


def _fail(monkeypatch):
    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    monkeypatch.delenv("SERPER_API_KEY", raising=False)
    monkeypatch.setattr(W, "_search_bing", lambda q, n, t: {"success": False, "error": "x"})
    monkeypatch.setattr(W, "_search_baidu", lambda q, n, t: {"success": False, "error": "x"})


def test_parse_ddg_extracts_and_unwraps():
    rows = W._parse_ddg(DDG_HTML, limit=5)
    assert len(rows) == 2
    assert rows[0]["url"] == "https://example.com/a?x=1"
    assert "CVE-2024-1234" in rows[0]["title"]
    assert rows[1]["snippet"] == "示例摘要二"


def test_parse_respects_limit():
    assert len(W._parse_ddg(DDG_HTML, limit=1)) == 1


def test_search_falls_back_to_ddg(monkeypatch):
    _fail(monkeypatch)
    monkeypatch.setattr(W, "_search_ddg", lambda q, n, t: {
        "success": True, "provider": "duckduckgo",
        "results": [{"title": "t", "url": "u", "snippet": "s"}]})
    out = W.search("thinkphp 反序列化 pop 链", max_results=3)
    assert out["success"] is True and out["provider"] == "duckduckgo"
    assert out["query"] == "thinkphp 反序列化 pop 链"


def test_search_empty_query():
    out = W.search("  ")
    assert out["success"] is False and "为空" in out["error"]


def test_search_provider_failure_reports_error(monkeypatch):
    _fail(monkeypatch)
    monkeypatch.setattr(W, "_search_ddg", lambda q, n, t: {"success": False, "error": "boom"})
    out = W.search("x")
    assert out["success"] is False and "boom" in out["error"]
