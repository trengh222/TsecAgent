# -*- coding: utf-8 -*-
"""追加 Bing 解析单测。"""
from deepagent import websearch as W

BING_HTML = """
<li class="b_algo"><h2><a href="https://www.thinkphp.cn/" >ThinkPHP 官网</a></h2><p>轻量级 PHP 框架</p></li>
<li class="b_algo"><h2><a href="https://doc.thinkphp.cn/" >文档中心</a></h2><p>官方手册</p></li>
"""


def test_parse_bing():
    rows = W._parse_bing(BING_HTML, limit=5)
    assert len(rows) == 2
    assert rows[0]["url"] == "https://www.thinkphp.cn/"
    assert rows[0]["title"] == "ThinkPHP 官网"
    assert rows[1]["snippet"] == "官方手册"


def test_parse_bing_limit():
    assert len(W._parse_bing(BING_HTML, limit=1)) == 1


def test_search_falls_back_to_bing(monkeypatch):
    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    monkeypatch.delenv("SERPER_API_KEY", raising=False)
    monkeypatch.setattr(W, "_search_bing", lambda q, n, t: {
        "success": True, "provider": "bing",
        "results": [{"title": "t", "url": "u", "snippet": "s"}]})
    out = W.search("thinkphp pop 链", max_results=2)
    assert out["success"] is True and out["provider"] == "bing"
