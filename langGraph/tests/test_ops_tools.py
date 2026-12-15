"""场景工具：http_surface / filter_profile。

- http_surface：解析入口/表单/参数，并识别软 404（用假 request 驱动，不联网）
- filter_profile：把"被拦/放行"做成矩阵（同样用假 request）

另外校验 mcp_ser 与 chat_server 真的注册了这两件，避免"实现了但没接线"。
（known_chain 已退出运行时，相关用例随之移除。）
"""

from __future__ import annotations

from deepagent.chat_server import (
    _filter_profile_tool,
    _http_surface_tool,
)
from deepagent.mcp.executors.http_client import HttpClient
from deepagent.mcp.mcp_ser import MCPToolServer


HOME = """
<html><head><title>企业门户系统</title>
<meta name="generator" content="chanzhi 7.7"></head>
<body>
<a href="/index.php?m=user&f=login">登录</a>
<a href="/index.php?m=forum&f=index">论坛</a>
<form action="/index.php?m=user&f=login" method="post">
  <input name="account"><input name="password"><input name="referer">
</form>
</body></html>
"""


def _client_with(pages: dict):
    c = HttpClient({})

    def _fake_request(method, url, **kw):
        for key, page in pages.items():
            if key in url:
                return {"ok": True, "status": page.get("status", 200), "len": len(page["text"]),
                        "text": page["text"], "headers": page.get("headers", {}),
                        "cookies": {}, "evidence": "H1", "raw_ref": "x.json"}
        return {"ok": True, "status": 404, "len": 9, "text": "not found",
                "headers": {}, "cookies": {}, "evidence": "H2", "raw_ref": "y.json"}

    c.request = _fake_request
    return c


def test_surface_extracts_forms_modules_and_soft404():
    c = _client_with({
        "/index.php?m=user": {"text": HOME},
        "/": {"text": HOME},
        "__surface_probe": {"text": HOME},  # 探针也回首页 → 软 404
    })

    got = c.surface("http://127.0.0.1:8099/", depth=1, max_pages=2)

    assert got["ok"] is True
    assert got["title"] == "企业门户系统"
    assert got["generator"] == "chanzhi 7.7"
    assert "user" in got["modules"]
    assert got["forms"] and got["forms"][0]["params"][:2] == ["account", "password"]
    assert got["soft_404"] is True
    assert "200 不等于存在" in got["soft_404_note"]
    assert "soft404=yes" in got["summary"]


def test_filter_profile_marks_blocked_vs_allowed():
    base = {"text": "搜索结果：test", "status": 200}

    def _fake_request(method, url, **kw):
        params = kw.get("params") or {}
        val = str(params.get("q", ""))
        if "'" in val or "union" in val.lower():
            return {"ok": True, "status": 200, "len": 12, "text": "Bad Request!",
                    "headers": {}, "cookies": {}, "evidence": "H9"}
        return {"ok": True, "status": 200, "len": len(base["text"]), "text": base["text"],
                "headers": {}, "cookies": {}, "evidence": "H1"}

    c = HttpClient({})
    c.request = _fake_request

    got = c.filter_profile("http://t/index.php?m=search", "q", delay=0)

    assert got["ok"] is True
    verdicts = {r["payload"]: r["verdict"] for r in got["rows"]}
    assert verdicts["test"] == "baseline"
    assert verdicts["'"] == "blocked"
    assert verdicts["1 union select 1"] == "blocked"
    assert verdicts["1 and 1=1"] == "allowed"
    assert "blocked" in got["summary"]


def test_mcp_and_chat_register_new_tools():
    for name in ("_http_surface", "_filter_profile"):
        assert hasattr(MCPToolServer, name), f"MCPToolServer 缺少 {name}"

    # chat_server 的两个包装都要可调用
    assert callable(_http_surface_tool)
    assert callable(_filter_profile_tool)


def test_surface_verifies_reachable_grammar():
    """rewrite 全回兜底页、只有 ?m=&f= 能调度时，必须靠 verified_entries 把语法族认出来。"""
    home = (
        '<html><head><title>企业门户</title></head><body>'
        '<a href="/index.php">首页</a>'
        '<a href="/index.php?m=user&f=login">登录</a>'
        '<a href="/index.php?m=forum&f=index">论坛</a>'
        '</body></html>'
    )
    fallback = "<html><body>页面不存在</body></html>"  # 兜底页，长度与首页不同
    login = '<html><head><title>会员登录</title></head><body>' \
            '<form action="/index.php?m=user&f=login" method="post">' \
            '<input name="account"><input name="password">' \
            '<input name="referer"></form></body></html>'
    forum = "<html><head><title>论坛</title></head><body>" + ("帖子 " * 300) + "</body></html>"

    def _fake(method, url, **kw):
        page = fallback
        if url.rstrip("/").endswith(":80") or url.endswith("/"):
            page = home
        if "/__surface_probe_" in url:
            page = fallback
        elif "m=user&f=login" in url:
            page = login
        elif "m=forum&f=index" in url:
            page = forum
        elif "m=user&f=index" in url:
            page = fallback
        return {"ok": True, "status": 200, "len": len(page), "text": page,
                "headers": {}, "cookies": {}, "evidence": "H1", "raw_ref": "x.json"}

    c = HttpClient({})
    c.request = _fake

    got = c.surface("http://t/index.php", depth=0, max_pages=0)

    assert got["soft_404"] is True
    assert got["grammar"] == "query(?m=&f=)"
    urls = [v["url"] for v in got["verified_entries"]]
    assert "/index.php?m=user&f=login" in urls
    assert "/index.php?m=forum&f=index" in urls
    # rewrite 形态必然与兜底页同长 → 不应进入 verified
    assert all("?" in u for u in urls)
    login_entry = next(v for v in got["verified_entries"] if "user&f=login" in v["url"])
    assert "account" in login_entry["params"]


def test_filter_profile_warns_when_param_ignored():
    """所有语法族都返回与基线一样的页面 → 必须提示"参数疑似未被使用"。"""
    same = {"status": 200, "len": 10, "text": "same page", "headers": {}, "cookies": {}}

    c = HttpClient({})
    c.request = lambda method, url, **kw: dict(same)

    got = c.filter_profile("http://t/index.php?m=search", "keywords", delay=0)

    assert got["ok"] is True
    assert got["param_effective"] is False
    assert "疑似未被服务端使用" in got["hint"]
    assert "http_surface" in got["hint"]
