"""Cookie 归一：非 ASCII 值的 Cookie 必须被丢掉，而不是让整条请求编码失败。

2026-12-03 实测：用户中文回答被当成 Cookie 注入后，httpx 抛
``'ascii' codec can't encode characters in position ...``，连抓后台首页都失败，
表现为"登录成功却处处 200/0B 或直接报错"。
"""
from __future__ import annotations

import httpx

from deepagent.mcp.executors.http_client import _drop_non_ascii_cookies


def _client() -> httpx.Client:
    return httpx.Client(timeout=5)


def test_drops_only_non_ascii_cookies():
    cli = _client()
    cli.cookies.set("note", "中文值", domain="127.0.0.1", path="/")
    cli.cookies.set("adminsid", "VALID", domain="127.0.0.1", path="/")
    dropped = _drop_non_ascii_cookies(cli)
    assert dropped == ["note"]
    names = {c.name for c in cli.cookies.jar}
    assert names == {"adminsid"}


def test_keeps_all_ascii_cookies():
    cli = _client()
    cli.cookies.set("a", "1", domain="127.0.0.1", path="/")
    cli.cookies.set("b", "L2ZsYWc", domain="127.0.0.1", path="/")
    assert _drop_non_ascii_cookies(cli) == []
    assert {c.name for c in cli.cookies.jar} == {"a", "b"}
