# -*- coding: utf-8 -*-
"""verify_session：后台首页候选不能只写死 chanzhi 路由。"""
from deepagent import semantics


class _Client:
    def __init__(self, pages):
        self.pages = pages

    def request(self, method: str, url: str, session: str = "auth", follow: bool = False, timeout: int = 15):
        for suffix, (status, body) in self.pages.items():
            if url.endswith(suffix):
                return {"ok": True, "status": status, "body": body, "headers": {}}
        return {"ok": True, "status": 404, "body": "系统发生错误", "headers": {}}


def test_admin_index_home_is_accepted():
    client = _Client({"/admin/index": (200, "<title>后台管理</title><a>退出</a>")})
    out = semantics.verify_session(client, "http://t.example:29924/", "auth")
    assert out["verified"] is True
    assert out["url"].endswith("/admin/index")


def test_login_page_still_rejected():
    client = _Client({"/admin/index": (200, "<title>登录</title><input name=password>")})
    out = semantics.verify_session(client, "http://t.example:29924/", "auth")
    assert out["verified"] is False
    assert out["tried"]
