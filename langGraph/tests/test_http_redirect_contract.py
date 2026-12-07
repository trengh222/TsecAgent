"""P0-1：工具契约补字段（重定向链 / Set-Cookie / 落点 / 登录结论）。"""
import json

import httpx

from deepagent.mcp.executors.http_client import HttpClient

ADMIN_HTML = "<html><head><title>管理后台</title></head><body>管理菜单 退出</body></html>"
LOGIN_HTML = ('<html><head><title>登录</title></head><body>'
              '<form><input name="account"><input type="password" name="password"></form>'
              '登录</body></html>')


def _client(handler):
    cli = HttpClient({"follow_redirects": True})
    cli._build_client = lambda session=None, proxy=None: httpx.Client(  # type: ignore[assignment]
        transport=httpx.MockTransport(handler),
        follow_redirects=True,
    )
    return cli


def test_post_login_302_to_admin_is_ok():
    def handler(request):
        if request.method == "POST":
            return httpx.Response(302, headers={
                "location": "/admin.php?m=admin&f=index",
                "set-cookie": "adminsid=abc123; Path=/",
            })
        return httpx.Response(200, text=ADMIN_HTML)

    out = _client(handler).request("POST", "http://t.local/admin.php?m=user&f=login",
                                   data={"account": "admin", "password": "12345"})
    assert out["ok"] is True
    assert out["login_ok"] is True
    assert out["login_reason"] == ""
    assert out["set_cookies"] == ["adminsid"]
    assert out["landing"]["is_login_page"] is False
    assert [x["status"] for x in out["redirect_chain"]] == [302, 200]
    assert out["redirect_chain"][0]["location"].startswith("/admin.php")


def test_post_login_redirected_back_to_login_is_not_ok():
    def handler(request):
        if request.method == "POST":
            return httpx.Response(302, headers={"location": "/admin.php?m=user&f=login"})
        return httpx.Response(200, text=LOGIN_HTML)

    out = _client(handler).request("POST", "http://t.local/admin.php?m=user&f=login",
                                   data={"account": "admin", "password": "bad"})
    assert out["login_ok"] is False
    assert out["login_reason"] == "landing_is_login_page"
    assert out["landing"]["is_login_page"] is True


def test_get_is_not_login_request():
    cli = _client(lambda request: httpx.Response(200, text="<html>hello</html>"))
    out = cli.request("GET", "http://t.local/")
    assert out["login_ok"] is False
    assert out["login_reason"] == "not_login_request"
    assert out["set_cookies"] == []
    assert out["redirect_chain"] == [{"status": 200, "location": ""}]


def test_cookie_values_are_not_returned_in_contract_fields():
    def handler(request):
        if request.method == "POST":
            return httpx.Response(302, headers={
                "location": "/admin.php", "set-cookie": "adminsid=SECRETVALUE; Path=/",
            })
        return httpx.Response(200, text=ADMIN_HTML)

    out = _client(handler).request("POST", "http://t.local/admin.php?m=user&f=login")
    body = json.dumps({k: out[k] for k in ("set_cookies", "landing", "redirect_chain")})
    assert "SECRETVALUE" not in body
    assert out["set_cookies"] == ["adminsid"]
