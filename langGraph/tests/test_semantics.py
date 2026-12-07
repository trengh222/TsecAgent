"""``deepagent/semantics.py`` 的单元测试：verify_session / enumerate_actions。"""
from deepagent import semantics


class _FakeClient:
    def __init__(self, responses):
        self.responses = responses          # url 后缀 → dict / Exception
        self.calls = []

    def request(self, **kw):
        url = str(kw.get("url") or "")
        self.calls.append(kw)
        for suffix, resp in self.responses.items():
            if suffix and suffix in url:
                if isinstance(resp, Exception):
                    raise resp
                return resp
        default = self.responses.get("", {"status": 404, "text": "not found"})
        if isinstance(default, Exception):
            raise default
        return default


_HTML = """
<html><body>
<a href="/admin.php?m=ui&f=downloadtheme">下载主题</a>
<a href="/admin.php?m=ui&f=editTemplate&file=header">编辑模板</a>
<a href="/admin.php?m=admin&f=index">首页</a>
<form action="/admin.php?m=user&f=login" method="post">
  <input name="account" /><input name="password" />
</form>
</body></html>
"""


def test_verify_session_success_on_backend_page():
    c = _FakeClient({"/admin.php?m=admin&f=index": {"status": 200, "text": "后台首页 欢迎您 退出登录"}})
    r = semantics.verify_session(c, "http://127.0.0.1:28935/admin.php?m=user&f=login", "auth")
    assert r["verified"] is True and r["status"] == 200
    assert "已登录" in r["probe"]


def test_verify_session_rejects_login_page():
    c = _FakeClient({"/admin.php?m=admin&f=index": {
        "status": 200, "text": '<form><input type="password" name="password"></form> 请登录'}})
    r = semantics.verify_session(c, "http://127.0.0.1:28935/", "auth")
    assert r["verified"] is False
    assert any(t.get("login_page") for t in r["tried"])


def test_verify_session_accepts_redirect_to_non_login():
    c = _FakeClient({"/admin.php?m=admin&f=index": {
        "status": 302, "headers": {"location": "/admin.php?m=ui&f=index"}, "text": ""}})
    r = semantics.verify_session(c, "http://127.0.0.1:28935/", "auth")
    assert r["verified"] is True and r["status"] == 302


def test_verify_session_needs_origin_and_session():
    c = _FakeClient({})
    assert semantics.verify_session(c, "", "auth")["verified"] is False
    assert semantics.verify_session(c, "http://h/", "")["verified"] is False


def test_enumerate_actions_extracts_params_and_forms():
    c = _FakeClient({"/admin/": {"status": 200, "text": _HTML}})
    r = semantics.enumerate_actions(c, "http://127.0.0.1:28935/admin/", "auth")
    urls = {a["url"] for a in r["actions"]}
    assert any("f=downloadtheme" in u for u in urls)
    assert any(a["params"] == ["f", "m"] for a in r["actions"])
    assert r["forms"] and r["forms"][0]["fields"] == ["account", "password"]
    assert "下一步" in r["probe"]


def test_enumerate_actions_reports_request_error():
    c = _FakeClient({"": RuntimeError("boom")})
    r = semantics.enumerate_actions(c, "http://h/x")
    assert r["ok"] is False and r["actions"] == [] and "请求失败" in r["probe"]
