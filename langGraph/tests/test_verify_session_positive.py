"""P1：verify_session 正证据（200 + 后台标记才算登录成功）。"""
from deepagent.semantics import verify_session

LOGIN = ('<html><head><title>登录</title></head><body>'
         '<form><input name="account"><input type="password"></form>登录</body></html>')
ADMIN = "<html><body>管理菜单 退出 后台</body></html>"
PLAIN = "<html><body>hello world</body></html>"


class FakeClient:
    def __init__(self, pages):
        self.pages = pages

    def request(self, method, url, **kw):
        text = self.pages.get(url, "")
        return {"ok": True, "status": 200 if text else 404, "len": len(text),
                "text": text, "headers": {}, "final_url": url}


def test_admin_marker_required():
    c = FakeClient({"http://t.local/admin.php?m=admin&f=index": ADMIN})
    out = verify_session(c, "http://t.local/", "auth",
                         candidates=["/admin.php?m=admin&f=index"])
    assert out["ok"] is True and out["reason"] == ""
    assert out["evidence"]["admin_marker"] is True


def test_plain_200_without_marker_is_rejected():
    c = FakeClient({"http://t.local/admin.php?m=admin&f=index": PLAIN})
    out = verify_session(c, "http://t.local/", "auth",
                         candidates=["/admin.php?m=admin&f=index"])
    assert out["ok"] is False
    assert out["reason"] == "no_admin_marker"


def test_login_page_is_rejected():
    c = FakeClient({"http://t.local/admin.php?m=admin&f=index": LOGIN})
    out = verify_session(c, "http://t.local/", "auth",
                         candidates=["/admin.php?m=admin&f=index"])
    assert out["ok"] is False
    assert out["reason"] == "login_page"
