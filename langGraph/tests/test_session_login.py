"""P0-2：login_session 登录状态机（新 Cookie + 受保护页 200 才算会话）。"""
from deepagent.session_login import login

ADMIN = "<html><head><title>管理后台</title></head><body>管理菜单 退出</body></html>"
LOGIN = ('<html><head><title>登录</title></head><body>'
         '<form><input name="account"><input type="password" name="password"></form>'
         '登录</body></html>')


class FakeClient:
    def __init__(self, post, pages):
        self._post = post
        self._pages = pages
        self._cookies = {}

    def cookies(self, name="default"):
        return dict(self._cookies)

    def request(self, method, url, **kw):
        method = method.upper()
        if method == "POST":
            status, loc, ck = self._post
            if ck:
                self._cookies[ck] = "1"
            return {
                "ok": True, "status": status, "len": 0, "text": "",
                "headers": {"Location": loc} if loc else {},
                "final_url": loc or url,
                "redirect_chain": [{"status": status, "location": loc}] + (
                    [{"status": 200, "location": ""}] if status in (301, 302, 303, 307, 308) else []),
                "set_cookies": [ck] if ck else [],
                "landing": {"is_login_page": status == 200 and "account" in str(self._pages.get(url, "")),
                            "title": "", "final_status": 200},
            }
        text = self._pages.get(url, "")
        return {"ok": True, "status": 200, "len": len(text), "text": text,
                "headers": {}, "final_url": url, "redirect_chain": [{"status": 200, "location": ""}],
                "set_cookies": [], "landing": {"is_login_page": text == LOGIN}}


def test_login_success_admin_page():
    base = "http://t.local/admin.php?m=user&f=login"
    c = FakeClient(post=(302, "/admin.php?m=admin&f=index", "adminsid"),
                   pages={base: LOGIN,
                          "http://t.local/admin.php?m=admin&f=index": ADMIN})
    out = login(c, login_url=base, user="admin", password="12345", session="auth")
    assert out["ok"] is True and out["reason"] == ""
    assert out["new_cookies"] == ["adminsid"]
    assert out["redirect_chain"][0]["status"] == 302
    assert out["verify"]["ok"] is True


def test_login_redirect_back_to_login_page():
    base = "http://t.local/admin.php?m=user&f=login"
    c = FakeClient(post=(302, base, "adminsid"), pages={base: LOGIN})
    out = login(c, login_url=base, user="admin", password="bad", session="auth")
    assert out["ok"] is False
    assert out["reason"] in ("session_not_verified", "landing_is_login_page")


def test_login_no_set_cookie_is_not_session():
    base = "http://t.local/admin.php?m=user&f=login"
    c = FakeClient(post=(302, base, ""), pages={base: LOGIN})
    out = login(c, login_url=base, user="admin", password="12345", session="auth")
    assert out["ok"] is False
    assert out["reason"] in ("no_set_cookie", "session_not_verified")


def test_login_missing_input():
    out = login(FakeClient(post=(200, "", ""), pages={}), login_url="", user="")
    assert out["ok"] is False and out["reason"] == "missing_input"
