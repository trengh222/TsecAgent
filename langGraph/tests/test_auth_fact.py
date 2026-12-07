"""P1：auth 事实必须以“后台标记”为证据。"""
from deepagent import caido_facts as cf

ADMIN = "<html><body>管理菜单 退出 后台</body></html>"
PLAIN = "<html><body>hello world</body></html>"
LOGIN = '<html><body><form><input type="password"></form>登录</body></html>'


def _flow(url, status=200, body="", headers=None, method="GET"):
    return cf.Flow(id=1, method=method, url=url, status=status, length=len(body),
                   resp_headers=headers or {}, resp_body=body, via="tool")


def test_admin_page_with_marker_is_auth_fact():
    facts = cf.facts_from_flow(_flow("http://t.local/admin.php?m=admin&f=index", body=ADMIN))
    auth = [f for f in facts if f.type == cf.T_AUTH_STATE and "open" in f.key]
    assert auth, [f.type for f in facts]
    assert auth[0].value["authenticated"] is True


def test_plain_200_is_not_auth_fact():
    facts = cf.facts_from_flow(_flow("http://t.local/admin.php?m=admin&f=index", body=PLAIN))
    assert not [f for f in facts if f.type == cf.T_AUTH_STATE and "open" in f.key]


def test_set_cookie_is_auth_cookie_fact():
    facts = cf.facts_from_flow(_flow("http://t.local/admin.php", status=301,
                                     headers={"set-cookie": "adminsid=abc; Path=/"}))
    cookies = [f for f in facts if f.type == cf.T_AUTH_COOKIE]
    assert cookies and cookies[0].value["names"] == ["adminsid"]
