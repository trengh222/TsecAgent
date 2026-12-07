"""弱口令/字典爆破（cred_spray）单元测试：不发真实请求，用假 client 打桩。"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deepagent import cred_spray  # noqa: E402


class FakeClient:
    """按预设响应序列回放的 http client 替身。"""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, **kw})
        if self._responses:
            resp = self._responses.pop(0)
            return resp(method, url, kw) if callable(resp) else resp
        return {"ok": True, "status": 200, "len": 200, "text": "登录", "headers": {}}


def _login_surface():
    return {
        "routes": [
            {"url": "/admin.php", "method": "GET"},
            {"url": "/logout.php", "method": "GET"},
        ],
        "forms": [
            {"action": "/admin.php?m=user&f=login", "method": "POST",
             "params": ["username", "password", "captcha"]},
        ],
    }


def test_load_creds_product_prefers_product_defaults():
    creds = cred_spray.load_creds(mode="product", product="蝉知 chanzhi EPS")
    assert creds, "产品模式至少要返回出厂默认口令"
    assert creds[0] == ("admin", "123456")
    assert len(creds) <= 12


def test_load_creds_small_uses_generic_and_caps_at_50():
    creds = cred_spray.load_creds(mode="small", product="")
    assert 3 <= len(creds) <= 50
    assert ("admin", "admin") in creds
    assert len({(u.lower(), p) for u, p in creds}) == len(creds), "候选必须去重"


def test_load_creds_falls_back_when_wordlist_dir_missing(tmp_path):
    creds = cred_spray.load_creds(mode="small", wordlist_dir=str(tmp_path / "nope"))
    assert ("admin", "admin") in creds, "字典库不可读时仍要有通用口令"


def test_load_creds_reads_wordlist_dir(tmp_path):
    (tmp_path / "password.txt").write_text("pw-aaa\npw-bbb\n", encoding="utf-8")
    (tmp_path / "CN_username3000.txt").write_text("root\n", encoding="utf-8")
    creds = cred_spray.load_creds(mode="small", wordlist_dir=str(tmp_path))
    assert ("root", "pw-aaa") in creds


def test_find_login_targets_picks_posts_with_password():
    targets = cred_spray.find_login_targets(_login_surface())
    assert len(targets) == 1
    t = targets[0]
    assert t["url"] == "/admin.php?m=user&f=login"
    assert t["method"] == "POST"
    assert t["user_field"] == "username"
    assert t["pass_field"] == "password"
    assert t["has_captcha"] is True


def test_find_login_targets_skips_logout_and_returns_empty():
    surface = {"forms": [{"action": "/logout.php", "method": "GET", "params": ["password"]}],
               "routes": [{"url": "/logout.php", "method": "GET"}]}
    assert cred_spray.find_login_targets(surface) == []


def test_spray_detects_success_via_redirect_and_verify():
    def _post(method, url, kw):
        return {"ok": True, "status": 302, "len": 0,
                "headers": {"Location": "/admin.php?m=index"},
                "text": ""}

    def _verify(method, url, kw):
        return {"ok": True, "status": 200, "len": 4096,
                "headers": {}, "text": "欢迎您，admin｜退出"}

    client = FakeClient([
        {"ok": True, "status": 200, "len": 800, "text": "请输入密码登录", "headers": {}},  # baseline
        _post,    # 第 1 组：假命中
        _verify,  # 回访确认
    ])
    target = cred_spray.find_login_targets(_login_surface())[0]
    r = cred_spray.spray(client, target, [("admin", "123456")], delay=0,
                         session="cred", sleep=lambda s: None)
    assert r["found"] is True
    assert r["stop"] == "found"
    assert r["hit"]["user"] == "admin"
    assert "弱口令命中" in r["probe"]
    posts = [c for c in client.calls if c["method"] == "POST"]
    assert posts and posts[0]["data"] == {"username": "admin", "password": "123456"}
    assert posts[0]["follow"] is False, "必须关闭跟随跳转才能看到 302/Location"


def test_spray_stops_on_lock_hint():
    client = FakeClient([
        {"ok": True, "status": 200, "len": 800, "text": "登录", "headers": {}},
        {"ok": True, "status": 200, "len": 800, "text": "密码错误", "headers": {}},
        {"ok": True, "status": 200, "len": 800, "text": "密码错误次数过多，账户已被锁定", "headers": {}},
    ])
    target = {"url": "/login", "method": "POST", "user_field": "username", "pass_field": "password"}
    r = cred_spray.spray(client, target, [("admin", "a"), ("admin", "b")], delay=0,
                         session="cred", sleep=lambda s: None)
    assert r["found"] is False
    assert r["stop"] == "locked"
    assert r["attempts"] == 2
    assert any("锁定" in t.get("user", "") or t.get("lock") for t in r["tried"])
    assert "需用户确认" in r["probe"]


def test_spray_stops_on_captcha():
    client = FakeClient([
        {"ok": True, "status": 200, "len": 800, "text": "登录", "headers": {}},
        {"ok": True, "status": 200, "len": 800, "text": "请输入验证码", "headers": {}},
    ])
    target = {"url": "/login", "method": "POST", "user_field": "user", "pass_field": "pwd"}
    r = cred_spray.spray(client, target, [("admin", "a"), ("admin", "b")], delay=0,
                         session="cred", sleep=lambda s: None)
    assert r["stop"] == "captcha"
    assert r["attempts"] == 1


def test_spray_surface_reports_no_target():
    r = cred_spray.spray_surface(FakeClient([]), {"routes": [], "forms": []})
    assert r["ok"] is True and r["targets"] == 0
    assert "没有识别到登录口" in r["probe"]


def test_spray_surface_aggregates_hit():
    def _post(method, url, kw):
        return {"ok": True, "status": 200, "len": 900, "headers": {},
                "text": "登录成功，欢迎您 admin｜退出"}

    def _admin(method, url, kw):
        return {"ok": True, "status": 200, "len": 820, "headers": {},
                "text": "后台首页｜退出登录"}

    client = FakeClient([
        {"ok": True, "status": 200, "len": 700, "text": "请输入密码登录", "headers": {}},
        _post,
        _admin,  # 回访受保护页，确认会话真的有效
    ])
    r = cred_spray.spray_surface(client, _login_surface(), mode="product",
                                 product="chanzhi", delay=0, session="cred")
    assert r["found"] is True
    assert r["hit"]["user"] == "admin"
    assert r["hit"]["verified"] is True


def test_spray_rejects_candidate_that_looks_ok_but_verify_fails():
    """登录响应像成功、但回访仍拿到登录页 → 不能记命中，要继续试下一组。"""
    def _post_ok(method, url, kw):
        return {"ok": True, "status": 200, "len": 900, "headers": {},
                "text": "登录成功，欢迎您"}

    client = FakeClient([
        {"ok": True, "status": 200, "len": 800, "text": "请输入密码登录", "headers": {}},
        _post_ok,                                                       # 第 1 组：假命中
        {"ok": True, "status": 200, "len": 780, "headers": {},
         "text": "请输入密码登录"},                                      # 回访仍是登录页
        _post_ok,                                                       # 第 2 组：假命中
        {"ok": True, "status": 200, "len": 820, "headers": {},
         "text": "后台首页｜退出登录"},                                   # 这次回访通过
    ])
    target = {"url": "/login.php", "method": "POST",
              "user_field": "username", "pass_field": "password"}
    r = cred_spray.spray(client, target, [("admin", "bad"), ("admin", "good")],
                         delay=0, session="cred", sleep=lambda s: None)
    assert r["found"] is True
    assert r["hit"]["pass"] == "good"
    assert r["hit"]["verified"] is True
    assert [u["pass"] for u in r.get("unverified") or []] == ["bad"]


def test_verify_rejects_login_page_echo():
    """回访只拿到登录页回显（含"请输入密码"）时不得判定会话有效。"""
    client = FakeClient([
        {"ok": True, "status": 200, "len": 700, "text": "请输入密码登录", "headers": {}},
    ])
    out = cred_spray._verify(client, {"url": "/login.php"}, "cred")
    assert out["ok"] is False


def test_find_login_targets_prefers_admin_login_over_member_login():
    """同一站同时有会员登录与后台登录时，后台登录口必须排在前面。"""
    surface = {
        "target": "http://t.local/",
        "forms": [
            {"action": "/index.php/user-login.html", "method": "POST",
             "params": ["account", "password"]},
            {"action": "/admin.php?m=user&f=login", "method": "POST",
             "params": ["username", "password", "dosubmit"]},
        ],
    }
    targets = cred_spray.find_login_targets(surface, limit=2)
    assert targets, "两个登录表单都要被识别"
    assert "admin.php" in targets[0]["url"]
    assert "user-login" in targets[1]["url"]


def test_spray_shrinks_delay_to_fit_time_budget():
    """候选数很多时必须压缩间隔，否则整次调用会超时、一条结论都拿不到。"""
    delays = []

    class _OK:
        def request(self, method, url, **kw):
            return {"ok": True, "status": 200, "len": 500, "text": "登录", "headers": {}}

    target = {"url": "http://t.local/login.php", "method": "POST",
              "user_field": "username", "pass_field": "password"}
    creds = [(f"u{i}", f"p{i}") for i in range(300)]
    r = cred_spray.spray(_OK(), target, creds, delay=0.4, max_attempts=300,
                         session="cred", sleep=lambda s: delays.append(s))
    assert r["attempts"] == 300
    assert delays, "应当有 sleep 记录"
    assert max(delays) <= cred_spray._TIME_BUDGET / 300 + 1e-6


def test_spray_all_zero_status_reports_unreachable_not_miss():
    """全部 status=0 是网络层失败，不能写成"试完 N 组未命中"（2026-11-29 实测教训）。"""
    zero = {"ok": False, "status": 0, "len": 0, "text": "", "headers": {}}
    c = FakeClient([zero] * 20)
    r = cred_spray.spray(
        c,
        {"url": "http://127.0.0.1:1/admin.php?m=user&f=login", "method": "POST",
         "user_field": "username", "pass_field": "password"},
        [("admin", f"p{i}") for i in range(20)],
        delay=0, max_attempts=20, sleep=lambda s: None,
    )
    assert r["stop"] == "unreachable"
    assert r["found"] is False
    assert "未命中" not in r["note"]
    assert "不可达" in r["probe"] or "无响应" in r["probe"]
    # 连续 5 次无响应就提前结束，不必烧完 20 组
    assert r["attempts"] <= 5


# ── 回访验证的候选地址：只从证据里取，不写产品后台路径 ─────────────────────

def test_verify_candidates_starts_from_login_location():
    """登录响应 Location 是服务器自己说的落地页，必须排第一。"""
    cands = cred_spray._verify_candidates(
        "http://h:8000", "/admin.php?m=user&f=login", "/dashboard.php")
    assert cands[0] == "http://h:8000/dashboard.php"


def test_verify_candidates_derives_parent_dir_not_product_paths():
    """没有 Location 时按"登录页的上级目录"推，不出现任何写死的后台路径。"""
    cands = cred_spray._verify_candidates(
        "http://h:8000", "http://h:8000/manage/login.php")
    assert cands and cands[0] == "http://h:8000/manage/"
    joined = " ".join(cands).lower()
    for _banned in ("m=admin&f=index", "/console/", "/admin/index.php"):
        assert _banned not in joined, f"不应写死产品路径：{_banned}"


def test_verify_candidates_includes_protected_entries_from_surface():
    """测绘时被 302/401 拦下的入口本身就是受保护页，登录后回访它们最有说服力。"""
    cands = cred_spray._verify_candidates(
        "http://h:8000", "/login", "", extra=["/member/index", "/api/me"])
    assert "http://h:8000/member/index" in cands
    assert "http://h:8000/api/me" in cands


def test_verify_uses_protected_entry_when_no_location():
    """登录返回 200（无 Location）时，靠 surface 给的受保护入口回访确认会话。"""
    def _protected(method, url, kw):
        return {"ok": True, "status": 200, "len": 820, "headers": {},
                "text": "会员中心｜退出登录"}

    client = FakeClient([_protected])
    out = cred_spray._verify(client, {"url": "http://h:8000/login.php"}, "cred",
                             extra=["/member/index"])
    assert out["ok"] is True
    assert out["url"] == "http://h:8000/member/index"


def test_verify_reports_landing_for_caller_enumeration():
    """验证通过后要把"哪一页被放行"带回去，调用方据此补测绘而不是猜后台路径。"""
    def _post(method, url, kw):
        return {"ok": True, "status": 302, "len": 0,
                "headers": {"Location": "/member/home"}, "text": ""}

    def _ok(method, url, kw):
        return {"ok": True, "status": 200, "len": 4096, "headers": {},
                "text": "会员中心｜退出登录"}

    client = FakeClient([
        {"ok": True, "status": 200, "len": 800, "text": "请输入密码登录", "headers": {}},
        _post, _ok,
    ])
    r = cred_spray.spray(client, {"url": "http://h:8000/login.php", "method": "POST",
                                  "user_field": "username", "pass_field": "password"},
                         [("admin", "12345")], delay=0, session="cred",
                         sleep=lambda s: None)
    assert r["found"] is True
    assert r["hit"]["landing"] == "http://h:8000/member/home"
    assert r["hit"]["location"] == "/member/home"

def test_spray_skips_when_baseline_rejects_request():
    """基线就 501/405 时别拿 900 组口令去撞（2026-11-30 框架 mock 实测）。"""
    client = FakeClient([
        {"ok": True, "status": 501, "len": 0, "text": "", "headers": {}},
    ])
    target = {"url": "http://t.local/login", "method": "POST",
              "user_field": "username", "pass_field": "password"}
    r = cred_spray.spray(client, target, [("admin", "a")], delay=0,
                         session="cred", sleep=lambda s: None)
    assert r["attempts"] == 0 and r["found"] is False
    assert r["stop"] == "unreachable"
    assert "501" in r["note"]

def test_find_login_targets_joins_relative_path_to_origin():
    """页面 URL 带路径时，相对登录路径要拼到 origin，不能出现 /x.php/x.php。"""
    surface = {"target": "http://127.0.0.1:28940/wp-login.php",
               "routes": [{"url": "/wp-login.php"}], "forms": []}
    targets = cred_spray.find_login_targets(surface)
    assert targets and targets[0]["url"] == "http://127.0.0.1:28940/wp-login.php"


def test_spray_stops_after_repeated_405_501():
    """端点连续拒收表单 POST 时提前结束，别把 900 组打完。"""
    client = FakeClient([
        {"ok": True, "status": 200, "len": 900, "text": "登录 <form>", "headers": {}},
    ] + [{"ok": True, "status": 501, "len": 0, "text": "", "headers": {}}] * 5)
    target = {"url": "http://t.local/login", "method": "POST",
              "user_field": "username", "pass_field": "password"}
    r = cred_spray.spray(client, target, [(f"u{i}", "p") for i in range(50)],
                         delay=0, max_attempts=50, session="c", sleep=lambda s: None)
    assert r["stop"] == "unreachable" and r["attempts"] == 3


def test_spray_surface_prefers_caido_replay_when_available(monkeypatch):
    """Caido 有登录原文时，爆破走原文重放（Cookie/CSRF/编码原样），不再自己拼表单。"""
    calls = {}

    def _fake_replay(url, creds, **kw):
        calls["url"] = url
        calls["n"] = len(list(creds))
        return {"ok": True, "found": True, "stop": "found", "attempts": 2,
                "hit": {"user": "admin", "pass": "12345", "status": 302,
                        "loc": "/admin/index.php", "via": "caido_replay"},
                "tried": [], "probe": "重放命中：admin / 12345"}

    monkeypatch.setattr("deepagent.caido_replay.spray_creds", _fake_replay)
    client = FakeClient([{"ok": True, "status": 200, "len": 700,
                          "text": "请输入密码登录", "headers": {}}])
    r = cred_spray.spray_surface(client, _login_surface(), mode="product",
                                 product="chanzhi", delay=0, session="cred")
    assert r["found"] is True
    assert r["results"][0]["transport"] == "caido_replay"
    assert calls["url"].endswith("login")


def test_spray_surface_falls_back_when_replay_unavailable(monkeypatch):
    monkeypatch.setattr("deepagent.caido_replay.spray_creds",
                        lambda *a, **k: {"ok": False, "error": "no raw"})

    def _post(method, url, kw):
        return {"ok": True, "status": 200, "len": 900, "headers": {},
                "text": "登录成功，欢迎您 admin｜退出"}

    client = FakeClient([
        {"ok": True, "status": 200, "len": 700, "text": "请输入密码登录", "headers": {}},
        _post,
        {"ok": True, "status": 200, "len": 820, "headers": {},
         "text": "后台首页｜退出登录"},
    ])
    r = cred_spray.spray_surface(client, _login_surface(), mode="product",
                                 product="chanzhi", delay=0, session="cred")
    assert r["found"] is True
    assert r["results"][0].get("transport") != "caido_replay"


def test_spray_marks_budget_when_time_budget_truncates(monkeypatch):
    """字典没跑完（时间预算截断）→ stop=budget，不能写成"未命中"。"""
    creds = []
    for i in range(40):
        creds.append(("admin", "p%02d" % i))

    class SlowClient:
        def __init__(self):
            self.calls = 0

        def request(self, method, url, **kw):
            self.calls += 1
            return {"ok": True, "status": 200, "len": 574, "text": "登录失败", "headers": {}}

    # 让循环在 5 次后"时间用尽"：直接给一个 attempts 上限很小的场景
    cli = SlowClient()
    out = cred_spray.spray(cli, {"url": "http://t/admin.php?m=user&f=login",
                                 "fields": ["account", "password"]},
                           creds, max_attempts=5, delay=0)
    assert out["stop"] == "budget"
    assert out["found"] is False
    assert out["attempts"] == 5
    assert "截断" in out["probe"] or "预算" in out["probe"]


def test_spray_surface_saves_replay_cookies_into_session(monkeypatch):
    """重放命中后必须把 Set-Cookie 写进会话。

    2026-12-04 线上实测：重放走裸 socket，命中的 ``adminsid`` 没进 session，
    后续 ``confirm_file_read(session=adm)`` 全是登录跳转页 → 误判"没有后台权限"。
    """
    monkeypatch.setattr(
        "deepagent.caido_replay.spray_creds",
        lambda *a, **k: {"ok": True, "found": True, "stop": "found", "attempts": 1,
                         "hit": {"user": "admin", "pass": "123456", "status": 302,
                                 "loc": "/admin.php?m=index&f=index",
                                 "cookies": {"adminsid": "abc123"},
                                 "via": "caido_replay"},
                         "tried": [], "probe": "重放命中：admin / 123456"})

    class CookieClient(FakeClient):
        def __init__(self):
            super().__init__([])
            self.saved = []

        def set_cookies(self, session, cookies, url=""):
            self.saved.append((session, dict(cookies), url))
            return {"ok": True, "set": len(cookies)}

    cli = CookieClient()
    r = cred_spray.spray_surface(cli, _login_surface(), mode="product",
                                 product="chanzhi", delay=0, session="cred")
    assert r["found"] is True
    assert cli.saved, "命中后必须把 Set-Cookie 注入会话"
    assert cli.saved[0][0] == "cred"
    assert cli.saved[0][1] == {"adminsid": "abc123"}
