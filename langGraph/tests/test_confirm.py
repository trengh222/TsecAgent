"""确证引擎（deepagent/confirm.py）的单元测试。

确证工具的价值在于"给出三态结论 + 证据 + 下一步"，所以这里重点验证：
- 只有真的读到目标物/出现报错/带会话与不带会话有差异时才判 confirmed；
- 全同响应必须判 refuted（不能把"同一个兜底页"当成漏洞）；
- 有差异但没特征只能 inconclusive（并说明下一步换什么）；
- 结论只有 confirmed 才进 confirmed_vulns。
"""
from __future__ import annotations

import json

import pytest

from deepagent import confirm


class FakeClient:
    """按 (method, url) 回答的假客户端，记录调用便于断言。"""

    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def request(self, method="GET", url="", **kw):
        self.calls.append({"method": method, "url": url, **kw})
        out = self.responder(method, url, kw)
        if isinstance(out, dict):
            out.setdefault("url", url)
            out.setdefault("ok", True)
        return out


def _resp(status=200, text="", headers=None, length=None):
    return {
        "ok": True,
        "status": status,
        "text": text,
        "len": len(text.encode("utf-8")) if length is None else length,
        "headers": headers or {},
    }


def test_file_read_confirmed_when_flag_in_body():
    def responder(method, url, kw):
        if "theme=L2ZsYWc" in url:
            return _resp(200, "NSSCTF{local-param-hunt-ok}")
        return _resp(200, "请选择要下载的主题")

    out = confirm.confirm_file_read(FakeClient(responder), "http://t/admin.php?m=ui&f=downloadtheme",
                                    "theme", "/flag")
    assert out["verdict"] == confirm.CONFIRMED
    assert "NSSCTF{" in str(out.get("evidence") or "")
    assert out["vuln_type"] == "任意文件读取"


def test_file_read_refuted_when_all_same():
    def responder(method, url, kw):
        return _resp(200, "请选择要下载的主题")

    out = confirm.confirm_file_read(FakeClient(responder), "http://t/x.php", "file", "/flag")
    assert out["verdict"] == confirm.REFUTED
    assert "同" in out["probe"]


def test_file_read_inconclusive_when_different_but_no_marker():
    def responder(method, url, kw):
        # 只有 base64 形态返回了不同内容，但正文里没有任何文件特征
        if "L2ZsYWc" in url:
            return _resp(200, "c" * 90)
        return _resp(200, "b" * 40)

    out = confirm.confirm_file_read(FakeClient(responder), "http://t/x.php", "file", "/flag")
    assert out["verdict"] == confirm.INCONCLUSIVE
    assert "差异" in out["probe"]


def test_sqli_confirmed_by_db_error():
    def responder(method, url, kw):
        if "%27" in url or "'" in url:
            return _resp(500, "You have an error in your SQL syntax near '''")
        return _resp(200, "ok")

    out = confirm.confirm_sqli(FakeClient(responder), "http://t/item.php", "id")
    assert out["verdict"] == confirm.CONFIRMED
    assert "SQL" in str(out.get("evidence") or "") or "报错" in out["probe"]


def test_sqli_refuted_when_no_difference():
    def responder(method, url, kw):
        return _resp(200, "same page")

    out = confirm.confirm_sqli(FakeClient(responder), "http://t/item.php", "id")
    assert out["verdict"] == confirm.REFUTED


def test_idor_confirmed_when_anon_cannot_read():
    def responder(method, url, kw):
        sess = str(kw.get("session") or "")
        if sess == "auth":
            return _resp(200, "订单详情 金额 100")
        return _resp(302, "", headers={"Location": "/login"})

    out = confirm.confirm_idor(FakeClient(responder), "http://t/order.php", "id")
    assert out["verdict"] == confirm.CONFIRMED
    assert out["vuln_type"] == "越权访问"


def test_idor_refuted_when_anon_also_reads():
    def responder(method, url, kw):
        return _resp(200, "公开页面")

    out = confirm.confirm_idor(FakeClient(responder), "http://t/order.php", "id")
    assert out["verdict"] == confirm.REFUTED


def test_upload_confirmed_is_weak():
    def responder(method, url, kw):
        return _resp(201, "upload success")

    out = confirm.confirm_upload(FakeClient(responder), "http://t/upload.php", field="file")
    assert out["verdict"] == confirm.CONFIRMED
    assert out["weak"] is True


def test_as_vuln_only_for_confirmed():
    base = {"url": "http://t/x", "param": "f", "evidence": {}}
    assert confirm.as_vuln({**base, "verdict": confirm.REFUTED}, 1) is None
    v = confirm.as_vuln({**base, "verdict": confirm.CONFIRMED, "vuln_type": "任意文件读取",
                         "kind": "file_read", "weak": False}, 3)
    assert v and v["round"] == 3 and v["vuln_type"] == "任意文件读取"


def test_render_carries_verdict_and_next_step():
    txt = confirm.render({"ok": True, "verdict": confirm.REFUTED, "probe": "换参数名", "tried": []})
    assert "已排除" in txt and "换参数名" in txt


def test_confirm_tool_exposes_explicit_params():
    """回归：MetaExecutor 按签名过滤参数，工具函数用 **kw 会被过滤成空参数。

    2026-12-03 实测：模型与服务端都传了 url，工具却收到空参数、连打三次 "url 为空"。
    """
    import inspect

    from deepagent.chat_server import _confirm_tool

    for kind in ("file_read", "sqli", "idor", "upload"):
        tool = _confirm_tool(client=None, kind=kind)
        params = set(inspect.signature(tool).parameters)
        assert {"url", "session", "method"} <= params, f"{kind} 缺显式参数: {params}"
        assert "kw" not in params, f"{kind} 用了 **kw，MetaExecutor 会把参数全丢掉"
    # gadget 升级：payload/marker 必须出现在签名里，否则被过滤后只能生成随机构造，
    # 候选 payload 里的标记永远匹配不上（2026-12-13 24310 实测）。
    deser = _confirm_tool(client=None, kind="deser")
    dp = set(inspect.signature(deser).parameters)
    assert {"payload", "marker", "write_url", "write_param", "login_url"} <= dp, dp


# ── 前置条件（preflight）：打不动/没权限时不要发变体矩阵 ──────────────────────
def test_preflight_blocks_unreachable_before_variants():
    cli = FakeClient(lambda m, u, kw: {"ok": False, "status": 0, "text": "", "len": 0})
    out = confirm.confirm_file_read(cli, "http://t/x.php", "file", "/flag")
    assert out["verdict"] == confirm.INCONCLUSIVE
    assert out["precondition"] == confirm.PRECONDITION_UNREACHABLE
    assert "没有漏洞" in out["next_step"] or "不可达" in out["probe"] or "status=0" in out["evidence"]
    assert len(cli.calls) == 1, "前置条件不满足时不应再打变体矩阵"


def test_preflight_blocks_on_login_page():
    """带会话请求后台接口，却拿回登录页 → 判定会话失效。"""

    def responder(method, url, kw):
        return _resp(200, '<form><input name="password" type="password"></form> 请输入密码')

    cli = FakeClient(responder)
    out = confirm.confirm_file_read(cli, "http://t/admin.php", "theme", "/flag", session="auth")
    assert out["precondition"] == confirm.PRECONDITION_LOGIN
    assert len(cli.calls) == 1


def test_preflight_blocks_when_session_unverified(monkeypatch):
    monkeypatch.setattr(confirm, "_session_cookies", lambda session: {})

    def responder(method, url, kw):
        # 只有基线页（m=ui）看起来是后台页；所有回访候选都还是登录页 → 会话无效
        if "m=ui" in url:
            return _resp(200, "后台首页 退出登录")
        return _resp(200, '<form><input name="password" type="password"></form> 请输入密码')

    cli = FakeClient(responder)
    out = confirm.confirm_file_read(cli, "http://t/admin.php?m=ui&f=downloadtheme", "theme", "/flag",
                                    session="auth")
    assert out["precondition"] == confirm.PRECONDITION_SESSION
    assert len(cli.calls) <= 20  # 1 基线 + 通用后台首页候选（不写死数量），不发变体


def test_public_page_with_login_form_is_not_blocked_without_session():
    """文章/论坛页常自带会员登录框，没带会话时不能因此拦截确证。"""

    def responder(method, url, kw):
        if "id=1" in url:
            return _resp(200, "文章详情 登录 注册 用户名 密码")
        return _resp(200, "文章详情 登录 注册 用户名 密码")

    cli = FakeClient(responder)
    out = confirm.confirm_sqli(cli, "http://t/index.php?m=article&f=index", "id", session="")
    assert out["precondition"] != confirm.PRECONDITION_LOGIN
    assert out["verdict"] in (confirm.REFUTED, confirm.INCONCLUSIVE)


def test_preflight_heals_session_from_cookie_facts(monkeypatch):
    monkeypatch.setattr(confirm, "_session_cookies", lambda session: {"adminsid": "VALID"})
    healed = {"count": 0}

    class HealClient(FakeClient):
        def set_cookies(self, session, cookies, url):
            healed["count"] = len(cookies)

    def responder(method, url, kw):
        if "theme=L2ZsYWc" in url:
            return _resp(200, "NSSCTF{local-param-hunt-ok}")
        if "m=ui" in url or "theme=" in url:
            return _resp(200, "请选择要下载的主题")
        # 回访候选：注入 Cookie 之前是登录页，之后才是后台页
        if healed["count"]:
            return _resp(200, "后台首页 退出登录 系统设置")
        return _resp(200, '<form><input name="password" type="password"></form> 请输入密码')

    out = confirm.confirm_file_read(HealClient(responder), "http://t/admin.php?m=ui&f=downloadtheme",
                                    "theme", "/flag", session="auth")
    assert healed["count"] == 1
    assert out["verdict"] == confirm.CONFIRMED
