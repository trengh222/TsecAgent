# -*- coding: utf-8 -*-
"""2026-12-01 回归：目标没有 scheme 时的 URL 归一、假阳性会话、弱口令文案。

对应线上那次 `node4.anna.nssnode.cn:28403` 的三个现象：
1. 目标只写了 host:port → `_goal_target_url` 返回空 → 相对路径被拼成
   `http://index.php/index.php/user-login.html`；
2. 弱口令 attempts=0、stop=unreachable，汇总文案却写"候选均未命中"；
3. 匿名请求后台返回 200 + `self.location=...login`，被判成"已登录"。
"""
from types import SimpleNamespace

import pytest

from deepagent.context import PlannerContext
from deepagent.cred_spray import spray_surface
from deepagent.graph_support import _goal_target_url
from deepagent.nodes.executor import _login_stub_body
from deepagent.nodes.planner import PlannerMixin


def test_goal_target_url_accepts_bare_host_port():
    assert _goal_target_url("node4.anna.nssnode.cn:28403 进行渗透测试") == \
        "http://node4.anna.nssnode.cn:28403"
    assert _goal_target_url("127.0.0.1:28935 做渗透测试") == "http://127.0.0.1:28935"
    assert _goal_target_url("http://a.example.com/x") == "http://a.example.com/x"


def test_goal_target_url_ignores_relative_paths():
    assert _goal_target_url("index.php/user-login.html") == ""
    assert _goal_target_url("") == ""


def test_login_stub_body_detects_js_redirect():
    stub = ("<html><style>body{background:white}</style><script>"
            "self.location='/admin.php?m=user&f=login&referer=L2FkbWlu'</script></html>")
    assert _login_stub_body(stub) is True
    real_admin = "<html><body>管理中心 欢迎您 退出</body></html>"
    assert _login_stub_body(real_admin) is False


def test_cred_target_absolutizes_with_surface_target():
    # 目标文本里没有可解析地址，但测绘结果自带 target：不能退回相对路径
    planner = PlannerContext()
    planner.surface = {
        "target": "http://node4.anna.nssnode.cn:28403",
        "forms": [{"action": "index.php/user-login.html", "method": "POST",
                   "params": ["account", "password"]}],
        "routes": [],
    }
    state = SimpleNamespace(current_goal="node4.anna.nssnode.cn:28403 进行渗透测试",
                            planner=planner)
    url = PlannerMixin._cred_target(None, state)
    assert url == "http://node4.anna.nssnode.cn:28403/index.php/user-login.html"


class _StubClient:
    """所有请求都返回一个无关页面（既没有密码框也没有登录语义）。"""

    def __init__(self):
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append((method, url))
        return {"ok": True, "status": 200, "len": 88,
                "text": "<html><body>hello</body></html>", "headers": {}}


def test_spray_surface_zero_attempt_probe_is_honest():
    surface = {
        # 故意不给 target：模拟"只知道一个相对登录路径"的坏输入
        "routes": [{"url": "index.php/user-login.html", "status": 200}],
        "forms": [],
    }
    out = spray_surface(_StubClient(), surface, mode="product", max_attempts=10)
    assert out["found"] is False
    assert out["stop"] == "unreachable"
    probe = out["probe"]
    assert "0 次" in probe or "未发起" in probe
    assert "均未命中" not in probe, "0 次尝试时不能写成“候选均未命中”"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
