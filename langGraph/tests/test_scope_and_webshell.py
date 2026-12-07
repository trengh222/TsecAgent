"""授权范围（engagement scope）与 webshell_exec 的单元测试。

覆盖：
- 声明文件缺失时 scope 关闭（不拦截），行为与旧版一致；
- 声明后白名单内放行、白名单外拒绝，错误结果里带目标清单；
- `_build_identity_task` 在授权范围内用更宽的档位与次数上限；
- `webshell_exec` 的 GET/POST 两种传参方式与 output 截断。
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from deepagent import scope


@pytest.fixture()
def scoped(tmp_path, monkeypatch):
    """把 scope 指向临时 engagement.yaml，测试结束后恢复。"""
    path = tmp_path / "engagement.yaml"
    path.write_text(
        "authorized: true\n"
        "profile: lab\n"
        "targets:\n"
        "  - 10.0.0.5:8080\n"
        "  - 127.0.0.1\n"
        "allow:\n"
        "  cred_spray_modes: [product, small, large]\n"
        "  max_attempts_per_target: 900\n"
        "  shell: true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(scope, "_SCOPE_FILE", path)
    scope.reset_cache()
    yield path
    scope.reset_cache()


def test_scope_disabled_without_file(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "_SCOPE_FILE", tmp_path / "missing.yaml")
    scope.reset_cache()
    try:
        assert scope.enabled() is False
        assert scope.is_allowed("https://anything.example.com/") is True
        assert scope.violation("https://anything.example.com/") is None
    finally:
        scope.reset_cache()


def test_scope_allowlist_hit_and_miss(scoped):
    assert scope.enabled() is True
    assert scope.is_allowed("http://10.0.0.5:8080/admin.php") is True
    assert scope.is_allowed("http://127.0.0.1:28935/") is True  # 只有 host 的条目按 host 匹配
    assert scope.is_allowed("http://127.0.0.1:9999/") is True
    assert scope.is_allowed("http://10.0.0.6:8080/") is False
    assert scope.is_allowed("https://evil.example.com/") is False


def test_scope_violation_returns_actionable_error(scoped):
    denied = scope.violation("http://10.0.0.9:8080/x")
    assert denied and denied["blocked_by_scope"] is True
    assert denied["ok"] is False
    assert "10.0.0.9:8080" in denied["error"]
    assert "10.0.0.5:8080" in denied["authorized_targets"]


def test_identity_task_uses_aggressive_mode_in_scope(scoped):
    from deepagent import graph_support

    task = graph_support._build_identity_task("http://10.0.0.5:8080/admin.php?m=user&f=login", "admin")
    assert task["tool"] == "cred_spray"
    assert task["arguments"]["mode"] == "large"
    assert task["arguments"]["max_attempts"] == 900


def test_scope_view_mentions_budget_and_shell(scoped):
    from deepagent.nodes.planner import PlannerMixin

    view = PlannerMixin._scope_view(SimpleNamespace(planner=SimpleNamespace(), current_goal=""), SimpleNamespace(planner=SimpleNamespace()))
    assert "授权范围" in view
    assert "900" in view
    assert "webshell" in view


def test_no_scope_file_still_carries_aggressive_capability(tmp_path, monkeypatch):
    """删掉白名单后能力不回落：四档 + 900 次 + webshell，且视图仍渲染能力段。"""
    from deepagent import graph_support
    from deepagent.nodes.planner import PlannerMixin

    monkeypatch.setattr(scope, "_SCOPE_FILE", tmp_path / "missing.yaml")
    scope.reset_cache()
    try:
        assert scope.enabled() is False
        assert scope.cred_modes() == ["product", "small", "medium", "large"]
        assert scope.max_attempts() == 900
        assert scope.allow_shell() is True
        task = graph_support._build_identity_task("http://t/admin.php?m=user&f=login", "admin")
        assert task["arguments"]["mode"] == "large"
        assert task["arguments"]["max_attempts"] == 900
        view = PlannerMixin._scope_view(
            SimpleNamespace(planner=SimpleNamespace(), current_goal=""),
            SimpleNamespace(planner=SimpleNamespace()),
        )
        assert "运行能力" in view
        assert "900" in view
        assert "webshell" in view
    finally:
        scope.reset_cache()


class _FakeClient:
    def __init__(self):
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, **kw})
        return {"ok": True, "status": 200, "len": 12, "text": "uid=33(www-data) gid=33"}


@pytest.fixture()
def scope_off(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "_SCOPE_FILE", tmp_path / "none.yaml")
    scope.reset_cache()
    yield
    scope.reset_cache()


def test_webshell_exec_get_encodes_command(scope_off):
    from deepagent.chat_server import _webshell_exec_tool

    client = _FakeClient()
    tool = _webshell_exec_tool(client)
    out = asyncio.run(tool(url="http://x/shell.php", cmd="id; uname -a", param="cmd"))
    assert client.calls[0]["method"] == "GET"
    assert "cmd=id%3B%20uname%20-a" in client.calls[0]["url"]
    assert out["cmd"] == "id; uname -a"
    assert "uid=33" in out["output"]


def test_webshell_exec_post_sends_form(scope_off):
    from deepagent.chat_server import _webshell_exec_tool

    client = _FakeClient()
    tool = _webshell_exec_tool(client)
    out = asyncio.run(tool(url="http://x/shell.php", cmd="whoami", param="c", method="POST"))
    assert client.calls[0]["method"] == "POST"
    assert client.calls[0]["data"] == {"c": "whoami"}
    assert out["output"].startswith("uid=33")
