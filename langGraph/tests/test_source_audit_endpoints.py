# -*- coding: utf-8 -*-
"""source_audit 入口推导回归：controller/action → method+path。

强制未鉴权复放（executor._source_audit_once）依赖审计输出里带 method/path，
否则复放循环拿到空路径直接 continue（历史 bug：日志只有 source_audit_facts、
从无 unauth_forced）。
"""
import os
import zipfile

from deepagent.source_audit import audit_zip, _action_method, _action_path, _controller_slug


def _make_zip(tmp_path) -> str:
    p = os.path.join(str(tmp_path), "src.zip")
    files = {
        "app/controller/Api.php": (
            "<?php\nclass Api\n{\n"
            "  public function users() { return Db::name('admin')->select(); }\n"
            "  public function update() { $d = unserialize(input('data')); }\n"
            "  public function list() { if (!Session::get('uid')) return []; }\n"
            "  public function test() { }\n"
            "}\n"),
        "app/controller/UserController.php": "<?php\nclass UserController { public function add() {} }\n",
        "config/route.php": "<?php\nRoute::get('think', function () { return 'hello'; });\n",
    }
    with zipfile.ZipFile(p, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
    return p


def test_action_endpoints_derived(tmp_path):
    p = _make_zip(tmp_path)
    r = audit_zip(p)
    api = {a["action"]: a for a in r["actions"] if a["file"].endswith("Api.php")}
    assert api["users"]["path"] == "/api/users"
    assert api["users"]["method"] == "GET"
    assert api["users"]["auth"] is False
    assert api["update"]["path"] == "/api/update"
    assert api["update"]["method"] == "POST"
    assert api["list"]["auth"] is True
    eps = {(e["method"], e["path"]) for e in r["endpoints"]}
    assert ("GET", "/api/users") in eps
    assert ("POST", "/api/update") in eps
    assert ("POST", "/user/add") in eps


def _make_executor():
    """构造只带 meta_executor 的最小 ExecutorMixin（不跑图）。"""
    from deepagent.nodes.executor import ExecutorMixin

    ex = ExecutorMixin.__new__(ExecutorMixin)
    ex._source_audited = False
    calls = []

    class _Meta:
        async def execute(self, task):
            calls.append(task)
            if task.get("tool") != "execute_python":
                return {"success": True, "output": {}}
            return {"success": True, "output": {
                "version": "6.1.4", "sinks": ["unserialize($_POST[data])"],
                "sink_counts": {}, "deser": [], "unauth_actions": [],
                "gadgets": [], "route_lines": []}}

    ex.meta_executor = _Meta()
    return ex, calls


def test_source_audit_ignores_stale_temp_zip(tmp_path, monkeypatch):
    """只认本轮任务里的 zip URL：机器上残留的旧 zip 不该被当成本目标的源码。"""
    import asyncio
    from types import SimpleNamespace
    import deepagent.nodes.executor as ex_mod

    (tmp_path / "www.zip").write_bytes(b"PK\x03\x04")
    monkeypatch.setattr(ex_mod.tempfile, "gettempdir", lambda: str(tmp_path))
    ex, calls = _make_executor()
    state = SimpleNamespace(current_goal="扫描 http://t/", planner=SimpleNamespace())
    asyncio.run(ex._source_audit_once(state, [{
        "task": {"tool": "execute_shell", "arguments": {"command": "curl -I http://t/"}},
        "success": True}]))

    assert calls == []
    assert ex._source_audited is False


def test_source_audit_uses_task_zip_url(tmp_path, monkeypatch):
    """任务参数里出现 zip URL（哪怕是超时的 curl）→ 审计代码自己去拉。"""
    import asyncio
    from types import SimpleNamespace
    import deepagent.nodes.executor as ex_mod

    monkeypatch.setattr(ex_mod.tempfile, "gettempdir", lambda: str(tmp_path))
    ex, calls = _make_executor()
    state = SimpleNamespace(current_goal="扫描 http://t/", planner=SimpleNamespace())
    asyncio.run(ex._source_audit_once(state, [{
        "task": {"tool": "execute_shell",
                 "arguments": {"command": "curl -o www.zip http://t/www.zip"}},
        "success": False}]))

    assert len(calls) == 1
    code = calls[0]["arguments"]["code"]
    assert "http://t/www.zip" in code and "urlretrieve" in code
    assert state.planner.source_audit["version"] == "6.1.4"



def test_slug_and_method_helpers():
    assert _controller_slug("app/controller/Api.php") == "api"
    assert _controller_slug("app/controller/UserController.php") == "user"
    assert _controller_slug("app/controller/Admin.php") == "admin"
    assert _action_method("users") == "GET"
    assert _action_method("update") == "POST"
    assert _action_method("add") == "POST"
    assert _action_method("login") == "POST"
    assert _action_path("api", "users") == "/api/users"
    assert _action_path("", "users") == ""
