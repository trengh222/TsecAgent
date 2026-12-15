# -*- coding: utf-8 -*-
"""子代理统一契约测试：9 个代理的计划形状、工具白名单、可分发执行。

目标不是覆盖每个启发式分支，而是保证"任何代理产出的任务都能被执行器接住"：
- 计划是 dict，字段齐全（tool/arguments/agent/goal/expected/hypothesis）；
- tools 在代理声明的工具集中；
- arguments 至少带 url/target，URL 是绝对地址；
- Orchestrator.dispatch 能把任务交给对应代理并通过 gateway 执行。
"""
from types import SimpleNamespace

import pytest

from deepagent.subagents.access import AccessAgent
from deepagent.subagents.auth import AuthAgent
from deepagent.subagents.client_side import ClientSideAgent
from deepagent.subagents.deser import DeserAgent
from deepagent.subagents.file import FileAgent
from deepagent.subagents.injection import InjectionAgent
from deepagent.subagents.orchestrator import Orchestrator
from deepagent.subagents.recon import ReconAgent
from deepagent.subagents.source import SourceAgent
from deepagent.subagents.validator import ValidatorAgent

AGENTS = [AuthAgent, DeserAgent, FileAgent, AccessAgent,
          ClientSideAgent, SourceAgent, ReconAgent, ValidatorAgent]


class FakeGateway:
    def __init__(self):
        self.calls = []

    async def call(self, tool, args, timeout=None):
        self.calls.append((tool, dict(args or {})))
        return {"ok": True, "output": {"status": 200, "len": 10}, "elapsed_ms": 1}


def _tree():
    return {
        "version": "6.0.3",
        "assets": [{"id": "A1", "kind": "source", "target": "http://t"}], "params": [], "chains": [],
        "entries": [
            {"id": "E1", "method": "GET", "path": "/api/users", "auth": False,
             "params": ["id"], "depends_on": [], "source": "audit"},
            {"id": "E2", "method": "POST", "path": "/api/update", "auth": True,
             "params": ["data"], "depends_on": [], "source": "audit"},
            {"id": "E3", "method": "GET", "path": "/api/list", "auth": True,
             "params": [], "depends_on": [], "source": "audit"},
        ],
        "sinks": [{"id": "S1", "file": "app/controller/Api.php", "line": 61,
                   "kind": "unserialize", "func": "unserialize", "param": "data"}],
        "coverage": {"E1": "unverified", "E2": "unverified", "E3": "unverified", "S1": "unverified"},
    }


def _planner(**over):
    p = dict(
        auth_session="auth",
        credentials=[{"session": "auth", "user": "admin", "password": "p",
                      "url": "http://t/admin/login"}],
        leaked_creds=[],
        param_diffs=[
            {"param": "id", "url": "http://t/api/user?id=1", "signal": ""},
            {"param": "q", "url": "http://t/search?q=1", "signal": "sql"},
            {"param": "kw", "url": "http://t/search", "signal": "xss"},
            {"param": "theme", "url": "http://t/download", "signal": "file"},
            {"param": "cmd", "url": "http://t/tool", "signal": "cmdi"},
        ],
        surface={"forms": [{"action": "/upload", "method": "POST", "params": ["file"]}]},
        findings=[{"id": "F1", "vuln_type": "file_read", "status": "CONFIRMED",
                   "confidence": "L1", "verification": [],
                   "evidence": {"entry": {"url": "http://t/download"}}}],
        source_audit={"target": "http://t", "version": "6.0.3",
                      "sinks": [{"id": "S1", "file": "app/controller/Api.php", "line": 61,
                                 "kind": "unserialize", "func": "unserialize"}]},
        subagent_attempts={},
    )
    p.update(over)
    return SimpleNamespace(**p)


def _state(planner=None):
    return SimpleNamespace(planner=planner or _planner(), goal="http://t/ 拿 flag",
                           session_id="t1", execution_round=1, current_tasks=[])


@pytest.fixture(autouse=True)
def _stub_tree(monkeypatch):
    import deepagent.tree as tree_mod
    monkeypatch.setattr(tree_mod, "load", lambda sid: _tree())


def _planned(cls):
    pl = _planner()
    if cls is AuthAgent:
        pl.auth_session = ""
    orch = Orchestrator(agents=[cls()], gateway=FakeGateway())
    return orch.plan(_state(pl), limit=5, per_agent=3)


def test_all_agents_produce_contract_shaped_tasks():
    for cls in AGENTS:
        tasks = _planned(cls)
        assert tasks, f"{cls.name} 没有产出计划（合成状态已覆盖其输入）"
        for t in tasks:
            assert isinstance(t, dict)
            for key in ("tool", "arguments", "agent", "goal", "expected", "hypothesis"):
                assert key in t, f"{cls.name} 缺字段 {key}"
            assert t["agent"] == cls.name
            assert t["tool"] in cls.tools, f"{cls.name} 计划了工具集外的 {t['tool']}"
            if t["tool"] == "execute_python":
                assert str(t["arguments"].get("code") or ""), f"{cls.name} 的代码为空"
                continue
            url = str(t["arguments"].get("url") or t["arguments"].get("target")
                      or t["arguments"].get("login_url") or "")
            assert url.startswith("http"), f"{cls.name} 的 URL 不是绝对地址: {url!r}"
            assert t["expected"], f"{cls.name} 的 expected 为空"


def test_all_agents_dispatch_through_gateway():
    import asyncio

    async def _run():
        for cls in AGENTS:
            gw = FakeGateway()
            orch = Orchestrator(agents=[cls()], gateway=gw)
            tasks = orch.plan(_state(_planner(auth_session="" if cls is AuthAgent else "auth")),
                              limit=5, per_agent=3)
            assert tasks
            res = await orch.dispatch(tasks[0])
            assert res.status == "ok", f"{cls.name} 分发失败: {res.error}"
            assert gw.calls, f"{cls.name} 没有调用 gateway"

    asyncio.run(_run())


def test_agent_specific_plans():
    logged_in = Orchestrator(agents=[AuthAgent()], gateway=FakeGateway()).plan(
        _state(_planner(auth_session="auth")), limit=5, per_agent=3)
    assert logged_in == []  # auth_session 已存在，不该再登录
    assert _planned(AuthAgent)[0]["tool"] == "login_session"
    assert _planned(DeserAgent)[0]["tool"] == "confirm_deser"
    file_task = _planned(FileAgent)[0]
    assert file_task["tool"] in ("confirm_file_read", "confirm_upload")
    assert _planned(AccessAgent)[0]["tool"] == "confirm_idor"
    # injection 不再亲自确证：它按 param_diffs 信号派生孙子代理；确证由孙子代理完成。
    pl = _planner()
    assert Orchestrator(agents=[InjectionAgent()], gateway=FakeGateway()).plan(
        _state(pl), limit=5, per_agent=3) == []
    children = {q["agent"] for q in getattr(pl, "agent_spawn_queue", [])}
    assert children == {"sqli"}  # cmdi/RCE 已拆为独立的 rce 代理，不再由 injection 派生
    assert _planned(ClientSideAgent)[0]["tool"] in ("confirm_xss", "confirm_redirect")
