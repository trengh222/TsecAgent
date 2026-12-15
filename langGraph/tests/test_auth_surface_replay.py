"""登录态回放 helper 的行为测试（不依赖真实工具/网络）。

2026-12-08 实测：agent 未登录就探测 /api/update、/api/list，被登录页挡住后判
"入口不存在"。修复后凭据建立会话时，用新 session 回放已发现端点。
"""

import asyncio
from types import SimpleNamespace

import deepagent.caido_facts as cf
from deepagent.nodes.executor import _replay_auth_surface


class _FakeExec:
    def __init__(self):
        self.calls = []

    async def execute(self, task):
        self.calls.append(task)
        return {"success": True, "output": {"status": 200, "len": 12, "url": task["arguments"]["url"]}}


class _FakeStore:
    def __init__(self, facts):
        self._facts = facts
        self.ingested = 0

    def facts(self):
        return self._facts

    def all(self):
        return self._facts

    def ingest_flow(self, flow):
        self.ingested += 1

    def save(self):
        pass


def test_replay_auth_surface_uses_session_and_appends_results(monkeypatch):
    facts = [
        SimpleNamespace(type=cf.T_ENDPOINT, value={"url": "http://t.local/api/users"}),
        SimpleNamespace(type=cf.T_ENDPOINT, value={"url": "http://t.local/api/list"}),
        SimpleNamespace(type=cf.T_ENDPOINT, value={"url": "http://t.local/api/list"}),  # 重复
    ]
    store = _FakeStore(facts)
    monkeypatch.setattr(cf, "for_session", lambda: store)
    monkeypatch.setattr(cf, "flow_from_result", lambda r, t: type("F", (), {"status": 200})())

    ex = _FakeExec()
    executor = type("E", (), {"meta_executor": ex})()
    results = []
    asyncio.run(
        _replay_auth_surface(executor, None, results, "auth")
    )

    # 每个端点只打一次，且必须带新会话
    urls = [c["arguments"]["url"] for c in ex.calls]
    assert urls == ["http://t.local/api/users", "http://t.local/api/list"]
    assert all(c["arguments"]["session"] == "auth" for c in ex.calls)
    # 结果回到本轮 evidence，facts 入账
    assert len(results) == 2 and results[0]["task"]["desc"] == "登录态回放"
    assert store.ingested == 2


def test_replay_auth_surface_no_endpoints_is_noop(monkeypatch):
    store = _FakeStore([])
    monkeypatch.setattr(cf, "for_session", lambda: store)
    ex = _FakeExec()
    executor = type("E", (), {"meta_executor": ex})()
    asyncio.run(
        _replay_auth_surface(executor, None, [], "auth")
    )
    assert ex.calls == []
