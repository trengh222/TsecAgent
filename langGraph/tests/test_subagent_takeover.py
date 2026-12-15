# -*- coding: utf-8 -*-
"""P2 接管单测：Auth/Source 计划 + merge_tasks 的去重/上限/开关。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from deepagent.subagents.auth import AuthAgent
from deepagent.subagents.orchestrator import Orchestrator
from deepagent.subagents.source import SourceAgent
from deepagent.subagents import takeover


@pytest.fixture(autouse=True)
def _legacy_takeover_mode(monkeypatch):
    """本文件验证旧 takeover 行为；独立模式下计划由 dispatch 直接执行。"""
    monkeypatch.setenv("AGENT_INDEPENDENT", "0")


def _state(creds=None, auth_session="", tasks=None):
    return SimpleNamespace(
        session_id="s1",
        current_goal="http://t.example/",
        current_tasks=list(tasks or []),
        planner=SimpleNamespace(
            surface={"target": "http://t.example"},
            credentials=list(creds or []),
            auth_session=auth_session,
            subagent_attempts={},
        ),
    )


def test_auth_plans_login_when_credentials_and_no_session():
    st = _state(creds=[{"user": "admin", "password": "12345", "url": "http://t.example/login"}])
    tasks = AuthAgent().plan(st)
    assert len(tasks) == 1
    assert tasks[0].tool == "login_session"
    assert tasks[0].arguments["user"] == "admin"

    st2 = _state(creds=[{"user": "admin", "password": "1", "url": "http://t.example/login"}],
                 auth_session="auth")
    assert AuthAgent().plan(st2) == []


def test_source_plans_snippet_read(monkeypatch):
    from deepagent import tree as tree_mod

    monkeypatch.setattr(tree_mod, "load", lambda sid: {
        "assets": [{"target": "/tmp/src"}],
        "sinks": [{"id": "S1", "kind": "unserialize", "file": "app/controller/Api.php:61"}],
        "coverage": {"S1": "untested"},
    })
    tasks = SourceAgent().plan(_state())
    assert len(tasks) == 1
    code = tasks[0].arguments["code"]
    assert "source_snippet" in code and "app/controller/Api.php" in code and "61" in code


def test_merge_adds_and_dedupes(monkeypatch):
    st = _state(creds=[{"user": "admin", "password": "12345", "url": "http://t.example/login"}])
    added = takeover.merge_tasks(st, limit=2)
    assert added == ["login_session|GET|"]
    assert len(st.current_tasks) == 1
    assert st.current_tasks[0]["source"] == "subagent"

    # 同一任务已存在 → 不重复加
    st2 = _state(creds=[{"user": "admin", "password": "12345", "url": "http://t.example/login"}],
                 tasks=[{"tool": "login_session", "arguments": {"login_url": "http://t.example/login"}}])
    assert takeover.merge_tasks(st2, limit=2) == []


def test_merge_attempt_cap(monkeypatch):
    st = _state(creds=[{"user": "admin", "password": "12345", "url": "http://t.example/login"}])
    assert takeover.merge_tasks(st, limit=2) == ["login_session|GET|"]
    st.current_tasks = []
    assert takeover.merge_tasks(st, limit=2) == ["login_session|GET|"]
    st.current_tasks = []
    assert takeover.merge_tasks(st, limit=2) == []  # 已尝试 2 次


def test_merge_disabled_by_env(monkeypatch):
    monkeypatch.setenv("AGENT_TAKEOVER", "0")
    st = _state(creds=[{"user": "admin", "password": "12345", "url": "http://t.example/login"}])
    assert takeover.merge_tasks(st, limit=2) == []
    assert st.current_tasks == []


def test_merge_fair_one_per_agent(monkeypatch):
    class _FakeOrch:
        def plan(self, state, limit=0):
            return [
                {"agent": "auth", "tool": "login_session", "arguments": {"login_url": "http://t/a"}},
                {"agent": "auth", "tool": "login_session", "arguments": {"login_url": "http://t/b"}},
                {"agent": "recon", "tool": "http_request", "arguments": {"url": "http://t/c"}},
            ]

    monkeypatch.setattr(takeover, "Orchestrator", lambda: _FakeOrch())
    st = _state()
    added = takeover.merge_tasks(st, limit=3)
    assert len(added) == 2
    agents = [t["agent"] for t in st.current_tasks]
    assert agents.count("auth") == 1 and agents.count("recon") == 1


def test_merge_agent_next_adds_and_clears(monkeypatch):
    st = _state()
    st.planner.subagent_next = [
        {"agent": "deser", "tool": "confirm_deser", "arguments": {"url": "http://t/a"}, "source": "subagent"},
        {"agent": "access", "tool": "confirm_idor", "arguments": {"url": "http://t/b"}, "source": "subagent"},
    ]
    added = takeover.merge_agent_next(st, limit=2)
    assert len(added) == 2
    assert [t["agent"] for t in st.current_tasks] == ["deser", "access"]
    assert st.planner.subagent_next == []


def test_merge_agent_next_dedupes_and_keeps_pending(monkeypatch):
    st = _state(tasks=[{"tool": "confirm_deser", "arguments": {"url": "http://t/a"}}])
    st.planner.subagent_next = [
        {"agent": "deser", "tool": "confirm_deser", "arguments": {"url": "http://t/a"}, "source": "subagent"},
        {"agent": "access", "tool": "confirm_idor", "arguments": {"url": "http://t/b"}, "source": "subagent"},
    ]
    added = takeover.merge_agent_next(st, limit=2)
    assert added == ["confirm_idor|GET|http://t/b"]
    # 被去重的那条仍留在 pending，下一轮可再试（若参数变化）
    assert len(st.planner.subagent_next) == 1


def test_orchestrator_auth_first():
    names = [a.name for a in Orchestrator().agents]
    assert names[0] == "auth"
    assert "source" in names
