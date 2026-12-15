# -*- coding: utf-8 -*-
"""AuthAgent 的 JWT 弱校验确证计划 + executor 的 JWT 提取。"""
from __future__ import annotations

from types import SimpleNamespace

from deepagent.nodes.executor import _note_jwt_tokens
from deepagent.subagents.auth import AuthAgent
from deepagent.subagents.base import task_key
from deepagent.runtime.contracts import TaskSpec

TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij"
TOKEN2 = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.abcdefghik"


def _planner(**kw):
    base = dict(
        surface={"target": "http://t.example",
                 "routes": [{"url": "http://t.example/admin", "existence": "real"},
                            {"url": "http://t.example/login", "existence": "real"}]},
        credentials=[], leaked_creds=[], auth_session="",
        jwt_tokens=[], pending_verifications=[], evidence_vault=[],
        chain_notes=[], assets=[], subagent_results=[],
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _state(pl, goal="http://t.example/ 拿 flag"):
    return SimpleNamespace(planner=pl, current_goal=goal, session_id="s1",
                           execution_round=1, current_results=[])


def test_auth_plans_confirm_jwt_from_registered_tokens():
    pl = _planner(jwt_tokens=[{"token": TOKEN, "url": "http://t.example/login"}])
    assert "confirm_jwt" in AuthAgent.tools
    tasks = AuthAgent().plan(_state(pl), limit=3)
    jwt_tasks = [t for t in tasks if t.tool == "confirm_jwt"]
    assert len(jwt_tasks) == 1
    t = jwt_tasks[0]
    assert t.arguments["token"] == TOKEN
    assert t.arguments["url"] == "http://t.example/admin"
    assert t.arguments["protected_url"] == "http://t.example/admin"
    assert t.arguments["session"] == ""


def test_auth_plans_jwt_even_when_session_exists():
    pl = _planner(auth_session="auth",
                  credentials=[{"user": "admin", "password": "123",
                                "url": "http://t.example/login"}],
                  jwt_tokens=[{"token": TOKEN, "url": "http://t.example/login"}])
    tasks = AuthAgent().plan(_state(pl), limit=3)
    assert [t.tool for t in tasks] == ["confirm_jwt"]


def test_auth_finds_jwt_in_evidence_vault():
    pl = _planner(evidence_vault=[{"content": f"Set-Cookie: token={TOKEN}; Path=/"}])
    tasks = AuthAgent().plan(_state(pl), limit=3)
    assert tasks and tasks[0].tool == "confirm_jwt"
    assert tasks[0].arguments["token"] == TOKEN


def test_auth_no_jwt_without_token():
    pl = _planner()
    assert AuthAgent().plan(_state(pl), limit=3) == []


def test_login_still_precedes_jwt():
    pl = _planner(jwt_tokens=[{"token": TOKEN, "url": ""}],
                  credentials=[{"user": "admin", "password": "1",
                                "url": "http://t.example/login"}])
    tasks = AuthAgent().plan(_state(pl), limit=3)
    assert [t.tool for t in tasks] == ["login_session", "confirm_jwt"]


def test_task_key_distinguishes_jwt_tokens():
    a = TaskSpec(goal="", agent="auth", tool="confirm_jwt",
                 arguments={"url": "http://t/admin", "token": TOKEN})
    b = TaskSpec(goal="", agent="auth", tool="confirm_jwt",
                 arguments={"url": "http://t/admin", "token": TOKEN2})
    assert task_key(a) != task_key(b)


def test_note_jwt_tokens_registers_from_results():
    pl = _planner()
    results = [{"task": {"tool": "http_request", "arguments": {"url": "http://t/login"}},
                "output": {"headers": {"Authorization": f"Bearer {TOKEN}"}}}]
    _note_jwt_tokens(pl, results, round_no=2)
    assert pl.jwt_tokens and pl.jwt_tokens[0]["token"] == TOKEN
    assert pl.jwt_tokens[0]["url"] == "http://t/login"
    assert pl.jwt_tokens[0]["round"] == 2
    _note_jwt_tokens(pl, results, round_no=3)
    assert len(pl.jwt_tokens) == 1  # 去重
