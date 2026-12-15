# -*- coding: utf-8 -*-
"""其余子代理（Injection/ClientSide/File/Access）的计划逻辑。"""
from types import SimpleNamespace

from deepagent.subagents.access import AccessAgent
from deepagent.subagents.client_side import ClientSideAgent
from deepagent.subagents.file import FileAgent
from deepagent.subagents.injection import InjectionAgent
from deepagent.subagents.orchestrator import Orchestrator


def _state(planner):
    return SimpleNamespace(planner=planner, goal="http://t/")


def _planner(**kw):
    base = dict(param_diffs=[], auth_session="", surface={})
    base.update(kw)
    return SimpleNamespace(**base)


def test_injection_spawns_child_agents_per_signal():
    from deepagent.subagents.injection_family import SqliAgent

    pl = _planner(param_diffs=[{"param": "q", "url": "http://t/s?q=1", "signal": "sql"}])
    assert InjectionAgent().plan(_state(pl)) == []
    queue = getattr(pl, "agent_spawn_queue", [])
    assert len(queue) == 1 and queue[0]["agent"] == "sqli"
    spec = pl.goal_specs[queue[0]["spec_id"]]
    assert spec["agent"] == "sqli" and spec["status"] == "pending"
    out = SqliAgent().plan(_state(pl))
    assert len(out) == 1
    assert out[0].tool == "confirm_sqli"
    assert out[0].arguments["param"] == "q"


def test_injection_skips_unknown_signal():
    pl = _planner(param_diffs=[{"param": "q", "url": "http://t/s?q=1", "signal": ""}])
    assert InjectionAgent().plan(_state(pl)) == []
    assert getattr(pl, "agent_spawn_queue", []) == []


def test_client_side_xss_and_redirect():
    pl = _planner(param_diffs=[{"param": "kw", "url": "http://t/s", "signal": "xss"}])
    out = ClientSideAgent().plan(_state(pl))
    assert out and out[0].tool == "confirm_xss"
    pl2 = _planner(param_diffs=[{"param": "next", "url": "http://t/r", "signal": "redirect"}])
    assert ClientSideAgent().plan(_state(pl2))[0].tool == "confirm_redirect"


def test_file_agent_prefers_file_param_then_upload_form():
    pl = _planner(param_diffs=[{"param": "theme", "url": "http://t/dl", "signal": "file"}])
    out = FileAgent().plan(_state(pl))
    assert out and out[0].tool == "confirm_file_read"
    surface = {"forms": [{"action": "/upload", "method": "POST", "params": ["file", "name"]}]}
    pl2 = _planner(surface=surface)
    out2 = FileAgent().plan(_state(pl2))
    assert out2 and out2[0].tool == "confirm_upload"
    assert out2[0].arguments["field"] == "file"


def test_access_agent_requires_session_and_id_param():
    pl = _planner(auth_session="", param_diffs=[{"param": "id", "url": "http://t/u", "signal": ""}])
    assert AccessAgent().plan(_state(pl)) == []
    pl2 = _planner(auth_session="auth", param_diffs=[{"param": "id", "url": "http://t/u", "signal": ""}])
    out = AccessAgent().plan(_state(pl2))
    assert out and out[0].tool == "confirm_idor"
    assert out[0].arguments["session_auth"] == "auth"


def test_orchestrator_order_covers_all_agents():
    names = [a.name for a in Orchestrator().agents]
    assert names == ["auth", "deser", "file", "access", "injection",
                     "rce", "client", "source", "recon", "validator"]
