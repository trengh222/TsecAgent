# -*- coding: utf-8 -*-
import types

from deepagent import capability as C


def _state(**pl):
    base = dict(surface={"entries": []}, auth_session=None, source_audit=None,
                goal_artifact={}, facts=[], leaked_creds=[])
    base.update(pl)
    return types.SimpleNamespace(current_goal="http://h:8080/", planner=types.SimpleNamespace(**base))


def test_param_gap_and_task():
    st = _state(surface={"entries": [{"method": "GET", "path": "/api/l", "params": ["id"]}]})
    g = C.gaps(st)
    assert any(x["kind"] == "param" for x in g)
    t = C.gap_tasks(st)
    assert t and t[0]["tool"] == "probe_param"
    assert t[0]["arguments"]["url"] == "http://h:8080/api/l"
    assert "信息缺口" in C.render_hint(g)


def test_no_gap_when_session_and_probe():
    st = _state(surface={"entries": [{"path": "/api/l", "params": ["id"]}]},
                auth_session={"cookie": "sid=1", "verified": True},
                facts=["probe_param id param_effective=True"])
    kinds = [x["kind"] for x in C.gaps(st)]
    assert "param" not in kinds and "session" not in kinds
    assert C.gap_tasks(st) == []


def test_source_gap_task():
    st = _state(facts=["http://h/site-src.zip 200 len=3899579"])
    g = C.gaps(st)
    assert any(x["kind"] == "source" for x in g)
    t = C.gap_tasks(st)
    assert t and t[0]["tool"] == "http_request"
    assert t[0]["arguments"]["url"] == "http://h/site-src.zip"


def test_param_gap_from_forms():
    st = _state(surface={"entries": [], "params": [], "forms": [
        {"action": "/api/login", "method": "POST", "params": ["username", "password"]}]})
    g = C.gaps(st)
    assert any(x["kind"] == "param" and x["param"] == "username" for x in g)
    t = C.gap_tasks(st)
    assert t and t[0]["arguments"]["url"] == "http://h:8080/api/login"


def test_session_gap_suggests_cred_spray_with_leak():
    st = _state(surface={"entries": [{"path": "/login", "params": []}]},
                leaked_creds=[{"account": "admin", "password": "123456"}])
    g = C.gaps(st)
    s = [x for x in g if x["kind"] == "session"][0]
    assert s["tool"] == "cred_spray" and "泄露凭据" in s["reason"]
