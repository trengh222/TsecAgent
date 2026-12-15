# -*- coding: utf-8 -*-
import types

from deepagent import tree as T


def _state(sid="s1"):
    return types.SimpleNamespace(session_id=sid, current_goal="http://h:8080/", planner=None,
                                 execution_round=1)


def test_build_tree_entries_and_sinks():
    audit = {
        "version": "6.0.3",
        "unauth_actions": ["GET /api/users", "{'method': 'GET', 'path': '/api/test', 'auth': False}"],
        "sinks": ["unserialize:app/controller/Api.php:61", "file_read:app.php:9"],
    }
    tree = T.build_tree(_state(), audit)
    paths = [e["path"] for e in tree["entries"]]
    assert "/api/users" in paths and "/api/test" in paths
    assert len(tree["sinks"]) == 2
    assert all(v in ("unverified", "untested") for v in tree["coverage"].values())


def test_next_tasks_uncovered_only():
    tree = {"entries": [{"id": "E1", "method": "GET", "path": "/a", "auth": False, "params": []},
                        {"id": "E2", "method": "GET", "path": "/b", "auth": True, "params": []}],
            "sinks": [], "coverage": {"E1": "unverified"}}
    ts = T.next_tasks(tree, "http://h")
    assert len(ts) == 1 and ts[0]["arguments"]["url"] == "http://h/a"
    tree["coverage"]["E1"] = "covered"
    assert T.next_tasks(tree, "http://h") == []


def test_update_coverage_marks_covered():
    tree = {"entries": [{"id": "E1", "method": "GET", "path": "/a", "auth": False, "params": []}],
            "sinks": [], "coverage": {"E1": "unverified"}}
    results = [{"success": True, "task": {"tool": "http_request",
                                          "arguments": {"method": "GET", "url": "http://h/a"}}}]
    assert T.update_coverage(tree, results) >= 1
    assert tree["coverage"]["E1"] == "covered"


def test_render_hint_lists_uncovered():
    tree = {"entries": [{"id": "E1", "method": "GET", "path": "/x", "auth": False, "params": []}],
            "sinks": [], "coverage": {"E1": "unverified"}}
    hint = T.render_hint(tree)
    assert "GET /x" in hint


def test_sink_depends_on_entry():
    st = _state("s_dep")
    audit = {"unauth_actions": [{"method": "POST", "path": "/Api.php", "auth": False}],
             "sinks": [{"kind": "unserialize", "file": "Api.php:61", "param": "data",
                        "snippet": "unserialize($data)"}]}
    t = T.build_tree(st, audit)
    assert t["sinks"][0]["depends_on"] == [t["entries"][0]["id"]]
    assert "unserialize($data)" in T.render_hint({"entries": t["entries"],
                                                     "sinks": t["sinks"],
                                                     "coverage": t["coverage"]})


def test_sink_task_waits_for_entry_coverage():
    st = _state("s_wait")
    audit = {"unauth_actions": [{"method": "POST", "path": "/Api.php", "auth": False}],
             "sinks": [{"kind": "unserialize", "file": "Api.php:61", "param": "data"}]}
    t = T.build_tree(st, audit)
    tasks = T.next_tasks(t, origin="http://t", limit=4)
    assert all(x["tool"] != "probe_param" for x in tasks)
    t["coverage"][t["entries"][0]["id"]] = "covered"
    tasks = T.next_tasks(t, origin="http://t", limit=4)
    assert any(x["tool"] == "probe_param" for x in tasks)


def test_blockers_param_only_after_entry_covered():
    st = _state("s_block")
    audit = {"unauth_actions": [{"method": "POST", "path": "/Api.php", "auth": False}],
             "sinks": [{"kind": "unserialize", "file": "Api.php:61", "param": ""}]}
    t = T.build_tree(st, audit)
    assert not T.blockers(t)
    t["coverage"][t["entries"][0]["id"]] = "covered"
    assert any(b["kind"] == "param" for b in T.blockers(t))
