# -*- coding: utf-8 -*-
"""源码 sink → 强制读上下文任务（通用，不认目标）。"""
from types import SimpleNamespace

from deepagent.nodes import planner as P


def _state(sinks, attempts=0):
    sa = {"target": "C:/tmp/www.zip", "version": "6.0.3", "sinks": sinks}
    return SimpleNamespace(planner=SimpleNamespace(source_audit=sa, sink_attempts=attempts),
                           execution_round=2)


def test_sink_task_added_once_and_points_to_snippet():
    st = _state([{"type": "unserialize", "file": "app/controller/Api.php", "line": 61}])
    tasks = P._sink_tasks(st, [])
    assert len(tasks) == 1
    t = tasks[0]
    assert t["tool"] == "execute_python"
    assert "source_snippet" in t["arguments"]["code"]
    assert "app/controller/Api.php" in t["arguments"]["code"]
    assert st.planner.sink_attempts == 1
    assert P._sink_tasks(st, []) == []


def test_sink_hint_lists_top_sinks():
    st = _state([
        {"type": "file_read", "file": "a.php", "line": 10},
        {"type": "unserialize", "file": "b.php", "line": 20},
    ])
    hint = P._render_sink_hint(st)
    assert "unserialize" in hint and "b.php:20" in hint
    assert "source_snippet" in hint


def test_no_sinks_no_task():
    st = _state([])
    assert P._sink_tasks(st, []) == []
    assert P._render_sink_hint(st) == ""


def test_string_sinks_are_parsed():
    """source_audit.sinks 实际是 "type: file:line ..." 字符串。"""
    st = _state(["unserialize: app/controller/Api.php:61 片段...",
                 "include: app/controller/Index.php:12"])
    t = P._sink_tasks(st, [])
    assert t and t[0]["tool"] == "execute_python"
    assert "app/controller/Api.php" in t[0]["arguments"]["code"]
    assert "61" in t[0]["arguments"]["code"]
