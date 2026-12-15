# -*- coding: utf-8 -*-
"""强制验证：探测差异 →  planner 必须排 confirm_*。"""
from types import SimpleNamespace
from deepagent.nodes.planner import _force_confirm_tasks, _pending_confirm_targets


def _state(history):
    return SimpleNamespace(history=history, execution_round=3)


def test_pending_targets_picks_diff_params():
    st = _state([
        {"tool": "probe_param", "param": "theme", "url": "http://t/a.php", "verdict": "different"},
        {"tool": "http_fuzz", "param": "account", "url": "http://t/login", "evidence": "命中差异"},
        {"tool": "http_request", "param": "x", "url": "http://t/", "status": 200},
    ])
    t = _pending_confirm_targets(st)
    assert [x["param"] for x in t] == ["theme", "account"]


def test_force_adds_confirm_task_for_file_param():
    st = _state([{"tool": "param_discover", "param": "file", "url": "http://t/dl.php", "verdict": "hit"}])
    tasks = [{"tool": "http_surface", "desc": "x", "arguments": {"url": "http://t/"}}]
    out = _force_confirm_tasks(st, tasks)
    assert len(out) == 2
    assert out[1]["tool"] == "confirm_file_read"
    assert out[1]["arguments"]["param"] == "file"


def test_force_skips_already_confirming_param():
    st = _state([{"tool": "probe_param", "param": "id", "url": "http://t/", "verdict": "different"}])
    tasks = [{"tool": "confirm_sqli", "desc": "y", "arguments": {"param": "id"}}]
    out = _force_confirm_tasks(st, tasks)
    assert out == tasks


def test_force_redirect_param_uses_redirect_tool():
    st = _state([{"tool": "response_diff", "param": "url", "url": "http://t/", "diff": "different"}])
    out = _force_confirm_tasks(st, [])
    assert out and out[0]["tool"] == "confirm_redirect"
