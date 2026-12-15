# -*- coding: utf-8 -*-
"""参数差异结构化 → 强制确证：通用形状，不依赖具体目标。"""
from types import SimpleNamespace

from deepagent.nodes.executor import _collect_param_diffs
from deepagent.nodes.planner import _force_confirm_tasks


def test_collect_from_hits():
    d = _collect_param_diffs([
        {"tool": "param_discover", "url": "http://t/a", "hits": [{"name": "file"}, {"name": "id"}]},
    ])
    assert [x["param"] for x in d] == ["file", "id"]
    assert d[0]["source"] == "param_discover"


def test_collect_from_probe_diff():
    d = _collect_param_diffs([
        {"tool": "probe_param", "url": "http://t/a", "param": "theme", "verdict": "different"},
        {"tool": "probe_param", "url": "http://t/a", "param": "x", "verdict": "same"},
    ])
    assert [x["param"] for x in d] == ["theme"]


def test_collect_from_params_list():
    d = _collect_param_diffs([
        {"tool": "http_fuzz", "url": "http://t/a",
         "params": [{"name": "cmd", "status": "different"}, {"name": "ok", "status": "same"}]},
    ])
    assert [x["param"] for x in d] == ["cmd"]


def test_force_confirm_uses_param_diffs():
    st = SimpleNamespace(
        history=[],
        planner=SimpleNamespace(param_diffs=[{"param": "file", "url": "http://t/dl", "source": "probe_param"}]),
        execution_round=2,
    )
    out = _force_confirm_tasks(st, [])
    assert out and out[0]["tool"] == "confirm_file_read"
    assert out[0]["reason"] == "forced_confirm"


def test_force_confirm_dedupe_with_task_args():
    st = SimpleNamespace(
        history=[],
        planner=SimpleNamespace(param_diffs=[{"param": "id", "url": "http://t/", "source": "probe"}]),
        execution_round=2,
    )
    tasks = [{"tool": "confirm_sqli", "arguments": {"param": "id"}}]
    assert _force_confirm_tasks(st, tasks) == tasks
