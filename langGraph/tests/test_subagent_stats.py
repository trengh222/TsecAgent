# -*- coding: utf-8 -*-
"""子代理统计：计数写入（takeover/executor 共用 stats）与 metrics 呈现。"""
from types import SimpleNamespace

import pytest

from deepagent import metrics
from deepagent.subagents import stats as sub_stats
from deepagent.subagents import takeover


@pytest.fixture(autouse=True)
def _legacy_takeover_mode(monkeypatch):
    """本文件验证 takeover 计数（旧路径）；独立模式下 takeover 不再并入队列。"""
    monkeypatch.setenv("AGENT_INDEPENDENT", "0")


def _planner(**kw):
    p = dict(auth_session="auth", subagent_attempts={}, subagent_stats={},
             param_diffs=[], surface={}, credentials=[], leaked_creds=[],
             confirmed_vulns=[], user_questions=[], total_rounds=1, stop_reason="")
    p.update(kw)
    return SimpleNamespace(**p)


def test_bump_and_snapshot():
    pl = _planner()
    sub_stats.bump(pl, "deser", "planned")
    sub_stats.bump(pl, "deser", "executed")
    sub_stats.bump(pl, "deser", "ok")
    sub_stats.bump(pl, "recon", "planned")
    snap = sub_stats.snapshot(pl)
    assert snap["deser"] == {"planned": 1, "executed": 1, "ok": 1, "confirmed": 0}
    assert snap["recon"]["planned"] == 1
    assert sub_stats.summary(pl) == {"planned": 2, "executed": 1, "ok": 1, "confirmed": 0}


def test_bump_ignores_unknown_field_and_empty_agent():
    pl = _planner()
    sub_stats.bump(pl, "", "planned")
    sub_stats.bump(pl, "deser", "bogus")
    assert sub_stats.snapshot(pl) == {}


def test_takeover_counts_planned(monkeypatch):
    import deepagent.tree as tree_mod
    tree = {"entries": [{"id": "E1", "method": "GET", "path": "/api/users", "auth": False},
                        {"id": "E2", "method": "POST", "path": "/api/update", "auth": True},
                        {"id": "E3", "method": "GET", "path": "/api/list", "auth": True}],
            "sinks": [{"id": "S1", "file": "app/controller/Api.php", "line": 61,
                       "kind": "unserialize", "param": "data"}],
            "coverage": {"E1": "unverified", "E2": "unverified", "E3": "unverified"},
            "assets": [{"target": "http://t"}], "params": [], "chains": []}
    monkeypatch.setattr(tree_mod, "load", lambda sid: tree)
    pl = _planner()
    state = SimpleNamespace(planner=pl, goal="http://t/", session_id="s1",
                            current_tasks=[], execution_round=1)
    added = takeover.merge_tasks(state, limit=2)
    assert added
    snap = sub_stats.snapshot(pl)
    assert sum(r["planned"] for r in snap.values()) == len(added)
    # 第二次只允许加入尚未出现的任务：计划数只增不重复
    added2 = takeover.merge_tasks(state, limit=2)
    total = sum(r["planned"] for r in sub_stats.snapshot(pl).values())
    assert total == len(added) + len(added2)


def test_metrics_collect_exposes_subagents():
    pl = _planner()
    sub_stats.bump(pl, "deser", "planned")
    sub_stats.bump(pl, "deser", "executed")
    sub_stats.bump(pl, "deser", "ok")
    state = SimpleNamespace(planner=pl, executor=SimpleNamespace(execution_history=[]))
    rec = metrics.collect(state, available_tools=["http_request"])
    assert rec["subagents"]["rows"]["deser"]["planned"] == 1
    assert rec["subagents"]["total"]["executed"] == 1
    md = metrics.render_md(rec)
    assert "子代理（计划/执行/成功）" in md
    assert "deser 1/1/1" in md
