# -*- coding: utf-8 -*-
"""存储型 sink 链：确定性任务（读源码 → 写入 → 触发）。"""
from types import SimpleNamespace

import pytest

from deepagent import tree
from deepagent.nodes import planner as pl


@pytest.fixture(autouse=True)
def _legacy_chain_mode(monkeypatch):
    """本文件验证确定性链任务注入（旧路径）；独立子代理模式下由 DeserAgent 执行。"""
    monkeypatch.setenv("AGENT_INDEPENDENT", "0")


def _tree():
    return {
        "assets": [{"target": "C:/tmp/www.zip"}],
        "sinks": [{"kind": "unserialize", "file": "app/controller/Api.php", "param": "data"}],
        "entries": [
            {"method": "POST", "path": "/api/login"},
            {"method": "POST", "path": "/api/update"},
            {"method": "GET", "path": "/api/list"},
            {"method": "GET", "path": "/api/test"},
        ],
    }


def _state(stage=0):
    p = SimpleNamespace(auth_session={"session": "auth"}, deser_stage=stage)
    return {"planner": p, "current_goal": "http://h/", "execution_round": 1}, p


def test_stored_chain_step_picks_write_and_trigger():
    step = tree.stored_chain_step(_tree(), "http://h")
    assert step["write_url"] == "http://h/api/update"
    assert step["trigger_url"] == "http://h/api/list"
    assert step["func"] == "update"
    assert step["field"] == "data"
    assert step["source"] == "C:/tmp/www.zip"


def test_stage0_reads_write_function_source():
    state, p = _state(0)
    tasks = pl._deser_chain_tasks(state, [], _tree())
    assert [t["tool"] for t in tasks] == ["execute_python"]
    assert "Api.php" in tasks[0]["arguments"]["code"]
    assert "function" in tasks[0]["arguments"]["code"]
    assert p.deser_stage == 1


def test_stage1_writes_then_triggers():
    state, p = _state(1)
    tasks = pl._deser_chain_tasks(state, [], _tree())
    assert [t["tool"] for t in tasks] == ["http_request", "http_request"]
    assert tasks[0]["arguments"]["method"] == "POST"
    assert tasks[0]["arguments"]["data"]["data"].startswith('O:8:"stdClass"')
    assert tasks[1]["arguments"]["url"].endswith("/api/list")
    assert p.deser_stage == 2
    # 只推进一次，不重复排队
    state2, _ = _state(2)
    assert pl._deser_chain_tasks(state2, [], _tree()) == []



def test_deser_view_stage1_mentions_write_and_trigger():
    p = SimpleNamespace(deser_stage=1)
    txt = pl._deser_chain_view(p, _tree())
    assert "等待结果" in txt
    assert "/api/update" in txt and "/api/list" in txt


def test_deser_view_stage2_pushes_gadget_not_probe():
    p = SimpleNamespace(deser_stage=2)
    txt = pl._deser_chain_view(p, _tree())
    assert "POP" in txt or "gadget" in txt
    assert "下一步不是重发探针" in txt
