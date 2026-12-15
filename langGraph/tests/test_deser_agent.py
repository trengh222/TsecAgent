# -*- coding: utf-8 -*-
"""DeserAgent（P3）单测：树里有存储型链就排 confirm_deser，否则不排。"""
from __future__ import annotations

from deepagent.subagents import deser as deser_mod
from deepagent.subagents.deser import DeserAgent
from deepagent.subagents.orchestrator import Orchestrator

_TREE = {
    "source": "http://h/www.zip",
    "assets": [{"target": "C:/tmp/www.zip"}],
    "sinks": [{"kind": "unserialize", "file": "app/controller/Api.php",
               "param": "data", "line": 61}],
    "entries": [
        {"path": "/api/update", "method": "POST"},
        {"path": "/api/list", "method": "GET"},
        {"path": "/api/login", "method": "POST"},
    ],
}


class _Planner:
    findings = {}


class _State:
    session_id = "s-deser"

    def __init__(self, findings=None):
        self.planner = _Planner()
        self.planner.findings = findings or {}


def _patch_tree(monkeypatch, tree):
    monkeypatch.setattr(deser_mod.tree_mod, "load", lambda sid: tree)


def test_plans_confirm_deser_from_stored_chain(monkeypatch):
    _patch_tree(monkeypatch, _TREE)
    tasks = DeserAgent().plan(_State(), limit=2)
    assert len(tasks) == 1
    t = tasks[0]
    assert t.tool == "confirm_deser"
    assert t.arguments["write_url"].endswith("/api/update")
    assert t.arguments["url"].endswith("/api/list")
    assert t.arguments["write_param"] == "data"


def test_escalates_to_gadget_scan_when_deser_already_confirmed(monkeypatch):
    _patch_tree(monkeypatch, _TREE)
    monkeypatch.setattr(deser_mod, "_gadget_root", lambda pl, t: "C:/tmp/www.zip")
    state = _State({"f1": {"vuln_type": "反序列化 RCE", "status": "CONFIRMED"}})
    tasks = DeserAgent().plan(state, limit=2)
    assert len(tasks) == 1
    assert tasks[0].tool == "gadget_scan"
    assert tasks[0].arguments["root"] == "C:/tmp/www.zip"
    assert state.planner.gadget_scan_requested is True


def test_escalation_tries_next_gadget_payload(monkeypatch):
    _patch_tree(monkeypatch, _TREE)
    state = _State({"f1": {"vuln_type": "反序列化 RCE", "status": "CONFIRMED"}})
    state.planner.gadget_scan_requested = True
    state.planner.gadget_scan = {"candidates": [
        {"id": "g1", "class": "think\\model\\Pivot", "payload": "O:1:\"x\":0:{}",
         "marker": "marked1111", "entry": "属性读取（get）", "sink": "dynamic_call"},
    ]}
    tasks = DeserAgent().plan(state, limit=2)
    assert len(tasks) == 1
    assert tasks[0].tool == "confirm_deser"
    assert tasks[0].arguments["payload"].startswith("O:1:")
    assert tasks[0].arguments["marker"] == "marked1111"
    # 计划期只标记 pending，执行成功后才计入 tried
    assert getattr(state.planner, "gadget_tried", []) == []
    assert state.planner.gadget_pending == "g1"
    # 未执行前重复规划：重新下发同一候选（计划可能被调用两次，第一次的 task 会丢）
    again = DeserAgent().plan(state, limit=2)
    assert len(again) == 1
    assert again[0].arguments["payload"] == tasks[0].arguments["payload"]
    # 连续两次仍未执行 → 丢弃该候选，避免每轮重排
    assert DeserAgent().plan(state, limit=2) == []
    assert state.planner.gadget_tried == ["g1"]
    assert state.planner.gadget_pending == ""


def test_escalation_retries_scan_once_then_gives_up(monkeypatch):
    _patch_tree(monkeypatch, _TREE)
    monkeypatch.setattr(deser_mod, "_gadget_root", lambda pl, t: "C:/tmp/www.zip")
    state = _State({"f1": {"vuln_type": "反序列化 RCE", "status": "CONFIRMED"}})
    # 上次排了扫描但没拿到结果（例如工具集不匹配执行失败）→ 允许重排一次
    state.planner.gadget_scan_requested = True
    state.planner.gadget_scan_attempts = 1
    tasks = DeserAgent().plan(state, limit=2)
    assert [t.tool for t in tasks] == ["gadget_scan"]
    # 连续两次都拿不到候选就放弃，避免每轮重排
    state.planner.gadget_scan_attempts = 2
    assert DeserAgent().plan(state, limit=2) == []


def test_deser_agent_can_execute_gadget_scan():
    assert "gadget_scan" in DeserAgent.tools


def test_escalation_skips_when_no_local_source(monkeypatch):
    _patch_tree(monkeypatch, _TREE)
    monkeypatch.setattr(deser_mod, "_gadget_root", lambda pl, t: "")
    state = _State({"f1": {"vuln_type": "反序列化 RCE", "status": "CONFIRMED"}})
    assert DeserAgent().plan(state, limit=2) == []
    assert state.planner.gadget_scan_attempts == 2  # 不再反复排扫描


def test_gadget_root_picks_existing_path(tmp_path):
    zip_file = tmp_path / "www.zip"
    zip_file.write_bytes(b"PK")
    tree = {"assets": [{"target": "Z:/not-exist/www.zip"}], "source": str(zip_file)}
    assert deser_mod._gadget_root(_State().planner, tree) == str(zip_file)


def test_run_scans_gadget_then_tries_payload_in_same_activation(monkeypatch):
    _patch_tree(monkeypatch, _TREE)
    monkeypatch.setattr(deser_mod, "_gadget_root", lambda pl, t: "C:/tmp/www.zip")
    state = _State({"f1": {"vuln_type": "反序列化 RCE", "status": "CONFIRMED"}})
    calls = []

    class _Gw:
        async def call(self, tool, args, timeout=None):
            calls.append(tool)
            if tool == "gadget_scan":
                return {"ok": True, "output": {
                    "ok": True, "root": "C:/tmp/www.zip", "php_files": 1,
                    "total": 1, "candidates": [{
                        "id": "g1", "class": "X", "entry": "__destruct",
                        "sink": "call_user_func", "payload": 'O:1:"x":0:{}',
                        "marker": "m1"}]}}
            return {"ok": True, "output": {"verdict": "confirmed"}}

    import asyncio

    out = asyncio.run(DeserAgent(_Gw()).run(state, max_rounds=2, max_steps_per_round=2))
    assert calls[:2] == ["gadget_scan", "confirm_deser"]
    assert state.planner.gadget_scan["candidates"][0]["id"] == "g1"
    assert out["stop_reason"] == "confirmed"


def test_escalation_stops_after_three_tries(monkeypatch):
    _patch_tree(monkeypatch, _TREE)
    state = _State({"f1": {"vuln_type": "反序列化 RCE", "status": "CONFIRMED"}})
    state.planner.gadget_scan_requested = True
    state.planner.gadget_tried = ["a", "b", "c"]
    state.planner.gadget_scan = {"candidates": [
        {"id": "d", "class": "X", "payload": "O:1:\"x\":0:{}", "marker": "m"},
    ]}
    assert DeserAgent().plan(state, limit=2) == []


def test_skips_without_tree(monkeypatch):
    _patch_tree(monkeypatch, {})
    assert DeserAgent().plan(_State(), limit=2) == []


def test_falls_back_to_default_tree(monkeypatch):
    class _NoSid(_State):
        session_id = ""

    monkeypatch.setattr(deser_mod.tree_mod, "load",
                        lambda sid: _TREE if sid == "default" else {})
    tasks = DeserAgent().plan(_NoSid(), limit=2)
    assert len(tasks) == 1 and tasks[0].tool == "confirm_deser"


def test_plan_passes_leaked_credentials_and_login_url(monkeypatch):
    _patch_tree(monkeypatch, _TREE)
    state = _State()
    state.planner.leaked_creds = [{"username": "u1", "password": "p1"}]
    state.planner.auth_session = "auth"
    # 表单登录页排在前面也不能选它：JSON 登录口 /api/login 才是能建会话的那个
    state.planner.source_audit = {"actions": [
        {"path": "/admin/login", "method": "POST"},
        {"path": "/api/login", "method": "POST"},
    ]}
    tasks = DeserAgent().plan(state, limit=2)
    args = tasks[0].arguments
    assert args["session"] == "auth"
    assert args["username"] == "u1" and args["password"] == "p1"
    assert args["login_url"] == "http://h/api/login"


def test_orchestrator_orders_deser_before_recon():
    names = [a.name for a in Orchestrator().agents]
    assert "deser" in names
    assert names.index("auth") < names.index("deser") < names.index("recon")
