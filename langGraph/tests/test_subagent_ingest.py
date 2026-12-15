# -*- coding: utf-8 -*-
"""AgentResult.findings / coverage 入账。"""
from types import SimpleNamespace

import pytest

from deepagent.subagents import ingest, runtime


def _state(coverage=None, findings=None):
    return SimpleNamespace(planner=SimpleNamespace(
        coverage_states=dict(coverage or {}),
        findings=dict(findings or {}),
        subagent_results=[], subagent_next=[]))


def test_coverage_is_written_with_agent():
    st = _state()
    n = ingest.apply_result(st, {"agent": "recon", "coverage": [
        {"url": "http://t/api/list?id=1", "state": "no_issue_found", "param": "id",
         "method": "GET", "agent": "recon", "evidence": "200 同长"}]})
    assert n["coverage"] == 1
    key = "/api/list?id"
    row = st.planner.coverage_states[key]
    assert row["state"] == "no_issue_found" and row["source"] == "subagent"


def test_strong_state_is_not_downgraded():
    st = _state(coverage={"/api/list?id": {"state": "reported", "evidence": "flag"}})
    ingest.apply_result(st, {"agent": "recon", "coverage": [
        {"url": "http://t/api/list?id=1", "state": "no_issue_found", "param": "id"}]})
    assert st.planner.coverage_states["/api/list?id"]["state"] == "reported"


def test_findings_are_merged_into_store():
    st = _state()
    n = ingest.apply_result(st, {"agent": "deser", "findings": [
        {"id": "F-abc12345", "vuln_type": "deserialization", "title": "反序列化",
         "severity": "High", "cwe": "CWE-502", "status": "CANDIDATE", "confidence": "L3",
         "evidence": {}, "verification": [], "poc": "", "fix": "", "round": 2}]})
    assert n["findings"] == 1
    assert "F-abc12345" in st.planner.findings


def test_invalid_coverage_state_is_ignored():
    st = _state()
    n = ingest.apply_result(st, {"agent": "recon", "coverage": [
        {"url": "http://t/x", "state": "whatever"}]})
    assert n["coverage"] == 0 and st.planner.coverage_states == {}


@pytest.mark.asyncio
async def test_runtime_ingests_agent_result(monkeypatch):
    from deepagent.runtime.contracts import AgentResult, CoverageUpdate

    class _FakeAgent:
        name = "deser"
        tools = ["confirm_deser"]

        async def handle(self, task, timeout=None):
            tid = getattr(task, "id", "task-x")
            return AgentResult(
                status="ok", agent="deser", task_id=tid, summary="ok",
                coverage=[CoverageUpdate(url="http://t/api/list", state="reported",
                                         param="data", agent="deser")],
                findings=[{"id": "F-deadbeef", "vuln_type": "deserialization",
                           "title": "反序列化", "evidence": {}, "status": "CANDIDATE"}],
            )

    class _FakeOrch:
        def __init__(self, *a, **kw):
            pass

        def agent_for(self, name):
            return _FakeAgent() if name == "deser" else None

        async def dispatch(self, task, timeout=None):
            return await _FakeAgent().handle(task, timeout)

    monkeypatch.setattr("deepagent.subagents.orchestrator.Orchestrator", _FakeOrch)

    class _Ex:
        timeout = 10

        async def execute(self, task):
            return {"success": True, "output": {}}

    st = _state()
    out = await runtime.execute(_Ex(), {"agent": "deser", "tool": "confirm_deser",
                                        "source": "subagent", "arguments": {"url": "http://t/api/list"}},
                                state=st)
    assert out and out["success"] is True
    assert st.planner.coverage_states["/api/list?data"]["state"] == "reported"
    assert "F-deadbeef" in st.planner.findings


def test_coverage_without_query_falls_back_to_path_key():
    st = _state()
    n = ingest.apply_result(st, {"agent": "recon", "coverage": [
        {"url": "http://t/admin", "state": "no_issue_found"}]})
    assert n["coverage"] == 1
    assert st.planner.coverage_states["/admin"]["state"] == "no_issue_found"


def test_base_agent_maps_confirm_verdict_to_reported():
    from deepagent.runtime.contracts import TaskSpec
    from deepagent.subagents.base import BaseAgent

    agent = BaseAgent()
    task = TaskSpec(tool="confirm_deser", goal="g",
                    arguments={"url": "http://t/api/list", "param": "data"})
    rows = agent._coverage(task, {"ok": True, "output": {"verdict": "confirmed"}}, True)
    assert rows and rows[0].state == "reported"
    rows = agent._coverage(task, {"ok": True, "output": {"verdict": "refuted"}}, True)
    assert rows[0].state == "ruled_out"
    rows = agent._coverage(task, {"ok": False, "error": "timeout"}, False)
    assert rows[0].state == "needs_follow_up"
