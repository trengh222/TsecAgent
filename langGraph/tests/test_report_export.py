# -*- coding: utf-8 -*-
"""SARIF / CSV 导出（#2）+ 会话落盘 findings 的测试。"""
import json

import pytest

from deepagent import report_export as rx
from deepagent import session_state


def _row(**kw):
    base = {
        "id": "F-abc12345", "vuln_type": "file_read", "title": "任意文件读取",
        "severity": "high", "cwe": "CWE-22", "status": "CONFIRMED",
        "confidence": "L1",
        "evidence": {"entry": {"url": "http://t:8080/a.php?p=/flag"},
                     "requests": [{"param": "p"}], "artifact": "NSSCTF{x}"},
        "poc_script_code": "curl -s 'http://t:8080/a.php?p=/flag'",
        "assumptions": ["需要有效登录会话"], "exchange_ids": ["EV-1"], "round": 2,
    }
    base.update(kw)
    return base


def test_sarif_minimal_structure():
    doc = rx.to_sarif([_row()], target="http://t:8080")
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "TsecAgent"
    res = run["results"][0]
    assert res["ruleId"] == "CWE-22" and res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("http")
    assert res["properties"]["reportable"] is True
    assert run["tool"]["driver"]["rules"][0]["id"] == "CWE-22"


def test_sarif_severity_mapping_and_non_reportable():
    doc = rx.to_sarif([_row(severity="medium", status="CANDIDATE", confidence="L3")])
    res = doc["runs"][0]["results"][0]
    assert res["level"] == "warning"
    assert res["properties"]["reportable"] is False


def test_csv_flat_header_and_row():
    text = rx.to_csv_flat([_row()])
    lines = text.splitlines()
    assert lines[0].startswith("id,vuln_type,title,severity,cwe,confidence,status")
    assert "F-abc12345" in lines[1] and ",1," in lines[1]


def test_export_accepts_dict_and_empty():
    assert rx.to_sarif([])["runs"][0]["results"] == []
    assert rx.to_csv_flat([]).splitlines()[0].startswith("id,")


def test_remember_run_persists_findings(tmp_path, monkeypatch):
    monkeypatch.setenv("SESSIONS_DIR", str(tmp_path))
    session_state.remember_run("s2", target="http://t:8080",
                               findings=[_row()], report="")
    got = session_state.load("s2")
    fs = got["findings"]
    assert len(fs) == 1
    assert fs[0]["poc_script_code"].startswith("curl")
    assert fs[0]["exchange_ids"] == ["EV-1"]
    assert fs[0]["reportable"] is True


def test_report_export_routes_registered():
    from deepagent import chat_server as cs
    paths = {getattr(r, "path", "") for r in cs.app.routes}
    assert "/api/sessions/{session_id}/report.sarif" in paths
    assert "/api/sessions/{session_id}/report.csv" in paths

def test_rehydrate_keeps_gate_fields():
    from deepagent import synthesizer as syn
    d = _row()
    fs = syn._rehydrate(d)
    assert fs.poc_script_code.startswith("curl")
    assert fs.assumptions and fs.exchange_ids
