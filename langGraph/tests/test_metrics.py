"""运行度量（metrics）的单测：只验证"算得出来、算得对"，不验证提示词效果。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from deepagent import metrics


class _Fact:
    def __init__(self, type_, key):
        self.type = type_
        self.key = key


class _Store:
    def __init__(self, facts):
        self._facts = facts

    def all(self, type_=""):
        return [f for f in self._facts if not type_ or f.type == type_]


class _FakeFacts:
    T_ENDPOINT = "endpoint"
    T_PARAM = "param"

    def __init__(self, facts):
        self.store = _Store(facts)

    def for_session(self, session_id=""):
        return self.store


@pytest.fixture()
def fake_facts(monkeypatch):
    facts = [
        _Fact("endpoint", "GET /admin.php"),
        _Fact("endpoint", "GET /index.php"),
        _Fact("param", "GET /admin.php params=theme,file"),
        _Fact("auth_state", "admin_page_open /admin.php"),
    ]
    monkeypatch.setattr(metrics, "_facts", _FakeFacts(facts))
    return facts


def _row(tool, url="", param="", ok=True, signal=False, session=""):
    return {"tool": tool, "ok": ok, "url": url, "param": param, "session": session, "signal": signal}


def test_fact_coverage_counts_used_endpoints_and_params(fake_facts):
    rows = [_row("http_request", "http://t/admin.php?m=ui&f=downloadtheme&theme=/flag"),
            _row("confirm_file_read", "http://t/admin.php?m=ui", param="theme", signal=True)]
    cov = metrics.fact_coverage(rows)
    assert cov["available"] is True
    assert cov["endpoints"] == 2 and cov["endpoints_used"] == 1
    assert cov["params"] == 2 and cov["params_tried"] == 1
    assert cov["unused_endpoints"] == ["/index.php"]
    assert cov["untried_params"] == ["file"]
    assert cov["auth_facts"] == 1


def test_fact_coverage_without_facts_layer(monkeypatch):
    monkeypatch.setattr(metrics, "_facts", None)
    assert metrics.fact_coverage([]) == {"available": False}


def test_skill_usage_reads_expansions_and_followups():
    rows = [
        _row("skill_get"),
        _row("confirm_file_read", signal=True),
        _row("skill_get"),
    ]
    sk = metrics.skill_usage(rows, confirmed_count=1)
    assert sk["reads"] == 2
    assert sk["expanded"] == 0
    # 只有第一次 skill_get 后面出现了 confirm_*，最后一次读之后没有动作
    assert sk["reads_followed_by_confirm"] == 1
    assert sk["confirmed"] == 1


def test_tool_gap_reports_never_used_and_silent_tools():
    rows = [_row("http_surface"), _row("knowledge_search", ok=True), _row("knowledge_search", ok=True)]
    gap = metrics.tool_gap(rows, available=["http_surface", "knowledge_search", "confirm_sqli"])
    assert gap["never_used"] == ["confirm_sqli"]
    assert any(x.startswith("knowledge_search") for x in gap["silent"])


def test_collect_aggregates_state(fake_facts):
    planner = SimpleNamespace(total_rounds=3, stop_reason="goal_achieved",
                              confirmed_vulns=[{"vuln_type": "x"}], user_questions=[{}, {}])
    executor = SimpleNamespace(execution_history=[
        {"task": {"tool": "http_request", "arguments": {"url": "http://t/admin.php"}},
         "success": True, "output": {"text": "ok"}},
        {"task": {"tool": "confirm_file_read", "arguments": {"url": "http://t/admin.php", "param": "theme"}},
         "success": True, "output": {"verdict": "confirmed", "probe": "已确认"}},
        {"task": {"tool": "confirm_sqli", "arguments": {"url": "http://t/x"}}, "success": False,
         "output": {"error": "boom"}},
    ])
    rec = metrics.collect(SimpleNamespace(planner=planner, executor=executor),
                          available_tools=["http_request", "confirm_sqli", "confirm_upload"])
    assert rec["rounds"] == 3 and rec["stop_reason"] == "goal_achieved"
    assert rec["tool_calls"] == 3 and rec["tool_failed"] == 1
    assert rec["confirmed"] == 1 and rec["questions"] == 2
    assert rec["facts"]["endpoints_used"] == 1
    assert rec["tools"]["never_used"] == ["confirm_upload"]


def test_result_args_fall_back_to_tool_output(fake_facts):
    """历史里 confirm_* 的 task 可能被裁掉，url/param 要从 output 里取。"""
    rows = metrics._usage_rows([
        {"task": {"tool": "confirm_file_read"}, "success": True,
         "output": {"url": "http://t/admin.php?m=ui", "param": "theme", "verdict": "refuted"}},
    ])
    assert rows[0]["url"].endswith("/admin.php?m=ui")
    assert rows[0]["param"] == "theme"


def test_collect_accepts_dict_state(fake_facts):
    """LangGraph 传的是 dict 状态，collect 必须能读（2026-12-03 实测踩过）。"""
    state = {
        "planner": SimpleNamespace(total_rounds=2, stop_reason="goal_achieved",
                                   confirmed_vulns=[{"vuln_type": "x"}], user_questions=[]),
        "executor": SimpleNamespace(execution_history=[
            {"task": {"tool": "confirm_file_read",
                      "arguments": {"url": "http://t/admin.php", "param": "theme"}},
             "success": True, "output": {"verdict": "confirmed", "probe": "已确认"}},
        ]),
    }
    rec = metrics.collect(state, available_tools=["confirm_file_read", "confirm_idor"])
    assert rec["tool_calls"] == 1
    assert rec["confirmed"] == 1
    assert rec["stop_reason"] == "goal_achieved"
    assert rec["tools"]["never_used"] == ["confirm_idor"]


def test_render_md_and_text_include_key_numbers(fake_facts):
    rec = metrics.collect(SimpleNamespace(planner=SimpleNamespace(confirmed_vulns=[]),
                                          executor=SimpleNamespace(execution_history=[
                                              {"task": {"tool": "http_request", "arguments": {"url": "http://t/admin.php"}},
                                               "success": True, "output": {"text": "ok"}}])),
                          available_tools=["http_request", "confirm_sqli"])
    md = metrics.render_md(rec)
    assert "## 运行度量（机器统计）" in md
    assert "事实利用" in md
    assert "技能" in md
    txt = metrics.render_text(rec)
    assert "运行度量" in txt and "事实利用率" in txt
