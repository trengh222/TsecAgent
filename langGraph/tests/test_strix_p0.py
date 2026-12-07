# -*- coding: utf-8 -*-
"""Strix P0 单测：五态覆盖 / 结构化证据 / 预算 / 报告附录。"""

from deepagent import budget, coverage_ledger, evidence, report_md


def test_coverage_classify_confirm_states():
    t = {"tool": "confirm_file_read", "arguments": {"url": "http://x/a?theme=1", "param": "theme"}}
    assert coverage_ledger.classify_result(t, {"verdict": "confirmed"})[0] == "reported"
    assert coverage_ledger.classify_result(t, {"verdict": "refuted"})[0] == "ruled_out"
    assert coverage_ledger.classify_result(t, {"verdict": "inconclusive"})[0] == "needs_follow_up"


def test_coverage_classify_http_states():
    t = {"tool": "http_request", "arguments": {"url": "http://x/a"}}
    assert coverage_ledger.classify_result(t, {"ok": True, "status": 404})[0] == "no_issue_found"
    assert coverage_ledger.classify_result(t, {"ok": True, "status": 401})[0] == "needs_follow_up"
    assert coverage_ledger.classify_result({"tool": "skill_get", "arguments": {}}, {})[0] == "not_applicable"


def test_coverage_record_and_render():
    states = {}
    t = {"tool": "confirm_file_read", "arguments": {"url": "http://x/a?theme=1", "param": "theme"}}
    key = coverage_ledger.record(states, t, {"verdict": "refuted"}, round_no=2)
    assert key and states[key]["state"] == "ruled_out"
    text = coverage_ledger.render_ledger(states)
    assert "ruled_out=1" in text and "排除" in text


def test_evidence_redacts_secrets_and_summarizes():
    ev = evidence.build(
        {"verdict": "confirmed", "hit_row": {"status": 200, "length": 45, "body": "NSSCTF{ok}"}},
        {"tool": "confirm_file_read",
         "arguments": {"url": "http://x/a", "method": "get",
                       "headers": {"Cookie": "sid=abc", "X-Test": "1"}}},
        round_no=1)
    assert ev["request"]["method"] == "GET"
    assert ev["request"]["headers"]["Cookie"] == "***"
    assert ev["request"]["headers"]["X-Test"] == "1"
    assert "200/45B" in evidence.summarize(ev)


def test_budget_exceeded_and_summary():
    class P:  # noqa: D401
        budget_used = {"tool_calls": 10 ** 6}

    ok, why = budget.exceeded(P())
    assert ok and "工具调用" in why
    s = budget.summary(P())
    assert s["exceeded"] is True and s["limits"]["max_rounds"] > 0


def test_budget_consume_accumulates():
    class P:  # noqa: D401
        budget_used = {}

    budget.consume(P(), "tool_calls", 2)
    budget.consume(P(), "tool_calls", 3)
    assert P.budget_used["tool_calls"] == 5


def test_report_appendix_sections():
    class F:
        id, vuln_type, status, confidence, severity = "F-1", "任意文件读取", "CONFIRMED", "L1", "high"
        evidence = {"response": {"body_excerpt": "NSSCTF{ok}"}}

    text = report_md.appendix([F()], {"a?theme": {"state": "ruled_out", "evidence": "refuted 403"}},
                              {"limits": {"max_rounds": 8, "max_tool_calls": 60,
                                          "max_llm_tokens": 1, "max_wall_s": 60},
                               "used": {"tool_calls": 3}, "wall_s": 5})
    assert "附录 A" in text and "F-1" in text
    assert "附录 B" in text and "已排除 1" in text
    assert "附录 C" in text and "3/60" in text


def test_report_appendix_empty():
    assert report_md.appendix([], {}, {}) == ""
