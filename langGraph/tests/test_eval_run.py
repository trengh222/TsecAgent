# -*- coding: utf-8 -*-
"""run_eval 的汇总逻辑：跳过不算能力失败、中位数只用真实跑起来的行。"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval import run_eval  # noqa: E402


def _run(target: str, *, ok: bool = True, skipped: str = "") -> dict:
    row = run_eval._blocked_run({"id": target}, skipped or "none", "") if not ok else {
        "target": target, "session": "s", "ok": True, "skipped": "",
        "detail": "", "stop_reason": "goal_achieved", "artifact": "NSSCTF{x}",
        "report_len": 100, "duration": 120.0, "rounds": 5, "questions": 0,
        "question_kinds": [], "answers_sent": 0, "dones": 1, "tools": ["http_request"],
        "tool_calls": 40, "tokens": {"in": 1000, "out": 100, "cache": 10},
        "cost": 0.01, "usage_by_role": {}, "events": {}, "interrupted": "",
    }
    if not ok:
        row.update({"target": target, "skipped": skipped})
    return row


def test_blocked_does_not_count_as_capability_failure():
    rows = [_run("t", ok=False, skipped="baseline_dirty"), _run("t", ok=True)]
    summary = run_eval.summarize(rows)["t"]
    assert summary["runs"] == 2 and summary["pass"] == 1 and summary["blocked"] == 1
    assert summary["pass_rate"] == 0.5
    assert summary["pass_rate_effective"] == 1.0
    assert summary["blocked_reasons"] == ["baseline_dirty"]
    # 中位数只来自真实跑的行（120s/5 轮/40 次），不被跳过行的 0 拉低
    assert summary["median_duration"] == 120.0
    assert summary["median_rounds"] == 5.0
    assert summary["median_tool_calls"] == 40.0


def test_all_blocked_is_not_zero_capability():
    summary = run_eval.summarize([_run("t", ok=False, skipped="unreachable")])["t"]
    assert summary["pass_rate_effective"] == 0.0
    assert summary["median_rounds"] == 0.0
    assert summary["stops"] == []


def test_targets_are_summarized_separately():
    summary = run_eval.summarize([_run("a"), _run("b", ok=False, skipped="login_failed")])
    assert set(summary) == {"a", "b"}
    assert summary["a"]["pass"] == 1 and summary["b"]["pass"] == 0


def test_pick_answer_prefers_kind_then_default():
    answers = {"credential": "用字典继续", "default": "跳过这条链"}
    assert run_eval._pick_answer(answers, {"kind": "credential"}) == "用字典继续"
    assert run_eval._pick_answer(answers, {"kind": "param"}) == "跳过这条链"
    assert run_eval._pick_answer(answers, {}) == "跳过这条链"
    assert run_eval._pick_answer({}, {"kind": "x"}) == ""

