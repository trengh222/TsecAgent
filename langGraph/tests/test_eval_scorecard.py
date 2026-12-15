# -*- coding: utf-8 -*-
"""scorecard 聚合/渲染的单元测试：空结果、跨 tag 趋势、跳过原因。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval import scorecard  # noqa: E402


def _write(directory: Path, name: str, tag: str, summary: dict) -> None:
    payload = {"meta": {"tag": tag, "currency": "CNY"}, "runs": [], "summary": summary}
    (directory / name).write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


def _summary(pass_n: int, runs: int, blocked: int = 0, cost: float = 0.01) -> dict:
    return {
        "t": {"runs": runs, "pass": pass_n, "blocked": blocked,
              "pass_rate": pass_n / runs, "pass_rate_effective": 1.0 if runs > blocked else 0.0,
              "median_rounds": 6.0, "median_tool_calls": 84.0, "median_duration": 300.0,
              "median_cost": cost, "median_tokens_in": 100000, "median_tokens_out": 8000,
              "stops": ["goal_achieved"] if pass_n else ["rounds_exhausted"],
              "blocked_reasons": []},
    }


def test_empty_results_render_placeholder():
    text = scorecard.render_md(scorecard.aggregate([]), "CNY")
    assert "暂无评测结果" in text


def test_aggregate_orders_by_file_and_renders_delta(tmp_path: Path):
    _write(tmp_path, "20261214-100000-base.json", "base", _summary(1, 2))
    _write(tmp_path, "20261214-120000-new.json", "new", _summary(2, 2, cost=0.02))

    results = scorecard.load_results(tmp_path)
    agg = scorecard.aggregate(results)
    assert [row["tag"] for row in agg["t"]] == ["base", "new"]

    text = scorecard.render_md(agg, "CNY")
    assert "base → new" in text
    assert "| t | new | 2/2 |" in text
    assert "+0.02" in text or "+0.01" in text  # 成本差值（0.01 → 0.02）


def test_blocked_target_is_not_counted_as_capability_failure(tmp_path: Path):
    summary = _summary(0, 1, blocked=1)
    summary["t"]["blocked_reasons"] = ["baseline_dirty"]
    _write(tmp_path, "20261214-130000-dirty.json", "dirty", summary)

    text = scorecard.render_md(scorecard.aggregate(scorecard.load_results(tmp_path)), "CNY")
    assert "baseline_dirty" in text
    assert "| dirty | 0/1 | 1 | - |" in text


def test_tag_filter(tmp_path: Path):
    _write(tmp_path, "20261214-100000-a.json", "a", _summary(1, 1))
    _write(tmp_path, "20261214-110000-b.json", "b", _summary(0, 1))
    assert [r["tag"] for r in scorecard.load_results(tmp_path, "a")] == ["a"]


def test_bad_json_is_skipped(tmp_path: Path):
    (tmp_path / "20261214-100000-bad.json").write_text("{not json", encoding="utf-8")
    _write(tmp_path, "20261214-110000-ok.json", "ok", _summary(1, 1))
    assert len(scorecard.load_results(tmp_path)) == 1
