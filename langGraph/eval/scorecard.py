# -*- coding: utf-8 -*-
"""把 eval/results/*.json 汇总成 scorecard（跨 tag 趋势 + 最近一次明细）。

用法：
    python eval/scorecard.py                          # 汇总全部结果
    python eval/scorecard.py --tag baseline           # 只看某个 tag
    python eval/scorecard.py --out eval/scorecard.md  # 指定输出

输出三块：
    1. 各目标最近一次运行（通过率 / 轮次 / 工具 / 成本 / tokens）；
    2. 与上一次同目标结果的差值（通过率、成本），用来判断改动是变好还是变差；
    3. 每个目标的历史（tag 时间序），便于看趋势。
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

RESULTS_DIR = Path(__file__).resolve().parent / "results"
DEFAULT_OUT = Path(__file__).resolve().parent / "scorecard.md"


def load_results(results_dir: Path = RESULTS_DIR,
                 tag: str = "") -> List[Dict[str, Any]]:
    """读取结果 JSON（按文件名时间序，旧→新）。坏文件跳过。"""
    out: List[Dict[str, Any]] = []
    for path in sorted(results_dir.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        meta = payload.get("meta") or {}
        if tag and str(meta.get("tag") or "") != tag:
            continue
        out.append({
            "file": path.name,
            "stamp": path.stem.split("-", 1)[0],
            "tag": str(meta.get("tag") or path.stem),
            "currency": str(meta.get("currency") or ""),
            "runs": payload.get("runs") or [],
            "summary": payload.get("summary") or {},
        })
    return out


def _median(values: List[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def aggregate(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """按 target 聚合每个结果的 summary，输出 {target: [{tag,...}]}。"""
    per_target: Dict[str, List[Dict[str, Any]]] = {}
    for item in results:
        for target, stats in (item["summary"] or {}).items():
            # 旧结果没有 pass_rate_effective 字段：回退到 pass_rate，
            # 否则历史批次会显示成 0%（看起来像能力退化）。
            effective = stats.get("pass_rate_effective")
            if effective is None:
                effective = stats.get("pass_rate") or 0.0
            per_target.setdefault(target, []).append({
                "tag": item["tag"],
                "file": item["file"],
                "runs": int(stats.get("runs") or 0),
                "pass": int(stats.get("pass") or 0),
                "blocked": int(stats.get("blocked") or 0),
                "pass_rate": float(stats.get("pass_rate") or 0.0),
                "pass_rate_effective": float(effective or 0.0),
                "rounds": float(stats.get("median_rounds") or 0.0),
                "tools": float(stats.get("median_tool_calls") or 0.0),
                "duration": float(stats.get("median_duration") or 0.0),
                "cost": float(stats.get("median_cost") or 0.0),
                "tokens_in": float(stats.get("median_tokens_in") or 0.0),
                "tokens_out": float(stats.get("median_tokens_out") or 0.0),
                "stops": list(stats.get("stops") or []),
                "blocked_reasons": list(stats.get("blocked_reasons") or []),
            })
    for rows in per_target.values():
        rows.sort(key=lambda r: (r["file"], r["tag"]))
    return per_target


def _fmt(value: float, digits: int = 1) -> str:
    return f"{value:.{digits}f}".rstrip("0").rstrip(".")


def _delta(old: float, new: float, digits: int = 2) -> str:
    diff = new - old
    if abs(diff) < 10 ** (-digits):
        return "±0"
    return f"{'+' if diff > 0 else ''}{diff:.{digits}f}"


def render_md(per_target: Dict[str, List[Dict[str, Any]]], currency: str = "") -> str:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [f"# Scorecard（{stamp} 生成）", ""]
    if not per_target:
        lines.append("暂无评测结果：先跑 `python eval/run_eval.py --tag <名字>`。")
        return "\n".join(lines) + "\n"

    lines += ["## 最近一次", "",
              "| 目标 | tag | 通过 | 跳过 | 有效通过率 | 轮次 | 工具 | 耗时(s) | 成本 | tokens in/out | stop |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
    for target in sorted(per_target):
        row = per_target[target][-1]
        rate = f"{row['pass_rate_effective']:.0%}" if row["runs"] > row["blocked"] else "-"
        lines.append(
            f"| {target} | {row['tag']} | {row['pass']}/{row['runs']} | {row['blocked']} | "
            f"{rate} | {_fmt(row['rounds'])} | {_fmt(row['tools'])} | {_fmt(row['duration'])} | "
            f"{_fmt(row['cost'], 3)} {currency} | "
            f"{int(row['tokens_in'])}/{int(row['tokens_out'])} | {', '.join(row['stops']) or '-'} |")

    lines += ["", "## 与上一次的差值", "",
              "| 目标 | 上次 tag | 通过率 | 成本 | 轮次 | 工具 |",
              "|---|---|---|---|---|---|"]
    any_delta = False
    for target in sorted(per_target):
        rows = per_target[target]
        if len(rows) < 2:
            continue
        any_delta = True
        prev, cur = rows[-2], rows[-1]
        lines.append(
            f"| {target} | {prev['tag']} → {cur['tag']} | "
            f"{prev['pass_rate_effective']:.0%} → {cur['pass_rate_effective']:.0%} "
            f"({_delta(prev['pass_rate_effective'], cur['pass_rate_effective'], 2)}) | "
            f"{_fmt(prev['cost'], 3)} → {_fmt(cur['cost'], 3)} "
            f"({_delta(prev['cost'], cur['cost'], 3)}) | "
            f"{_fmt(prev['rounds'])} → {_fmt(cur['rounds'])} | "
            f"{_fmt(prev['tools'])} → {_fmt(cur['tools'])} |")
    if not any_delta:
        lines.append("| - | 只有一个 tag，暂无对比 | - | - | - | - |")

    lines += ["", "## 历史", ""]
    for target in sorted(per_target):
        lines += [f"### {target}", "",
                  "| tag | 结果文件 | 通过 | 跳过 | 有效通过率 | 轮次 | 工具 | 成本 |",
                  "|---|---|---|---|---|---|---|---|"]
        for row in per_target[target]:
            rate = f"{row['pass_rate_effective']:.0%}" if row["runs"] > row["blocked"] else "-"
            lines.append(
                f"| {row['tag']} | {row['file']} | {row['pass']}/{row['runs']} | "
                f"{row['blocked']} | {rate} | {_fmt(row['rounds'])} | "
                f"{_fmt(row['tools'])} | {_fmt(row['cost'], 3)} |")
        blocked = sorted({r for row in per_target[target] for r in row["blocked_reasons"]})
        if blocked:
            lines += ["", f"跳过原因：{', '.join(blocked)}", ""]
        lines.append("")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(RESULTS_DIR))
    ap.add_argument("--tag", default="", help="只看某个 tag")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args()

    results = load_results(Path(args.results), args.tag)
    currency = next((r["currency"] for r in results if r["currency"]), "")
    text = render_md(aggregate(results), currency)
    out = Path(args.out)
    out.write_text(text, encoding="utf-8")
    print(text.rstrip())
    print(f"\n已写入 {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
