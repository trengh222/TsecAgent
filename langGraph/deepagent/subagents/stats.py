# -*- coding: utf-8 -*-
"""子代理产出统计：planned / executed / ok / confirmed 四个计数。

由三处写入：
- ``subagents/takeover.py``：计划被并入任务列表时 +planned；
- ``nodes/executor.py``：任务真正执行时 +executed，成功时 +ok；
- ``nodes/executor.py`` 的 confirm 入账：结论为 confirmed 时 +confirmed。

读取方：``metrics.collect``（报告/前端指标）与 ``subagents/takeover`` 的预算判断。
"""
from __future__ import annotations

from typing import Any, Dict

FIELDS = ("planned", "executed", "ok", "confirmed")


def _dict(planner: Any) -> Dict[str, Dict[str, int]]:
    cur = getattr(planner, "subagent_stats", None)
    if not isinstance(cur, dict):
        cur = {}
        try:
            planner.subagent_stats = cur
        except Exception:  # noqa: BLE001
            return {}
    return cur


def bump(planner: Any, agent: str, field: str, n: int = 1) -> None:
    name = str(agent or "").strip()
    if planner is None or not name or field not in FIELDS:
        return
    stats = _dict(planner)
    row = stats.get(name)
    if not isinstance(row, dict):
        row = {k: 0 for k in FIELDS}
        stats[name] = row
    row[field] = int(row.get(field) or 0) + int(n)


def snapshot(planner: Any) -> Dict[str, Dict[str, int]]:
    stats = getattr(planner, "subagent_stats", None) or {}
    out: Dict[str, Dict[str, int]] = {}
    for name, row in stats.items():
        if not isinstance(row, dict):
            continue
        out[str(name)] = {k: int(row.get(k) or 0) for k in FIELDS}
    return out


def summary(planner: Any) -> Dict[str, int]:
    rows = snapshot(planner)
    return {k: sum(r.get(k, 0) for r in rows.values()) for k in FIELDS}
