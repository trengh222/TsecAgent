# -*- coding: utf-8 -*-
"""预算：轮次/工具调用/token/时长四道闸（Strix P0-3）。"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, Tuple


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name) or default))
    except Exception:  # noqa: BLE001
        return default


def limits() -> Dict[str, int]:
    return {"max_rounds": _env_int("BUDGET_ROUNDS", 8),
            "max_tool_calls": _env_int("BUDGET_TOOL_CALLS", 60),
            "max_llm_tokens": _env_int("BUDGET_LLM_TOKENS", 600000),
            "max_wall_s": _env_int("BUDGET_WALL_MIN", 20) * 60}


def consume(planner: Any, kind: str, n: int = 1) -> None:
    used = getattr(planner, "budget_used", None)
    if not isinstance(used, dict):
        used = {}
        try:
            planner.budget_used = used
        except Exception:  # noqa: BLE001
            return
    used[kind] = int(used.get(kind, 0) or 0) + max(0, int(n or 0))


def exceeded(planner: Any) -> Tuple[bool, str]:
    lim = limits()
    used = getattr(planner, "budget_used", None) or {}
    if not isinstance(used, dict):
        used = {}
    started = float(getattr(planner, "run_started_at", 0) or 0)
    wall = int(time.time() - started) if started > 0 else 0
    if int(used.get("tool_calls", 0) or 0) > lim["max_tool_calls"]:
        return True, f"工具调用超过 {lim['max_tool_calls']} 次"
    if int(used.get("llm_tokens", 0) or 0) > lim["max_llm_tokens"]:
        return True, f"LLM token 超过 {lim['max_llm_tokens']}"
    if wall and wall > lim["max_wall_s"]:
        return True, f"运行时长超过 {lim['max_wall_s'] // 60} 分钟"
    return False, ""


def summary(planner: Any) -> Dict[str, Any]:
    used = getattr(planner, "budget_used", None) or {}
    started = float(getattr(planner, "run_started_at", 0) or 0)
    return {"limits": limits(),
            "used": dict(used) if isinstance(used, dict) else {},
            "wall_s": int(time.time() - started) if started > 0 else 0,
            "exceeded": exceeded(planner)[0]}
