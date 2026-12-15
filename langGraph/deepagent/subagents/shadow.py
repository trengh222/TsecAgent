# -*- coding: utf-8 -*-
"""影子模式：对账"子代理计划"与"旧 planner 任务"，只记录、不改执行。

开关：``AGENT_SHADOW=0`` 关闭（默认开启，纯本地计算、不调 LLM、不发请求）。
"""
from __future__ import annotations

import os
import structlog
from typing import Any, Dict, List, Optional

logger = structlog.get_logger(__name__)


def _norm_url(u: Any) -> str:
    s = str(u or "").strip()
    if not s:
        return ""
    s = s.split("?")[0].split("#")[0].rstrip("/")
    return s


def _key(tool: Any, args: Dict[str, Any]) -> str:
    a = args if isinstance(args, dict) else {}
    method = str(a.get("method") or "GET").upper()
    return f"{str(tool or '')}|{method}|{_norm_url(a.get('url') or a.get('target'))}"


def _legacy_keys(tasks: List[Any]) -> List[str]:
    out: List[str] = []
    for t in tasks or []:
        if not isinstance(t, dict):
            continue
        out.append(_key(t.get("tool"), t.get("arguments") or {}))
    return [k for k in out if not k.endswith("|")]


def compare(legacy_tasks: List[Any], planned: List[Dict[str, Any]]) -> Dict[str, Any]:
    """返回数量/重叠率/各方向独有项，供 shadow_stats 与日志使用。"""
    legacy = _legacy_keys(legacy_tasks)
    shadow = [_key(p.get("tool"), p.get("arguments") or {}) for p in planned or []
              if isinstance(p, dict)]
    ls, ss = set(legacy), set(shadow)
    overlap = ls & ss
    only_shadow = [k for k in shadow if k not in ls]
    only_legacy = [k for k in legacy if k not in ss]
    denom = max(1, len(ls | ss))
    return {
        "legacy_tasks": len(legacy),
        "shadow_tasks": len(shadow),
        "overlap": len(overlap),
        "overlap_rate": round(len(overlap) / denom, 3),
        "only_shadow": only_shadow[:6],
        "only_legacy": only_legacy[:6],
    }


def record_shadow(planner_node: Any, state: Any) -> Optional[Dict[str, Any]]:
    """构造影子计划并与 state.current_tasks 对账；任何异常都不影响主流程。"""
    if str(os.environ.get("AGENT_SHADOW", "1")).strip().lower() in ("0", "false", "off"):
        return None
    from .orchestrator import Orchestrator
    from .base import planner_of

    orch = Orchestrator()
    planned = orch.plan(state, limit=6)
    legacy = list(getattr(state, "current_tasks", None) or [])
    stats = compare(legacy, planned)
    stats["planned"] = [
        {"agent": p.get("agent"), "tool": p.get("tool"),
         "url": _norm_url((p.get("arguments") or {}).get("url"))}
        for p in planned[:6]
    ]
    pl = planner_of(state)
    if pl is not None:
        try:
            pl.shadow_stats = stats
        except Exception:  # noqa: BLE001
            pass
    logger.info("shadow_plan", **{k: v for k, v in stats.items() if k != "planned"})
    return stats
