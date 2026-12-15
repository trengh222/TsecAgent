# -*- coding: utf-8 -*-
"""P2 接管：把子代理计划"只增不改"地并入旧 planner 的任务列表。

约束：
- 每轮最多 2 条（``AGENT_TAKEOVER_LIMIT``，默认 2）；
- 与现有任务同 ``(工具, 方法, 路径)`` 的不重复加；
- 同一任务累计尝试 ≥2 次后不再加（防止登录/读源码任务无限重排）；
- ``AGENT_TAKEOVER=0`` 时完全关闭。
"""
from __future__ import annotations

import os
from typing import Any, Dict, List

import structlog

from .base import planner_of
from .orchestrator import Orchestrator
from .shadow import _key

logger = structlog.get_logger(__name__)


def _limit() -> int:
    try:
        return max(0, int(os.environ.get("AGENT_TAKEOVER_LIMIT", "3")))
    except Exception:  # noqa: BLE001
        return 3


def merge_tasks(state: Any, *, limit: int = 0) -> List[str]:
    if str(os.environ.get("AGENT_TAKEOVER", "1")).strip().lower() in ("0", "false", "off"):
        return []
    # 独立模式（默认）：代理计划由 dispatch 在自己的回合执行，不再掺进 root 队列，
    # 否则同一任务会被 root 和代理各跑一遍。
    try:
        from . import dispatch as _dispatch
        if _dispatch.enabled():
            return []
    except Exception:  # noqa: BLE001
        pass
    cap = limit or _limit()
    if cap <= 0:
        return []
    tasks = getattr(state, "current_tasks", None)
    if not isinstance(tasks, list):
        return []
    pl = planner_of(state)
    attempts: Dict[str, int] = dict(getattr(pl, "subagent_attempts", None) or {}) if pl else {}
    existing = {_key(t.get("tool"), t.get("arguments") or {}) for t in tasks if isinstance(t, dict)}

    planned = Orchestrator().plan(state, limit=cap + 3)
    added: List[str] = []
    # 公平派发：同一代理在本轮最多占 per_agent_cap 条，避免排在第一位的代理
    # 把预算全部吃掉（此前 auth 一有凭据就独占两个名额，后面的代理永远轮不到）。
    per_agent_cap = 1 if cap <= 2 else max(1, cap // 2)
    per_agent: Dict[str, int] = {}
    for p in planned:
        if len(added) >= cap:
            break
        if not isinstance(p, dict):
            continue
        name = str(p.get("agent") or "")
        if per_agent.get(name, 0) >= per_agent_cap:
            continue
        k = _key(p.get("tool"), p.get("arguments") or {})
        if not k or k in existing:
            continue
        if attempts.get(k, 0) >= 2:
            continue
        tasks.append({
            "tool": str(p.get("tool") or ""),
            "arguments": dict(p.get("arguments") or {}),
            "description": str(p.get("goal") or ""),
            "agent": name,
            "source": "subagent",
            "hypothesis": str(p.get("hypothesis") or ""),
            "expected": str(p.get("expected") or ""),
        })
        existing.add(k)
        attempts[k] = attempts.get(k, 0) + 1
        per_agent[name] = per_agent.get(name, 0) + 1
        added.append(k)
        try:
            from . import stats as _stats
            _stats.bump(pl, name, "planned")
        except Exception:  # noqa: BLE001
            pass
    if pl is not None:
        try:
            pl.subagent_attempts = attempts
        except Exception:  # noqa: BLE001
            pass
    logger.info("subagent_takeover", added=len(added), tasks=added[:4])
    return added


def merge_agent_next(state: Any, *, limit: int = 2) -> List[str]:
    """把 AgentResult.next 并入本轮任务（P6）。

    代理执行时如果判断"下一步该做什么"，会随 AgentResult 带回；这里只做去重
    与限流，不清空未消费的部分（留给下一轮继续）。
    """
    if str(os.environ.get("AGENT_TAKEOVER", "1")).strip().lower() in ("0", "false", "off"):
        return []
    pl = planner_of(state)
    if pl is None:
        return []
    pending = list(getattr(pl, "subagent_next", None) or [])
    tasks = getattr(state, "current_tasks", None)
    if not pending or not isinstance(tasks, list):
        return []
    attempts: Dict[str, int] = dict(getattr(pl, "subagent_attempts", None) or {})
    existing = {_key(t.get("tool"), t.get("arguments") or {}) for t in tasks if isinstance(t, dict)}

    added: List[str] = []
    consumed = set()
    for t in pending:
        if len(added) >= max(0, limit):
            break
        if not isinstance(t, dict):
            continue
        k = _key(t.get("tool"), t.get("arguments") or {})
        if not k or k in existing or attempts.get(k, 0) >= 2:
            continue
        tasks.append(dict(t))
        existing.add(k)
        attempts[k] = attempts.get(k, 0) + 1
        consumed.add(id(t))
        added.append(k)
        try:
            from . import stats as _stats
            _stats.bump(pl, str(t.get("agent") or ""), "planned")
        except Exception:  # noqa: BLE001
            pass
    try:
        pl.subagent_next = [t for t in pending if id(t) not in consumed]
        pl.subagent_attempts = attempts
    except Exception:  # noqa: BLE001
        pass
    if added:
        logger.info("subagent_next_merged", added=len(added), tasks=added[:4])
    return added
