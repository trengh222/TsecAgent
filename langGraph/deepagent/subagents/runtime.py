# -*- coding: utf-8 -*-
"""子代理运行时（P5）：让子代理真正执行自己被派发的任务。

与 ``takeover`` 的关系：takeover 只把子代理计划并入任务列表；任务进入
executor 后，若带 ``agent`` 且该代理允许这个工具，就交由本模块通过
``Orchestrator.dispatch`` 调 ``agent.handle()`` 执行，并把 ``AgentResult``
回写到 ``planner.subagent_results``。这样「谁执行、执行了什么、结果如何」
不再是靠任务字段推断，而是有代理自己的结果对象。

安全边界：
- 工具不在代理 allowlist → 返回 ``None``，调用方回退旧执行路径（行为不变）；
- 代理不存在/执行抛错 → 同样回退，不让新路径打断扫描。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import structlog

logger = structlog.get_logger(__name__)

_MAX_RESULTS = 50


class _GatewayAdapter:
    """把 MetaToolExecutor.execute(task) 适配成代理基类要的 gateway.call(tool,args)。"""

    def __init__(self, executor: Any):
        self._ex = executor

    def names(self) -> List[str]:
        gw = getattr(self._ex, "gateway", None)
        fn = getattr(gw, "names", None)
        try:
            return list(fn()) if callable(fn) else []
        except Exception:  # noqa: BLE001
            return []

    def signature(self, name: str) -> Dict[str, Dict[str, Any]]:
        gw = getattr(self._ex, "gateway", None)
        fn = getattr(gw, "signature", None)
        try:
            out = fn(name) if callable(fn) else {}
            return dict(out) if isinstance(out, dict) else {}
        except Exception:  # noqa: BLE001
            return {}

    async def call(self, tool: str, arguments: Dict[str, Any], *,
                   timeout: Optional[float] = None) -> Dict[str, Any]:
        res = await self._ex.execute({"tool": tool, "arguments": dict(arguments or {})})
        res = res if isinstance(res, dict) else {}
        return {
            "ok": bool(res.get("success")),
            "output": res.get("output"),
            "error": str(res.get("error") or ""),
            "elapsed_ms": int(res.get("elapsed_ms") or 0),
        }


async def execute(meta_executor: Any, task: Dict[str, Any], *,
                  timeout: Optional[float] = None,
                  state: Any = None) -> Optional[Dict[str, Any]]:
    """通过子代理执行一条任务；返回旧 executor 形状的结果，无法接管时返回 None。"""
    if not isinstance(task, dict):
        return None
    agent_name = str(task.get("agent") or "")
    tool = str(task.get("tool") or "")
    if not agent_name or not tool:
        return None

    from .orchestrator import Orchestrator

    orch = Orchestrator(gateway=_GatewayAdapter(meta_executor))
    agent = orch.agent_for(agent_name)
    if agent is None:
        logger.info("subagent_unknown", agent=agent_name, tool=tool)
        return None
    allowed = list(getattr(agent, "tools", None) or [])
    if allowed and tool not in allowed:
        logger.info("subagent_tool_not_allowed", agent=agent_name, tool=tool)
        return None

    try:
        res = await orch.dispatch(task, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        logger.warning("subagent_dispatch_failed", agent=agent_name, tool=tool,
                       error=str(exc)[:200])
        return None

    out = res.evidence[0].get("output") if res.evidence else None
    logger.info("subagent_result", agent=agent_name, tool=tool,
                status=res.status, elapsed_ms=res.elapsed_ms)
    _remember(state, res.to_dict())
    return {
        "success": bool(res.ok),
        "output": out,
        "error": str(res.error or ""),
        "elapsed_ms": res.elapsed_ms,
        "subagent": agent_name,
        "agent_result": res.to_dict(),
    }


def _remember(state: Any, payload: Dict[str, Any]) -> None:
    if state is None:
        return
    pl = getattr(state, "planner", None) if not isinstance(state, dict) else state.get("planner")
    if pl is None:
        return
    try:
        rows = list(getattr(pl, "subagent_results", None) or [])
        rows.append(payload)
        pl.subagent_results = rows[-_MAX_RESULTS:]
    except Exception:  # noqa: BLE001
        pass
    # 代理给出的后续任务挂到 planner，下一轮由 takeover.merge_agent_next 并入。
    try:
        nxt = [t for t in (payload.get("next") or []) if isinstance(t, dict)]
        if nxt:
            merged = list(getattr(pl, "subagent_next", None) or [])
            for t in nxt:
                merged.append({
                    "tool": str(t.get("tool") or ""),
                    "arguments": dict(t.get("arguments") or {}),
                    "description": str(t.get("goal") or ""),
                    "agent": str(t.get("agent") or payload.get("agent") or ""),
                    "hypothesis": str(t.get("hypothesis") or ""),
                    "expected": str(t.get("expected") or ""),
                    "source": "subagent",
                })
            pl.subagent_next = merged[-20:]
            logger.info("subagent_next", agent=payload.get("agent"), count=len(nxt))
    except Exception:  # noqa: BLE001
        pass
    # findings / coverage 入账（P6+）：补充式，不覆盖更强结论
    try:
        from . import ingest as _ingest
        _ingest.apply_result(state, payload)
    except Exception:  # noqa: BLE001
        pass
