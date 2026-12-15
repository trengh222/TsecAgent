# -*- coding: utf-8 -*-
"""ReconAgent（P1 影子模式）：把覆盖树里未验证的入口变成确定性任务。

P1 只产计划、不改变执行；计划与旧 planner 的任务列表对账后写进
`planner.shadow_stats`，用于评估"子代理计划是否比 LLM 计划更覆盖"。
"""
from __future__ import annotations

from typing import Any, List

import structlog

from ..runtime.contracts import TaskSpec
from .base import BaseAgent, planner_of, session_id_of, target_of

logger = structlog.get_logger(__name__)


class ReconAgent(BaseAgent):
    name = "recon"
    tools = ["http_request", "http_surface"]

    def plan(self, state: Any, *, limit: int = 3) -> List[TaskSpec]:
        try:
            from .. import tree as _tree
        except Exception:  # noqa: BLE001
            return []
        sid = session_id_of(state)
        origin = target_of(state)
        data = {}
        if sid:
            try:
                data = _tree.load(sid) or {}
            except Exception:  # noqa: BLE001
                data = {}
        if not data:
            return self._from_surface(state, origin, limit)
        raw = []
        try:
            raw = _tree.next_tasks(data, origin, limit=max(limit * 2, 4))
        except Exception:  # noqa: BLE001
            raw = []
        out: List[TaskSpec] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            if str(item.get("tool") or "") not in self.tools:
                continue
            args = dict(item.get("arguments") or {})
            if not args.get("url"):
                continue
            out.append(TaskSpec(
                goal=str(item.get("description") or f"覆盖未验证入口 {args.get('url')}"),
                agent=self.name,
                tool=str(item.get("tool")),
                arguments=args,
                hypothesis="覆盖树里仍有未验证入口，可能暴露未授权功能",
                expected="拿到非软 404 的真实响应（状态/长度/标题），并写入事实层",
                target=origin,
                source="shadow",
            ))
            if len(out) >= limit:
                break
        return out

    def _from_surface(self, state, origin: str, limit: int) -> List[TaskSpec]:
        """没有审计树时的兜底：把 surface 里非软 404 的路由当作待覆盖入口。"""
        from .base import planner_of

        pl = planner_of(state)
        surface = getattr(pl, "surface", None) or {}
        routes = (surface.get("routes") or surface.get("entries")
                  or surface.get("verified_entries")) if isinstance(surface, dict) else []
        out: List[TaskSpec] = []
        for r in routes or []:
            if len(out) >= limit:
                break
            if not isinstance(r, dict):
                continue
            url = str(r.get("url") or "")
            if not url:
                continue
            if url.startswith("/"):
                url = (origin.rstrip("/") + url) if origin else ""
            if not url.startswith("http"):
                continue
            status = int(r.get("status") or 0)
            if status and status >= 400:
                continue
            out.append(TaskSpec(
                goal=f"覆盖入口 {url}",
                agent=self.name,
                tool="http_request",
                arguments={"method": str(r.get("method") or "GET").upper(),
                           "url": url, "session": "anon"},
                hypothesis="已发现的路由尚未被逐条验证，可能存在未授权功能",
                expected="记录状态/长度/标题，与软 404 基线区分",
                target=origin,
                source="shadow",
            ))
        logger.info("shadow_recon_surface", origin=origin, routes=len(routes or []),
                    tasks=len(out))
        return out
