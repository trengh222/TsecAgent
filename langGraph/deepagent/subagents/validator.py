# -*- coding: utf-8 -*-
"""ValidatorAgent（P1 影子模式）：对可上报但尚未独立复核的历史结论排一次重放。

判据：
- 只挑 ``status ∈ {CONFIRMED, SURVIVED}`` 且 ``verification`` 为空的 finding；
- 重放原证据入口（GET），成功只说明"证据可复现"，不改变 finding 状态；
- 结论由 P3 的 redblue/confirm 再裁，P1 不写回。
"""
from __future__ import annotations

from typing import Any, List

from ..runtime.contracts import TaskSpec
from .base import BaseAgent, planner_of


class ValidatorAgent(BaseAgent):
    name = "validator"
    tools = ["http_request"]

    def plan(self, state: Any, *, limit: int = 2) -> List[TaskSpec]:
        pl = planner_of(state)
        items = list(getattr(pl, "findings", None) or [])
        out: List[TaskSpec] = []
        for f in items:
            if not isinstance(f, dict):
                continue
            status = str(f.get("status") or "").upper()
            if status not in ("CONFIRMED", "SURVIVED"):
                continue
            if f.get("verification"):
                continue
            ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
            entry = ev.get("entry") if isinstance(ev.get("entry"), dict) else {}
            url = str(entry.get("url") or ev.get("url") or "")
            if not url:
                continue
            method = str(entry.get("method") or "GET").upper()
            args = {"method": method, "url": url, "session": "auth"}
            out.append(TaskSpec(
                goal=f"复核历史结论 {f.get('id') or ''} 是否可复现",
                agent=self.name,
                tool="http_request",
                arguments=args,
                hypothesis="历史结论可能依赖一次性状态（会话/参数），需要独立重放确认",
                expected="响应与当时证据一致则记录为可复现；不一致则标记不可复现",
                preconditions=[],
                source="shadow",
            ))
            if len(out) >= limit:
                break
        return out
