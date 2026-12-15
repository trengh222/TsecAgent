# -*- coding: utf-8 -*-
"""SourceAgent（P2）：把审计树里的 sink 变成"读源码确认参数来源"的确定性任务。

只做两件事：
1. 对未覆盖的 sink，读源码行上下文（``execute_python`` + ``source_snippet``）；
2. 把 sink 的候选参数交给后续的 confirm/probe 任务（由 Orchestrator 排序决定）。

P2 是"只增不改"：生成的计划被 merge 进旧 planner 的任务列表，每轮最多 2 条。
"""
from __future__ import annotations

import re
from typing import Any, List

from ..runtime.contracts import TaskSpec
from .base import BaseAgent, planner_of, session_id_of, target_of


class SourceAgent(BaseAgent):
    name = "source"
    tools = ["execute_python"]

    def plan(self, state: Any, *, limit: int = 2) -> List[TaskSpec]:
        try:
            from .. import tree as _tree
        except Exception:  # noqa: BLE001
            return []
        sid = session_id_of(state)
        if not sid:
            return []
        try:
            data = _tree.load(sid) or {}
        except Exception:  # noqa: BLE001
            return []
        sinks = data.get("sinks") or []
        cov = data.get("coverage") or {}
        assets = data.get("assets") or []
        src = str((assets[0] or {}).get("target") or "") if assets else ""
        if not src:
            src = target_of(state)
        if not sinks or not src:
            return []
        out: List[TaskSpec] = []
        for s in sinks:
            if len(out) >= limit:
                break
            if not isinstance(s, dict):
                continue
            file = str(s.get("file") or "")
            key = str(s.get("id") or file)
            if str(cov.get(key) or cov.get(s.get("id")) or "unverified") not in ("untested", "unverified"):
                continue
            if ".php" not in file:
                continue
            line = 1
            m = re.search(r":(\d+)$", file)
            if m:
                line = int(m.group(1))
                file = file[: m.start()]
            code = (f"print(source_snippet({src!r}, {file!r}, {line}))")
            out.append(TaskSpec(
                goal=f"读源码确认 sink {s.get('id')}（{s.get('kind')}）的参数来源",
                agent=self.name,
                tool="execute_python",
                arguments={"code": code},
                hypothesis="sink 的可控参数决定利用方式；先确认参数从请求哪一处进入、有无过滤",
                expected="输出 sink 行上下文，指出参数名与过滤条件（没有过滤则标注）",
                target=target_of(state),
                source="subagent",
            ))
        return out
