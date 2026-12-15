# -*- coding: utf-8 -*-
"""InjectionAgent：初始注入代理。

它不再自己直接调 confirm_*：读取 ``planner.param_diffs`` 里的族信号（SQL 报错、
模板求值、回连），按具体注入类型创建对应孙子代理（sqli/ssti/ssrf/xxe）的
GoalSpec 并排入 spawn 队列；由孙子代理做该类确证。

命令执行（cmdi/RCE）不属于这里的族：它由独立的 ``rce`` 代理承接，任何漏洞
confirmed 后都可以通过 handoff(rce) 升级，避免 RCE 只挂在 injection 下面。

这样每类确证有自己的工具白名单、会话与尝试记录，root 在 wait_agents 里能看
到每类的进度；没有信号的族不会凭空创建代理。
"""
from __future__ import annotations

from typing import Any, Dict, List

import structlog

from . import specs as _specs
from .base import BaseAgent, planner_of
from .injection_family import SIGNAL_TO_AGENT, SIGNAL_TOOL

logger = structlog.get_logger(__name__)


class InjectionAgent(BaseAgent):
    name = "injection"
    tools = list(SIGNAL_TOOL.values())

    def _parent_spec(self, pl: Any) -> str:
        specs = getattr(pl, "goal_specs", None) or {}
        if not isinstance(specs, dict):
            return ""
        for spec in reversed(list(specs.values())):
            if isinstance(spec, dict) and spec.get("agent") == self.name \
                    and spec.get("status") in ("pending", "running"):
                return str(spec.get("id") or "")
        return ""

    def plan(self, state: Any, *, limit: int = 0) -> List[Any]:
        pl = planner_of(state)
        if pl is None:
            return []
        diffs = list(getattr(pl, "param_diffs", None) or [])
        parent = self._parent_spec(pl)
        queue = list(getattr(pl, "agent_spawn_queue", None) or [])
        spawned: List[str] = []
        for sig, child in SIGNAL_TO_AGENT.items():
            rows = [d for d in diffs if isinstance(d, dict)
                    and str(d.get("signal") or "").lower() == sig
                    and str(d.get("url") or "") and str(d.get("param") or "")]
            if not rows:
                continue
            key = f"{child}|injection|{sig}"
            if _specs.find_by_key(pl, key) is not None:
                continue
            goal = f"{sig} 注入确证（{len(rows)} 个入口）"
            spec = _specs.create(
                pl, child, goal,
                success=f"{child} 信号拿到确定性 confirmed 证据",
                parent=parent, kind="builtin",
            )
            spec["key"] = key
            queue.append({"agent": child, "goal": goal, "round": 0,
                          "spec_id": spec["id"], "skills": []})
            spawned.append(child)
        if spawned:
            try:
                pl.agent_spawn_queue = queue[-20:]
            except Exception:  # noqa: BLE001
                pass
            logger.info("injection_spawn_children", children=spawned,
                        parent=parent or "-", signals=len(spawned))
        return []
