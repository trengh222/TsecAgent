# -*- coding: utf-8 -*-
"""Orchestrator（P1）：合并子代理计划、去重、按优先级排序，并负责分发执行。

P1 阶段它只被影子模式调用（只产计划）；P2 起才接管真实执行。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import structlog

from ..runtime.contracts import AgentResult, STATUS_FAILED
from .access import AccessAgent
from .auth import AuthAgent
from .base import BaseAgent, task_key
from .client_side import ClientSideAgent
from .deser import DeserAgent
from .file import FileAgent
from .injection import InjectionAgent
from .rce import RceAgent
from .recon import ReconAgent
from .skill_agent import SkillAgent
from .source import SourceAgent
from .validator import ValidatorAgent

logger = structlog.get_logger(__name__)


class Orchestrator:
    def __init__(self, agents: Optional[List[BaseAgent]] = None,
                 gateway: Any = None, llm: Any = None):
        self.gateway = gateway
        self.llm = llm
        self._dynamic: Dict[str, BaseAgent] = {}
        self.agents: List[BaseAgent] = list(agents) if agents else [
            AuthAgent(gateway), DeserAgent(gateway), FileAgent(gateway),
            AccessAgent(gateway), InjectionAgent(gateway), RceAgent(gateway),
            ClientSideAgent(gateway), SourceAgent(gateway), ReconAgent(gateway),
            ValidatorAgent(gateway)]
        # 外部传入的代理实例可能没有 gateway：统一补注，否则 handle() 直接失败。
        if gateway is not None:
            for a in self.agents:
                if getattr(a, "gateway", None) is None:
                    a.gateway = gateway

    def agent_for(self, name: str, *, skills: Optional[List[str]] = None) -> Optional[BaseAgent]:
        try:
            from .registry import canonical_name
            name = canonical_name(name) or name
        except Exception:  # noqa: BLE001
            pass
        for a in self.agents:
            if a.name == name:
                return a
        if name in self._dynamic:
            return self._dynamic[name]
        extra = _builtin(name, self.gateway, self.llm)
        if extra is not None:
            self._dynamic[name] = extra
            return extra
        skills = [str(s) for s in (skills or []) if str(s)]
        if skills:
            agent = SkillAgent(name, skills, gateway=self.gateway, llm=self.llm)
            self._dynamic[name] = agent
            return agent
        return None

    def plan(self, state: Any, *, limit: int = 6, per_agent: int = 3) -> List[Dict[str, Any]]:
        """按代理顺序合并计划：先到的优先；同 (工具, 方法, 路径) 去重。"""
        out: List[Dict[str, Any]] = []
        seen = set()
        for agent in self.agents:
            if len(out) >= limit:
                break
            try:
                tasks = agent.plan(state, limit=min(per_agent, limit - len(out)))
            except Exception as exc:  # noqa: BLE001
                logger.warning("shadow_agent_failed", agent=getattr(agent, "name", "?"),
                               error=str(exc)[:160])
                continue
            for t in tasks or []:
                k = task_key(t)
                if k in seen:
                    continue
                seen.add(k)
                out.append(t.to_dict())
                if len(out) >= limit:
                    break
        return out

    async def dispatch(self, task: Any, *, timeout: Optional[float] = None) -> AgentResult:
        """执行单条任务：按 task.agent 找到代理，交给它的 handle()。"""
        if not isinstance(task, dict):
            task = task.to_dict()
        name = str(task.get("agent") or "recon")
        agent = self.agent_for(name) or self.agent_for("recon")
        if agent is None:
            return AgentResult(status=STATUS_FAILED, agent=name, error="没有可用的子代理")
        from ..runtime.contracts import TaskSpec

        data = dict(task)
        # takeover 并入的任务用 description 承载目标，没有 goal 字段；
        # TaskSpec.goal 是必填，这里按"描述 → 代理名"兜底，避免派发直接失败。
        if not str(data.get("goal") or "").strip():
            data["goal"] = (str(data.get("description") or "").strip()
                            or f"{name} 任务")
        spec = TaskSpec(**{k: v for k, v in data.items() if k in TaskSpec.__dataclass_fields__})
        return await agent.handle(spec, timeout=timeout)


def _builtin(name: str, gateway: Any, llm: Any) -> Optional[BaseAgent]:
    """不在默认列表里的内置代理（按名字现取）；未注册的名字返回 None 走动态技能代理。"""
    try:
        from .registry import get_builtin
    except Exception:  # noqa: BLE001
        return None
    return get_builtin(name, gateway=gateway, llm=llm)
