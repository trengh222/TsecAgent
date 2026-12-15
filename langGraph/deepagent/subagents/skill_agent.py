# -*- coding: utf-8 -*-
"""动态技能代理（P1）：root 用 spawn_agent(agent=<名字>, skills=[...]) 现造的子代理。

与内置代理的区别：
- 名字由 root 指定（如 ``cache`` / ``graphql``），技能来自 ``subagent_skills/``；
- 规划走 LLM（``aplan``），把技能正文当方法提示、把当前状态与工具 schema 当输入；
- 工具白名单 = 技能声明的 tools ∩ 网关可用工具，再剔除编排/元工具；
- LLM 不可用或输出不可解析时不造任务（由调用方决定换内置代理），不假装有进展。

安全边界：只能调白名单工具、不能 spawn 其他代理、不能 finish_scan；产物照常经
``BaseAgent.handle`` → ``ToolGateway.call`` 走统一网关与写闸门。
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

import structlog

from . import skill_registry
from .base import BaseAgent, planner_of, target_of
from ..runtime.contracts import TaskSpec

logger = structlog.get_logger(__name__)

_FORBIDDEN = frozenset({
    "spawn_agent", "wait_agents", "finish_scan", "list_subagent_skills",
    "think", "ask_user", "ask_human",
})
_STATE_MAX = 1400


def dynamic_enabled() -> bool:
    raw = str(os.environ.get("AGENT_DYNAMIC") or "1").strip().lower()
    return raw not in ("0", "false", "off", "no")


def _gateway_tools(gateway: Any) -> List[str]:
    fn = getattr(gateway, "names", None)
    if not callable(fn):
        return []
    try:
        return [str(x) for x in (fn() or []) if str(x)]
    except Exception:  # noqa: BLE001
        return []


def _tool_catalog(gateway: Any, tools: List[str], max_chars: int = 900) -> str:
    lines: List[str] = []
    sig = getattr(gateway, "signature", None)
    for tool in tools:
        params: List[str] = []
        if callable(sig):
            try:
                spec = sig(tool) or {}
            except Exception:  # noqa: BLE001
                spec = {}
            if isinstance(spec, dict):
                props = spec.get("properties")
                if isinstance(props, dict):
                    params = [str(k) for k in props]
                else:
                    # ToolGateway.signature 形态：{参数名: {required, kind, default}}
                    params = [
                        str(k) for k in spec
                        if str(k) not in (
                            "properties", "required", "type", "kind", "default",
                        )
                    ]
        line = f"- {tool}({', '.join(params)})" if params else f"- {tool}"
        lines.append(line)
        if sum(len(x) + 1 for x in lines) > max_chars:
            break
    return "\n".join(lines)


def _state_brief(pl: Any, state: Any, max_chars: int = _STATE_MAX) -> str:
    """给 LLM 的状态摘要：目标、已有发现、参数差异、最近代理结果。"""
    bits: List[str] = []
    try:
        target = str(target_of(state) or "")
    except Exception:  # noqa: BLE001
        target = ""
    if target:
        bits.append(f"目标: {target}")
    try:
        auth = str(getattr(pl, "auth_session", "") or "")
        if auth:
            bits.append(f"已登录会话: {auth}")
    except Exception:  # noqa: BLE001
        pass
    try:
        rows = list(getattr(pl, "param_diffs", None) or [])[-8:]
    except Exception:  # noqa: BLE001
        rows = []
    if rows:
        diff_lines = []
        for d in rows:
            if not isinstance(d, dict):
                continue
            diff_lines.append(
                f"  {d.get('signal') or '?'} {d.get('method') or 'GET'} "
                f"{d.get('url') or ''} param={d.get('param') or ''} "
                f"diff={str(d.get('diff') or '')[:60]}")
        bits.append("参数差异:\n" + "\n".join(diff_lines))
    try:
        findings = list(getattr(pl, "findings", None) or [])[-5:]
    except Exception:  # noqa: BLE001
        findings = []
    if findings:
        fl = []
        for f in findings:
            if isinstance(f, dict):
                fl.append(f"  {f.get('vuln_type') or f.get('title') or '?'} "
                          f"{f.get('status') or ''} {str(f.get('url') or '')[:80]}")
        if fl:
            bits.append("已有发现:\n" + "\n".join(fl))
    try:
        res = list(getattr(pl, "subagent_results", None) or [])[-3:]
    except Exception:  # noqa: BLE001
        res = []
    if res:
        rl = []
        for r in res:
            if isinstance(r, dict):
                rl.append(f"  [{r.get('agent') or '?'}] {str(r.get('summary') or '')[:80]}")
        if rl:
            bits.append("最近结果:\n" + "\n".join(rl))
    text = "\n".join(bits)
    return text[:max_chars]


class SkillAgent(BaseAgent):
    """LLM 规划的动态技能代理。"""

    def __init__(self, name: str, skills: Any, *, gateway: Any = None,
                 llm: Any = None, tools: Optional[List[str]] = None):
        super().__init__(gateway)
        self.name = str(name or "skill").strip()[:48] or "skill"
        if isinstance(skills, str):
            skills = re.split(r"[,\s]+", skills)
        self.skills = [str(s).strip().lower() for s in (skills or []) if str(s).strip()]
        self.llm = llm
        declared = skill_registry.tools_for(self.skills)
        available = list(tools or []) or _gateway_tools(gateway)
        if available:
            allowed = [t for t in declared if t in available]
        else:
            allowed = list(declared)
        self.tools = [t for t in allowed if t not in _FORBIDDEN]

    async def aplan(self, state: Any, *, limit: int = 3) -> List[TaskSpec]:
        if not dynamic_enabled():
            logger.info("skill_agent_disabled", agent=self.name)
            return []
        if not self.tools:
            logger.info("skill_agent_no_tools", agent=self.name, skills=self.skills)
            return []
        pl = planner_of(state)
        prompt = self._prompt(state, pl, limit=limit)
        try:
            from ..graph_support import _extract_json, _llm_invoke_with_retry
        except Exception as exc:  # noqa: BLE001
            logger.warning("skill_agent_llm_import_failed", agent=self.name, error=str(exc)[:120])
            return []
        content = ""
        try:
            content = await _llm_invoke_with_retry(self.llm, prompt, temperature=0.0)
        except Exception as exc:  # noqa: BLE001
            logger.warning("skill_agent_llm_failed", agent=self.name, error=str(exc)[:160])
            return []
        data = _extract_json(content) if isinstance(content, str) else None
        if not isinstance(data, dict):
            try:
                data = json.loads(str(content or "").strip())
            except Exception:  # noqa: BLE001
                data = None
        if not isinstance(data, dict):
            logger.info("skill_agent_unparsable", agent=self.name, preview=str(content or "")[:120])
            return []
        tasks: List[TaskSpec] = []
        for item in (data.get("tasks") or [])[: max(1, int(limit))]:
            if not isinstance(item, dict):
                continue
            tool = str(item.get("tool") or "").strip()
            if tool not in self.tools:
                logger.info("skill_agent_tool_rejected", agent=self.name, tool=tool or "?")
                continue
            args = item.get("arguments") or item.get("args") or {}
            if not isinstance(args, dict):
                args = {}
            tasks.append(self.make_task(
                goal=str(item.get("goal") or f"按技能探测 {tool}")[:200],
                tool=tool, arguments=dict(args),
                hypothesis=str(item.get("belief") or item.get("hypothesis") or "")[:200],
                expected=str(item.get("expected") or "")[:200],
                target=_target_of(state, pl), source="subagent",
            ))
        if tasks:
            logger.info("skill_agent_plan", agent=self.name, skills=self.skills,
                        tools=len(self.tools), tasks=len(tasks))
        return tasks

    def _prompt(self, state: Any, pl: Any, *, limit: int) -> str:
        goal = ""
        try:
            goal = str((getattr(pl, "agent_goals", None) or {}).get(self.name) or "")
        except Exception:  # noqa: BLE001
            goal = ""
        try:
            spec = None
            specs = getattr(pl, "goal_specs", None) or {}
            for s in reversed(list(specs.values())):
                if isinstance(s, dict) and s.get("agent") == self.name and s.get("status") in ("pending", "running"):
                    spec = s
                    break
            if spec is not None:
                goal = goal or str(spec.get("goal") or "")
                success = str(spec.get("success_criteria") or "")
            else:
                success = ""
        except Exception:  # noqa: BLE001
            success = ""
        skills_doc = skill_registry.prompt_for(self.skills, max_chars=5000)
        catalog = _tool_catalog(self.gateway, self.tools, max_chars=900)
        return (
            f"你是安全测试子代理「{self.name}」。请根据技能与当前状态，规划下一步 1-{int(limit)} 条工具调用。\n"
            f"目标: {goal[:300]}\n"
            f"成功标准: {success[:200]}\n\n"
            f"## 当前状态\n{_state_brief(pl, state)}\n\n"
            f"## 可用工具（只能选这些）\n{catalog}\n\n"
            f"## 技能\n{skills_doc}\n\n"
            "只输出 JSON，不要解释：\n"
            '{"tasks":[{"tool":"工具名","arguments":{...},"belief":"为什么这一步","expected":"期望看到什么"}]}\n'
            "要求：每个 tool 必须来自上面的可用工具；arguments 只放该工具真实参数；"
            "如果现有证据已足够下结论或没有可做的下一步，输出 {\"tasks\":[]}。"
        )


def _target_of(state: Any, pl: Any) -> str:
    try:
        t = str(target_of(state) or "")
        if t:
            return t
    except Exception:  # noqa: BLE001
        pass
    return str(getattr(pl, "target", "") or "")
