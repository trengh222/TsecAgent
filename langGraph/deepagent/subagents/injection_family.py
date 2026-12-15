# -*- coding: utf-8 -*-
"""注入类孙子代理：由 InjectionAgent 按信号创建的确定性确认代理。

InjectionAgent 是初始代理（root 直接派发它）；它读 ``planner.param_diffs`` 里的
族信号，为每类信号创建对应孙子代理的 GoalSpec 并排入 spawn 队列，孙子代理只
负责自己那一类信号的 confirm_* 确证，不猜其他族。

命令执行（cmdi/RCE）不属于 injection 族：它由独立的 ``rce`` 代理统一承接，
任何漏洞（上传 webshell、SSTI、SQLi、XXE、命令执行 sink 等）confirmed 后都可以
通过 ``handoffs(to="rce")`` 交给它继续升级。
"""
from __future__ import annotations

from typing import Any, ClassVar, Dict, List

import structlog

from .base import BaseAgent, planner_of

logger = structlog.get_logger(__name__)

# 信号 → (孙子代理名, 确证工具)
SIGNAL_TO_AGENT: Dict[str, str] = {
    "sql": "sqli",
    "ssti": "ssti",
    "ssrf": "ssrf",
    "xxe": "xxe",
}
SIGNAL_TOOL: Dict[str, str] = {
    "sql": "confirm_sqli",
    "ssti": "confirm_ssti",
    "ssrf": "confirm_ssrf",
    "xxe": "confirm_xxe",
}


class SignalAgent(BaseAgent):
    """单族注入确证代理的公共实现。"""

    signal: ClassVar[str] = ""
    tool: ClassVar[str] = ""
    name: ClassVar[str] = ""
    tools: ClassVar[List[str]] = []

    def plan(self, state: Any, *, limit: int = 3) -> List[Any]:
        pl = planner_of(state)
        diffs = list(getattr(pl, "param_diffs", None) or []) if pl is not None else []
        out: List[Any] = []
        for d in diffs:
            if not isinstance(d, dict):
                continue
            if str(d.get("signal") or "").lower() != self.signal:
                continue
            url = str(d.get("url") or "")
            param = str(d.get("param") or "")
            if not (url and param):
                continue
            out.append(self.make_task(
                goal=f"{self.signal} 注入确证：{param} @ {url}",
                tool=self.tool,
                arguments={"url": url, "param": param, "method": "GET"},
                hypothesis=f"参数 {param} 的差异来自 {self.signal} 语义（不是普通回显）",
                expected="响应出现该类型的独有标记/求值结果；仅状态或长度变化不算确认",
                target=url,
                source="subagent",
            ))
            if len(out) >= max(1, int(limit or 3)):
                break
        if out:
            logger.info("injection_child_plan", agent=self.name, signal=self.signal,
                        tool=self.tool, tasks=len(out))
        return out

    def _after_result(self, state: Any, task: Any, res: Any, out: Any) -> None:
        """confirmed 后把升级线索交给独立的 rce 代理（RCE 不专属 injection）。"""
        if not isinstance(out, dict) or str(out.get("verdict") or "").lower() != "confirmed":
            return
        pl = planner_of(state)
        if pl is None:
            return
        args = getattr(task, "arguments", None) or {}
        url = str(out.get("url") or args.get("url") or "")
        param = str(out.get("param") or args.get("param") or "")
        if not (url and param):
            return
        try:
            from . import handoffs
            handoffs.escalate(
                pl, from_agent=self.name,
                vuln_class=SIGNAL_TO_AGENT.get(self.signal, self.signal),
                url=url, param=param,
                method=str(args.get("method") or "GET"),
                sink="injection", source="injection_child",
                evidence=str(out.get("evidence") or "")[:200],
                payload_hint=f"{self.signal} 已 confirmed，可尝试升级为命令执行",
            )
        except Exception:  # noqa: BLE001
            pass


class SqliAgent(SignalAgent):
    name = "sqli"
    signal = "sql"
    tool = "confirm_sqli"
    tools = ["confirm_sqli"]


class SstiAgent(SignalAgent):
    name = "ssti"
    signal = "ssti"
    tool = "confirm_ssti"
    tools = ["confirm_ssti"]


class SsrfAgent(SignalAgent):
    name = "ssrf"
    signal = "ssrf"
    tool = "confirm_ssrf"
    tools = ["confirm_ssrf"]


class XxeAgent(SignalAgent):
    name = "xxe"
    signal = "xxe"
    tool = "confirm_xxe"
    tools = ["confirm_xxe"]


FAMILY: Dict[str, type] = {
    "sqli": SqliAgent,
    "ssti": SstiAgent,
    "ssrf": SsrfAgent,
    "xxe": XxeAgent,
}
