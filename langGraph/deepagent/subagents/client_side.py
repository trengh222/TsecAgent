# -*- coding: utf-8 -*-
"""ClientSideAgent：XSS/开放重定向两类"客户端可验证"的确证任务。"""
from __future__ import annotations

from typing import Any, List

import structlog

from .base import BaseAgent, planner_of

logger = structlog.get_logger(__name__)

_SIGNAL_TOOL = {"xss": "confirm_xss", "redirect": "confirm_redirect"}


class ClientSideAgent(BaseAgent):
    name = "client"
    tools = ["confirm_xss", "confirm_redirect"]

    def plan(self, state: Any, *, limit: int = 0) -> List[Any]:
        pl = planner_of(state)
        diffs = list(getattr(pl, "param_diffs", None) or []) if pl is not None else []
        for d in diffs:
            if not isinstance(d, dict):
                continue
            sig = str(d.get("signal") or "").lower()
            tool = _SIGNAL_TOOL.get(sig)
            url = str(d.get("url") or "")
            param = str(d.get("param") or "")
            if not (tool and url and param):
                continue
            task = self.make_task(
                goal=f"{sig} 确证：{param} @ {url}",
                tool=tool,
                arguments={"url": url, "param": param, "method": "GET"},
                hypothesis=f"参数 {param} 的输入未经过滤地进入 {sig} 上下文",
                expected="XSS 需原样反射完整 payload；重定向需响应头/跳转到外域且带标记",
                target=url,
                source="subagent",
            )
            logger.info("client_plan", signal=sig, tool=tool, param=param, url=url)
            return [task]
        return []
