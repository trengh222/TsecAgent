# -*- coding: utf-8 -*-
"""AccessAgent：对象引用类参数（id/uid/order_id…）的越权确证。

前提：已有可用的登录会话（``planner.auth_session``）；匿名 IDOR 交给普通任务。
"""
from __future__ import annotations

from typing import Any, List

import structlog

from .base import BaseAgent, planner_of

logger = structlog.get_logger(__name__)

_ID_HINTS = ("id", "uid", "userid", "user_id", "order_id", "orderid",
             "pid", "doc_id", "account", "member")


def _looks_id(name: str) -> bool:
    n = str(name or "").lower()
    if n in ("id", "uid", "pid"):
        return True
    return any(h in n for h in _ID_HINTS) and ("id" in n or "user" in n or "account" in n)


class AccessAgent(BaseAgent):
    name = "access"
    tools = ["confirm_idor"]

    def plan(self, state: Any, *, limit: int = 0) -> List[Any]:
        pl = planner_of(state)
        if pl is None:
            return []
        session = str(getattr(pl, "auth_session", "") or "")
        if not session:
            return []
        for d in (getattr(pl, "param_diffs", None) or []):
            if not isinstance(d, dict):
                continue
            url = str(d.get("url") or "")
            param = str(d.get("param") or "")
            if not (url and param) or not _looks_id(param):
                continue
            return [self.make_task(
                goal=f"越权确证：{param} @ {url}",
                tool="confirm_idor",
                arguments={"url": url, "param": param, "session_auth": session,
                           "session_anon": "", "method": "GET"},
                hypothesis=f"对象引用参数 {param} 可枚举且服务端未校验归属",
                expected="带会话能读到他人对象，去会话读不到；仅状态码不同不算确认",
                target=url, source="subagent",
            )]
        return []
