# -*- coding: utf-8 -*-
"""按名取内置代理：默认列表之外还要能被 spawn/agent_for 按名字拉起的代理。"""
from __future__ import annotations

from typing import Any, Dict, Optional

from .base import BaseAgent
from .injection_family import SqliAgent, SsrfAgent, SstiAgent, XxeAgent

# 名称 → 工厂（延迟导入避免循环：rce/code_audit 依赖更多模块）
_CLASSES: Dict[str, Any] = {
    "sqli": SqliAgent,
    "ssti": SstiAgent,
    "ssrf": SsrfAgent,
    "xxe": XxeAgent,
}

# 旧别名：命令执行/命令注入不再属于 injection 族，统一路由到独立的 rce 代理。
ALIASES: Dict[str, str] = {"cmdi": "rce", "command": "rce", "cmd": "rce"}


def canonical_name(name: str) -> str:
    key = str(name or "").strip().lower()
    return ALIASES.get(key, key)


def get_builtin(name: str, *, gateway: Any = None, llm: Any = None) -> Optional[BaseAgent]:
    key = canonical_name(name)
    if key in _CLASSES:
        return _CLASSES[key](gateway)
    if key == "rce":
        try:
            from .rce import RceAgent
            return RceAgent(gateway)
        except Exception:  # noqa: BLE001
            return None
    if key == "code_audit":
        try:
            from .code_audit import CodeAuditAgent
            return CodeAuditAgent(gateway, llm=llm)
        except Exception:  # noqa: BLE001
            return None
    return None
