# -*- coding: utf-8 -*-
"""子代理会话：独立轮次、独立步骤、独立消息摘要。

与旧 ``takeover`` 的区别：会话属于代理自己，跨 root 轮次保留；每个代理
按自己的停止条件结束（confirmed / no_progress / budget / no_plan / error），
root 只读最终报告。
"""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List

STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"
STATUS_STOPPED = "stopped"
STATUS_BUDGET = "budget_exhausted"
TERMINAL = (STATUS_COMPLETED, STATUS_FAILED, STATUS_STOPPED, STATUS_BUDGET)


def new_session_id(name: str) -> str:
    return f"ag-{name}-{uuid.uuid4().hex[:8]}"


@dataclass
class AgentSession:
    """一个子代理的独立上下文。

    - ``messages`` 只保留最近 ``WINDOW`` 条结构化观察，避免 token 膨胀；
    - ``tried`` 记录已尝试的任务键，跨轮去重；
    - ``rounds/steps`` 是真实执行计数，用于预算与停止判断。
    """

    WINDOW = 8

    id: str
    name: str
    parent: str = "root"
    status: str = STATUS_RUNNING
    rounds: int = 0
    steps: int = 0
    max_rounds: int = 2
    max_steps_per_round: int = 3
    stopped_reason: str = ""
    messages: List[Dict[str, Any]] = field(default_factory=list)
    tried: Dict[str, int] = field(default_factory=dict)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)

    def observe(self, entry: Dict[str, Any]) -> None:
        self.messages.append({**entry, "ts": round(time.time(), 3)})
        if len(self.messages) > self.WINDOW:
            self.messages = self.messages[-self.WINDOW:]

    def bump_tried(self, key: str) -> int:
        if not key:
            return 0
        self.tried[key] = self.tried.get(key, 0) + 1
        return self.tried[key]

    def stop(self, reason: str, status: str = STATUS_COMPLETED) -> None:
        self.stopped_reason = reason
        self.status = status

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], *, name: str = "") -> "AgentSession":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        payload = {k: v for k, v in dict(data or {}).items() if k in known}
        payload.setdefault("id", new_session_id(name or payload.get("name", "agent")))
        payload.setdefault("name", name or "agent")
        return cls(**payload)


def session_of(planner: Any, name: str) -> AgentSession:
    """从 planner 上取/建某代理的会话（跨 root 轮次保留）。"""
    store = getattr(planner, "agent_sessions", None)
    if not isinstance(store, dict):
        store = {}
        try:
            planner.agent_sessions = store
        except Exception:  # noqa: BLE001
            return AgentSession(id=new_session_id(name), name=name)
    raw = store.get(name)
    if isinstance(raw, dict):
        return AgentSession.from_dict(raw, name=name)
    sess = AgentSession(id=new_session_id(name), name=name)
    store[name] = sess.to_dict()
    return sess


def save_session(planner: Any, session: AgentSession) -> None:
    store = getattr(planner, "agent_sessions", None)
    if not isinstance(store, dict):
        store = {}
        try:
            planner.agent_sessions = store
        except Exception:  # noqa: BLE001
            return
    store[session.name] = session.to_dict()


def summarize(session: AgentSession, results: List[Dict[str, Any]], stop_reason: str) -> str:
    """给 root 读的短报告（≤600 字）。"""
    confirmed = [r for r in results if _confirmed(r)]
    lines = [
        f"[{session.name}] rounds={session.rounds} steps={session.steps} "
        f"stop={stop_reason or session.stopped_reason} findings={len(session.findings)}"
    ]
    for item in confirmed[:2]:
        out = (item.get("output") or {}) if isinstance(item.get("output"), dict) else {}
        lines.append(f"- CONFIRMED {out.get('vuln_type', '?')} {out.get('url', '?')} {out.get('evidence', '')[:120]}")
    for item in results[-3:]:
        if _confirmed(item):
            continue
        out = (item.get("output") or {}) if isinstance(item.get("output"), dict) else {}
        verdict = out.get("verdict") or ("ok" if item.get("success") else "failed")
        lines.append(f"- {item.get('tool', '?')} {verdict} {str(out.get('evidence', ''))[:100]}")
    return "\n".join(lines)[:600]


def _confirmed(item: Dict[str, Any]) -> bool:
    out = item.get("output")
    return isinstance(out, dict) and str(out.get("verdict", "")).lower() == "confirmed"
