# -*- coding: utf-8 -*-
"""P0 契约层：子代理之间只通过这几类对象通信。

设计约束（P0）：
- 纯数据 + 少量校验，不依赖 project 内其它模块，避免循环导入。
- 行为不变：旧 planner/executor 不强制使用这些对象；新 agent 逐步接入。
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

STATUS_OK = "ok"
STATUS_FAILED = "failed"
STATUS_BLOCKED = "blocked"
STATUS_SKIPPED = "skipped"

COVERAGE_STATES = ("reported", "no_issue_found", "ruled_out", "needs_follow_up", "not_applicable")


def new_id(prefix: str = "t") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


@dataclass
class TaskSpec:
    """一个可执行单元：谁做、做什么、为什么、期望看到什么。"""

    goal: str
    agent: str = ""
    tool: str = ""
    arguments: Dict[str, Any] = field(default_factory=dict)
    hypothesis: str = ""
    expected: str = ""
    preconditions: List[str] = field(default_factory=list)
    target: str = ""
    budget: Dict[str, Any] = field(default_factory=dict)
    source: str = "orchestrator"
    id: str = field(default_factory=lambda: new_id("task"))
    created_at: float = field(default_factory=time.time)

    def validate(self) -> List[str]:
        """返回问题列表；空列表表示可派发。"""
        problems: List[str] = []
        if not str(self.goal or "").strip():
            problems.append("goal 为空")
        if not str(self.tool or "").strip() and not str(self.agent or "").strip():
            problems.append("tool 与 agent 至少填一个")
        if self.arguments is not None and not isinstance(self.arguments, dict):
            problems.append("arguments 必须是 dict")
        return problems

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskSpec":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


@dataclass
class CoverageUpdate:
    """覆盖账本的一条增量：某个入口/参数被谁、以什么结论覆盖。"""

    url: str
    state: str = "reported"
    param: str = ""
    method: str = "GET"
    agent: str = ""
    evidence: str = ""
    task_id: str = ""

    def validate(self) -> List[str]:
        problems: List[str] = []
        if not str(self.url or "").strip():
            problems.append("url 为空")
        if self.state not in COVERAGE_STATES:
            problems.append(f"state 非法：{self.state}")
        return problems

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AgentResult:
    """一个子代理执行完返给编排器的结果。"""

    status: str = STATUS_OK
    agent: str = ""
    task_id: str = ""
    summary: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    coverage: List[CoverageUpdate] = field(default_factory=list)
    next: List[TaskSpec] = field(default_factory=list)
    elapsed_ms: int = 0
    error: str = ""
    rounds: int = 0
    steps: int = 0
    stop_reason: str = ""
    report: str = ""

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        out["coverage"] = [c.to_dict() if isinstance(c, CoverageUpdate) else c for c in self.coverage]
        out["next"] = [t.to_dict() if isinstance(t, TaskSpec) else t for t in self.next]
        out["ok"] = self.ok
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentResult":
        data = dict(data or {})
        data.pop("ok", None)
        data["coverage"] = [
            c if isinstance(c, CoverageUpdate) else CoverageUpdate(**c)
            for c in data.get("coverage", [])
        ]
        data["next"] = [
            t if isinstance(t, TaskSpec) else TaskSpec.from_dict(t)
            for t in data.get("next", [])
        ]
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Event:
    """事件总线里流动的最小对象；payload 自带业务字段。"""

    type: str
    payload: Dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    seq: int = 0
    run_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "seq": self.seq,
            "ts": self.ts,
            "run_id": self.run_id,
            **dict(self.payload or {}),
        }
