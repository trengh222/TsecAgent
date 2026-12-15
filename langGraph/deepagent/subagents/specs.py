# -*- coding: utf-8 -*-
"""goal → GoalSpec：把 root 的派发目标变成可追踪、可恢复的结构化单元。

背景：spawn_agent 之前只传一句自由文本 goal，root 看不到“这个目标现在到哪一步、
失败过几次、下一步该换什么”。子代理跑完（no_plan/budget/error）之后，root 只能重写
一句新 goal 再派一次，无法从上次的结论继续。

GoalSpec 记录：
  id / agent / goal / steps / success_criteria / status / attempts / parent /
  round / report / reason / next_hint

生命周期：pending → running → done | failed | blocked。
- failed 之后可用 ``parent=<旧 id>`` 重新 spawn，生成 attempts+1 的新 spec（最多
  ``MAX_ATTEMPTS`` 次），旧 spec 保留结论供新 attempt 参考。
- 判定 done 只看证据：子代理结果里有 CONFIRMED/SURVIVED finding 才算完成；否则
  记 failed + 停止原因，下一次派发换目标/换代理/补输入。
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

STATUSES = ("pending", "running", "done", "failed", "blocked")
MAX_ATTEMPTS = 2
_FINISHED = ("done", "failed", "blocked")


def _pl(planner: Any) -> Any:
    return planner


def _specs(planner: Any) -> Dict[str, Dict[str, Any]]:
    raw = getattr(planner, "goal_specs", None)
    if not isinstance(raw, dict):
        raw = {}
    return raw


def _ensure(planner: Any) -> Dict[str, Dict[str, Any]]:
    store = _specs(planner)
    try:
        planner.goal_specs = store
    except Exception:  # noqa: BLE001
        pass
    return store


def _next_id(planner: Any, store: Dict[str, Dict[str, Any]]) -> str:
    seq = int(getattr(planner, "goal_spec_seq", 0) or 0)
    while True:
        seq += 1
        sid = f"G{seq}"
        if sid not in store:
            break
    try:
        planner.goal_spec_seq = seq
    except Exception:  # noqa: BLE001
        pass
    return sid


def normalize_steps(steps: Any) -> List[Dict[str, Any]]:
    """steps 归一：``{"tool","arguments"}`` 可执行；纯文本存 ``{"hint"}`` 只作提示。

    root 是链路里唯一的 LLM，它能把目标拆成具体工具调用；子代理是确定性 planner，
    所以显式步骤必须带工具名与参数，否则无法执行。
    """
    out: List[Dict[str, Any]] = []
    for item in (steps if isinstance(steps, (list, tuple)) else []):
        if len(out) >= 8:
            break
        if isinstance(item, dict):
            tool = str(item.get("tool") or "").strip()
            if tool:
                args = item.get("arguments") or item.get("args") or {}
                out.append({"tool": tool[:80],
                            "arguments": dict(args) if isinstance(args, dict) else {}})
            elif str(item.get("hint") or "").strip():
                out.append({"hint": str(item.get("hint")).strip()[:300]})
        elif isinstance(item, str) and item.strip():
            out.append({"hint": item.strip()[:300]})
    return out


def create(planner: Any, agent: str, goal: str, *, steps: Optional[List[Any]] = None,
           success: str = "", parent: str = "",
           round_no: int = 0, kind: str = "builtin",
           skills: Optional[List[str]] = None) -> Dict[str, Any]:
    """新建一个 GoalSpec（不负责派发）。

    ``kind`` 区分内置代理（builtin）与由技能驱动的动态代理（dynamic）；
    动态代理的 ``skills`` 是技能库里的名字，规划时由 SkillAgent 使用。
    """
    store = _ensure(planner)
    sid = _next_id(planner, store)
    skill_list = [str(s).strip().lower() for s in (skills or []) if str(s).strip()]
    spec = {
        "id": sid,
        "agent": str(agent or ""),
        "kind": str(kind or "builtin"),
        "skills": skill_list,
        "goal": " ".join(str(goal or "").split())[:300],
        "steps": normalize_steps(steps),
        "success_criteria": str(success or "")[:300],
        "status": "pending",
        "attempts": 1,
        "parent": str(parent or ""),
        "round": int(round_no or 0),
        "created_at": time.time(),
        "started_at": 0.0,
        "finished_at": 0.0,
        "report": "",
        "reason": "",
        "next_hint": "",
    }
    store[sid] = spec
    return spec


def get(planner: Any, spec_id: str) -> Optional[Dict[str, Any]]:
    spec = _specs(planner).get(str(spec_id or ""))
    return spec if isinstance(spec, dict) else None


def find_by_key(planner: Any, key: str) -> Optional[Dict[str, Any]]:
    """按 ``agent|goal`` 指纹找最近一个 spec（spawn 去重/重试用）。"""
    want = str(key or "")
    for spec in reversed(list(_specs(planner).values())):
        if str(spec.get("key") or "") == want:
            return spec
    return None


def mark(planner: Any, spec_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
    spec = get(planner, spec_id)
    if spec is None:
        return None
    for k, v in fields.items():
        if k in ("id", "created_at"):
            continue
        spec[k] = v
    return spec


def start(planner: Any, spec_id: str) -> Optional[Dict[str, Any]]:
    return mark(planner, spec_id, status="running", started_at=time.time())


def finish(planner: Any, spec_id: str, ok: bool, *, reason: str = "",
           report: str = "", evidence: str = "") -> Optional[Dict[str, Any]]:
    """收口一个 spec：有确证证据 → done；否则 failed 并给出下一次派发建议。"""
    status = "done" if ok else "failed"
    spec = mark(planner, spec_id, status=status, reason=str(reason or "")[:120],
                report=str(report or "")[:1200], evidence=str(evidence or "")[:600],
                finished_at=time.time())
    if spec is None:
        return None
    if not ok:
        attempts = int(spec.get("attempts") or 1)
        if attempts >= MAX_ATTEMPTS:
            spec["next_hint"] = ("同一目标已失败 %d 次：不要再用相同 goal 重试；"
                                 "换代理/换入口/补充输入，或在报告里写明卡点。" % attempts)
        else:
            spec["next_hint"] = (f"可带 parent={spec_id} 重新 spawn（会生成第 {attempts + 1} 次尝试）；"
                                 "先看 report/reason 决定换目标还是换代理")
    return spec


def recover(planner: Any, spec_id: str, *, goal: str = "") -> Optional[Dict[str, Any]]:
    """从失败/阻塞的 spec 派生下一次尝试（attempts+1，parent 指向旧 id）。"""
    old = get(planner, spec_id)
    if old is None or old.get("status") not in _FINISHED:
        return None
    if int(old.get("attempts") or 1) >= MAX_ATTEMPTS:
        return None
    new_goal = str(goal or old.get("goal") or "")
    spec = create(planner, str(old.get("agent") or ""), new_goal,
                  steps=list(old.get("steps") or []),
                  success=str(old.get("success_criteria") or ""),
                  parent=str(spec_id), round_no=int(old.get("round") or 0),
                  kind=str(old.get("kind") or "builtin"),
                  skills=list(old.get("skills") or []))
    spec["attempts"] = int(old.get("attempts") or 1) + 1
    return spec


def summary(planner: Any) -> Dict[str, Any]:
    store = _specs(planner)
    out: Dict[str, Any] = {"total": len(store), "open": 0, "done": 0,
                           "failed": 0, "blocked": 0, "by_agent": {}}
    for spec in store.values():
        status = str(spec.get("status") or "")
        if status in ("pending", "running"):
            out["open"] += 1
        elif status in out:
            out[status] += 1
        agent = str(spec.get("agent") or "?")
        by_agent = out["by_agent"]
        by_agent[agent] = int(by_agent.get(agent, 0) or 0) + 1
    return out


def render(planner: Any, limit: int = 6) -> str:
    """给 root 看的一行一 spec 摘要（最近创建的在前）。"""
    store = _specs(planner)
    if not store:
        return "还没有 GoalSpec"
    items = list(store.values())[-max(1, int(limit)):]
    lines = []
    for spec in items:
        line = (f"{spec.get('id')} {spec.get('agent')} [{spec.get('status')}] "
                f"attempts={spec.get('attempts')} {str(spec.get('goal'))[:60]}")
        if spec.get("reason"):
            line += f" reason={str(spec.get('reason'))[:40]}"
        lines.append(line)
    return "\n".join(lines)
