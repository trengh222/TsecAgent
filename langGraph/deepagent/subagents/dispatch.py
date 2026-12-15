# -*- coding: utf-8 -*-
"""独立子代理派发（root 下发 → 代理自跑 loop → 结果回写）。

与 ``takeover`` 的区别：
- takeover 只把子代理计划"掺"进 root 的任务队列，末尾排队，容易被 root 的
  参数探测/文件读取挤掉（2026-12-13 22083：deser 的写入→触发任务排到第 6 轮）；
- 这里让每个被派发的代理在**本轮开始时**先跑完自己的计划（独立预算、独立
  循环），root 再执行剩余任务。代理之间互不阻塞，root 不再决定它们的优先级。

开关：``AGENT_INDEPENDENT=0`` 回退到旧 takeover 行为。
预算：``AGENT_INDEPENDENT_STEPS``（单代理单轮最多执行几步，默认 3）。
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

import structlog

from . import specs as _specs
from .base import planner_of
from .orchestrator import Orchestrator
from .runtime import _GatewayAdapter, _remember

logger = structlog.get_logger(__name__)


def enabled() -> bool:
    return str(os.environ.get("AGENT_INDEPENDENT", "1")).strip().lower() not in ("0", "false", "off")


def _steps() -> int:
    try:
        return max(1, min(6, int(os.environ.get("AGENT_INDEPENDENT_STEPS", "3"))))
    except Exception:  # noqa: BLE001
        return 3


def _budget() -> int:
    try:
        return max(1, int(os.environ.get("AGENT_INDEPENDENT_BUDGET", "6")))
    except Exception:  # noqa: BLE001
        return 6


def _rounds() -> int:
    try:
        return max(1, min(4, int(os.environ.get("AGENT_AGENT_ROUNDS", "2"))))
    except Exception:  # noqa: BLE001
        return 2


def _delegations(state: Any) -> List[str]:
    pl = planner_of(state)
    raw = getattr(pl, "delegations", None) if pl is not None else None
    out: List[str] = []
    for item in raw or []:
        name = str((item or {}).get("agent") if isinstance(item, dict) else item or "").strip()
        if name and name not in out:
            out.append(name)
    return out


def _spawns(state: Any) -> List[Dict[str, Any]]:
    """消费 root 的 spawn 队列（spawn_agent 工具写入），返回队列条目（含 spec_id）。"""
    pl = planner_of(state)
    queue = getattr(pl, "agent_spawn_queue", None) if pl is not None else None
    if not isinstance(queue, list) or not queue:
        return []
    entries: List[Dict[str, Any]] = []
    for item in queue:
        entry = dict(item) if isinstance(item, dict) else {"agent": str(item or "")}
        if str(entry.get("agent") or "").strip():
            entries.append(entry)
    try:
        pl.agent_spawn_queue = []
    except Exception:  # noqa: BLE001
        pass
    return entries


def _attempts(state: Any) -> Dict[str, int]:
    pl = planner_of(state)
    return dict(getattr(pl, "subagent_attempts", None) or {}) if pl is not None else {}


def _key(task: Any) -> str:
    args = getattr(task, "arguments", None) or {}
    url = str(args.get("url") or args.get("target") or "")
    if url:
        url = url.split("?")[0].rstrip("/")
    method = str(args.get("method") or "")
    return f"{getattr(task, 'tool', '')}|{method.upper()}|{url}"


def _apply_steps(pl: Any, agent_name: str, spec_id: str) -> int:
    """把 GoalSpec.steps 里可执行的工具调用挂到该代理，下一轮由代理先跑。

    root 通过 steps 表达“先做什么再做什么”；子代理是确定性 planner，看不懂自由
    文本，所以只接 ``{"tool","arguments"}`` 形式的步骤，纯提示（hint）忽略。
    """
    spec = _specs.start(pl, spec_id) or {}
    steps = [s for s in (spec.get("steps") or [])
             if isinstance(s, dict) and str(s.get("tool") or "").strip()]
    if not steps:
        return 0
    store = getattr(pl, "agent_steps", None)
    store = dict(store) if isinstance(store, dict) else {}
    store[str(agent_name)] = steps[:8]
    try:
        pl.agent_steps = store
    except Exception:  # noqa: BLE001
        return 0
    logger.info("subagent_steps", agent=agent_name, spec=spec_id, steps=len(store[str(agent_name)]))
    return len(store[str(agent_name)])


def _clear_steps(pl: Any, agent_name: str) -> None:
    store = getattr(pl, "agent_steps", None)
    if not isinstance(store, dict) or not store:
        return
    if store.pop(str(agent_name), None) is not None:
        try:
            pl.agent_steps = store
        except Exception:  # noqa: BLE001
            pass


def _confirmed(items: List[Dict[str, Any]]) -> bool:
    """子代理这一步/这批结果里是否已有确证证据（用于 GoalSpec 收口）。"""
    for item in items or []:
        if not isinstance(item, dict):
            continue
        payload = item.get("agent_result") or {}
        for fnd in (payload.get("findings") or []):
            if not isinstance(fnd, dict):
                continue
            status = str(fnd.get("status") or "").upper()
            if "CONFIRMED" in status or "SURVIVED" in status:
                return True
        out = item.get("output")
        if isinstance(out, dict) and str(out.get("verdict") or "").lower() == "confirmed":
            return True
    return False


def _skills_of(entry: Dict[str, Any]) -> List[str]:
    raw = entry.get("skills")
    if isinstance(raw, str):
        raw = [x for x in raw.replace(",", " ").split() if x]
    return [str(x).strip() for x in (raw or []) if str(x).strip()]


def _has_children(pl: Any, spec_id: str) -> bool:
    if not spec_id or pl is None:
        return False
    rows = getattr(pl, "goal_specs", None)
    if not isinstance(rows, dict):
        return False
    return any(isinstance(s, dict) and str(s.get("parent") or "") == str(spec_id)
               for s in rows.values())


async def run_round(meta_executor: Any, state: Any, *,
                    steps: Optional[int] = None,
                    budget: Optional[int] = None,
                    agents: Optional[List[Any]] = None,
                    llm: Any = None) -> List[Dict[str, Any]]:
    """root 下发：按委托顺序让代理各自跑自己的计划；返回旧 executor 形状的结果。

    代理运行中可能写入新的 spawn 队列（如 injection 按注入类型派生孙代理），
    这些条目会在本轮内继续被执行（预算内），不必等 root 下一轮。
    """
    if meta_executor is None or not enabled():
        return []
    max_steps = steps or _steps()
    max_total = budget or _budget()
    orch = Orchestrator(gateway=_GatewayAdapter(meta_executor), agents=agents, llm=llm)
    pl = planner_of(state)

    # root 明确点名的代理优先；spawn_agent 派发的代理插到最前；其余按注册顺序补位
    wanted = _delegations(state)
    entries = _spawns(state)
    if entries:
        names = list(dict.fromkeys(str(e.get("agent") or "").strip() for e in entries))
        logger.info("subagent_spawn", agents=[n for n in names if n][:4], delegated=wanted[:6],
                    specs={str(e.get("agent") or ""): str(e.get("spec_id") or "")
                           for e in entries if e.get("agent")})

    pending: List[Dict[str, Any]] = []
    for e in entries:
        name = str(e.get("agent") or "").strip()
        if not name:
            continue
        pending.append({"agent": name, "skills": _skills_of(e),
                        "spec_id": str(e.get("spec_id") or ""), "delegated": True})
    for name in wanted:
        if not any(p["agent"] == name for p in pending):
            pending.append({"agent": name, "skills": [], "spec_id": "", "delegated": True})
    for a in orch.agents:
        if not any(p["agent"] == a.name for p in pending):
            pending.append({"agent": a.name, "skills": [], "spec_id": "", "delegated": False})

    results: List[Dict[str, Any]] = []
    used_total = 0
    attempts = _attempts(state)
    ran: List[str] = []
    index = 0
    while index < len(pending):
        if used_total >= max_total:
            break
        entry = pending[index]
        index += 1
        agent = orch.agent_for(entry["agent"], skills=entry.get("skills") or None)
        if agent is None:
            continue
        if agent.name != entry["agent"] and not any(p["agent"] == agent.name for p in pending):
            entry = dict(entry, agent=agent.name)
        spec_id = entry.get("spec_id") or ""
        if spec_id:
            _apply_steps(pl, agent.name, spec_id)
        runner = getattr(agent, "run", None)
        if callable(runner):
            try:
                loop = await runner(state, max_rounds=_rounds(),
                                    max_steps_per_round=max_steps,
                                    max_steps_total=max(1, max_total - used_total))
            except Exception as exc:  # noqa: BLE001
                if spec_id:
                    _clear_steps(pl, agent.name)
                logger.warning("subagent_run_failed", agent=getattr(agent, "name", "?"),
                               error=str(exc)[:200])
                continue
            if spec_id:
                _clear_steps(pl, agent.name)
            items = list(loop.get("results") or [])
            if spec_id:
                ok = _confirmed(items) or _has_children(pl, spec_id)
                _specs.finish(pl, spec_id, ok,
                              reason=str(loop.get("stop_reason") or ""),
                              report=str(loop.get("report") or ""),
                              evidence=str(loop.get("evidence") or ""))
            if not items:
                continue
            for item in items:
                if used_total >= max_total:
                    break
                used_total += 1
                _remember(state, item.get("agent_result") or {})
                results.append(item)
                try:
                    from . import stats as _stats
                    _stats.bump(pl, agent.name, "executed")
                    if item.get("success"):
                        _stats.bump(pl, agent.name, "ok")
                except Exception:  # noqa: BLE001
                    pass
            ran.append(agent.name)
            logger.info("subagent_run", agent=agent.name, steps=len(items),
                        rounds=loop.get("rounds"), stop=loop.get("stop_reason"),
                        delegated=bool(entry.get("delegated")),
                        ok=sum(1 for r in items if r.get("success")))
            # 代理在本轮内派生的孙代理（injection → sqli/ssrf/...）立即续跑
            more = _spawns(state)
            if more:
                for e in more:
                    name = str(e.get("agent") or "").strip()
                    if not name:
                        continue
                    if any(p["agent"] == name and not p.get("spec_id") for p in pending):
                        continue
                    pending.append({"agent": name, "skills": _skills_of(e),
                                    "spec_id": str(e.get("spec_id") or ""),
                                    "delegated": True})
                    logger.info("subagent_spawn_inline", agent=name,
                                spec_id=str(e.get("spec_id") or ""))
            continue
        # 兼容没有 run() 的代理：旧的一次计划 + 逐条执行
        if spec_id:
            _clear_steps(pl, agent.name)
        try:
            tasks = agent.plan(state, limit=max_steps)
        except Exception as exc:  # noqa: BLE001
            logger.warning("subagent_plan_failed", agent=getattr(agent, "name", "?"),
                           error=str(exc)[:160])
            continue
        if not tasks:
            continue
        used = 0
        called = 0
        for task in tasks:
            if used >= max_steps or used_total >= max_total:
                break
            key = _key(task)
            if key and attempts.get(key, 0) >= 2:
                continue
            used += 1
            used_total += 1
            called += 1
            try:
                res = await agent.handle(task, timeout=None)
            except Exception as exc:  # noqa: BLE001
                logger.warning("subagent_run_failed", agent=agent.name,
                               tool=getattr(task, "tool", "?"), error=str(exc)[:200])
                continue
            payload = res.to_dict()
            if key:
                attempts[key] = attempts.get(key, 0) + 1
            _remember(state, payload)
            out = res.evidence[0].get("output") if res.evidence else None
            results.append({
                "task": task.to_dict(),
                "success": bool(res.ok),
                "output": out,
                "error": str(res.error or ""),
                "elapsed_ms": res.elapsed_ms,
                "subagent": agent.name,
                "agent_result": payload,
            })
            try:
                from . import stats as _stats
                _stats.bump(pl, agent.name, "executed")
                if res.ok:
                    _stats.bump(pl, agent.name, "ok")
            except Exception:  # noqa: BLE001
                pass
            if str((out or {}).get("verdict", "")).lower() == "confirmed":
                break
        if called:
            ran.append(agent.name)
            if spec_id:
                mine = [r for r in results if r.get("subagent") == agent.name]
                _specs.finish(pl, spec_id, _confirmed(mine), reason="legacy_run",
                              report=str(mine[-1].get("error") or "")[:200])
            logger.info("subagent_run", agent=agent.name, steps=called,
                        delegated=bool(entry.get("delegated")),
                        ok=sum(1 for r in results if r.get("subagent") == agent.name and r.get("success")))
    if pl is not None:
        try:
            pl.subagent_attempts = attempts
        except Exception:  # noqa: BLE001
            pass
    if ran:
        logger.info("subagent_round", agents=ran, steps=used_total, delegated=wanted[:4])
    return results
