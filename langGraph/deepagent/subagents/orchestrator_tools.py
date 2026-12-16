# -*- coding: utf-8 -*-
"""P1 root 编排工具：spawn_agent / wait_agents / finish_scan。

root 只调度、不亲自发包。这三个工具需要读写 planner 状态，因此由 executor
在任务进入 meta_executor 之前拦截（不是真实的 MCP 工具）。
"""
from __future__ import annotations

from typing import Any, Dict, List

from . import specs
from . import skill_registry
from .base import planner_of, state_get

TOOLS = ("spawn_agent", "wait_agents", "finish_scan", "list_subagent_skills")

# 调度预算：每轮最多 2 个、整场最多 8 个、同一代理最多 3 次；同 (代理, 目标)
# 完全重复直接丢弃。root 每轮重写一遍 goal 是常见空转，按代理计数比按文本去重有效。
MAX_SPAWN_PER_ROUND = 2
MAX_SPAWN_TOTAL = 8
MAX_SPAWN_PER_AGENT = 3


def _norm_goal(goal: str) -> str:
    blob = " ".join(str(goal or "").split()).lower()
    return blob[:160]


def is_orchestration(tool: str) -> bool:
    return str(tool or "").strip() in TOOLS


def _builtin_names() -> set:
    """可派发的内置代理名（含默认名册、registry 内置与旧别名）。"""
    names = {"auth", "deser", "file", "access", "injection", "client", "client_side",
             "source", "recon", "validator", "sqli", "ssti", "ssrf", "xxe",
             "rce", "code_audit", "cmdi", "command", "cmd"}
    try:
        from .orchestrator import Orchestrator
        names |= {str(a.name) for a in Orchestrator().agents}
    except Exception:  # noqa: BLE001
        pass
    try:
        from .registry import canonical_name
        return {canonical_name(n) for n in names}
    except Exception:  # noqa: BLE001
        return {n.lower() for n in names}


def spawn(state: Any, agent: str = "deser", goal: str = "",
          steps: Any = None, success: str = "", parent: str = "",
          skills: Any = None) -> Dict[str, Any]:
    """派发一个子代理：生成 GoalSpec → 写 spawn 队列，下一次 dispatch 优先执行。

    旧名字 cmdi/command 会被规范化到独立的 rce 代理（命令执行升级不专属 injection）。
    """
    pl = planner_of(state)
    name = str(agent or "").strip() or "deser"
    try:
        from .registry import canonical_name
        name = canonical_name(name) or name
    except Exception:  # noqa: BLE001
        pass
    text = str(goal or "")
    rnd = int(state_get(state, "execution_round", 0) or 0)
    valid_skills, skill_errors = skill_registry.validate(skills)
    if skill_errors:
        return {"ok": True, "spawned": False, "agent": name,
                "error": "; ".join(skill_errors),
                "render": "技能参数有误：" + "；".join(skill_errors)}
    if not valid_skills and name.lower() in {str(x).lower() for x in skill_registry.names()}:
        # 名字恰好是技能名：自动按该技能创建动态代理，root 不必再写一遍 skills
        valid_skills = [name.lower()]
    if name.lower() not in _builtin_names() and not valid_skills:
        _names = ", ".join(skill_registry.names()[:12])
        return {"ok": True, "spawned": False, "agent": name,
                "error": f"未知代理名 {name} 且未传 skills",
                "available_skills": skill_registry.names(),
                "render": (f"未派发：未知代理 {name}。内置代理是 "
                           f"auth/deser/file/access/injection/client/source/recon/validator/"
                           f"rce/code_audit（sqli 等为 injection 派生）；自定义代理必须传 "
                           f"skills=[技能名]（最多 5 个，先 list_subagent_skills 看清单；"
                           f"可用：{_names}）")}
    key = f"{name}|{_norm_goal(text)}"
    if valid_skills:
        key += "|skills=" + ",".join(valid_skills)
    step_list = specs.normalize_steps(steps)

    # 同一目标已有 spec：done/running → 复用结果；failed/blocked → 未到上限则派生新尝试
    prior = specs.find_by_key(pl, key)
    retry = False
    if prior is not None:
        status = str(prior.get("status") or "")
        if status in ("failed", "blocked"):
            if int(prior.get("attempts") or 1) >= specs.MAX_ATTEMPTS:
                return {"ok": True, "spawned": False, "skipped": "attempts_exhausted",
                        "agent": name, "spec_id": str(prior.get("id") or ""),
                        "render": (f"{name} 同一目标已失败 {prior.get('attempts')} 次，"
                                   f"不要再用相同 goal 重试：换代理/换入口/补输入，"
                                   f"或把卡点写进报告")}
            retry = True
        elif status in ("pending", "running", "done"):
            sessions = getattr(pl, "agent_sessions", None)
            raw = sessions.get(name) if isinstance(sessions, dict) else None
            report = str((raw or {}).get("report") or "") if isinstance(raw, dict) else ""
            report = report or str(prior.get("report") or "")
            return {"ok": True, "spawned": False, "skipped": "duplicate", "agent": name,
                    "spec_id": str(prior.get("id") or ""),
                    "report": report[:1500],
                    "render": (f"已派发过 {name} 同一目标（{prior.get('id')} {status}），"
                               f"复用上次结果：{report[:200]}"
                               if report else
                               f"已派发过 {name} 同一目标（{prior.get('id')} {status}），跳过重复派发")}

    per_round = getattr(pl, "agent_spawn_round", None)
    per_round = dict(per_round) if isinstance(per_round, dict) else {}
    if int(per_round.get(str(rnd), 0) or 0) >= MAX_SPAWN_PER_ROUND:
        return {"ok": True, "spawned": False, "skipped": "round_budget", "agent": name,
                "render": f"本轮派发已达上限 {MAX_SPAWN_PER_ROUND}，请先 wait_agents 看结果"}
    counts = getattr(pl, "agent_spawn_counts", None)
    counts = dict(counts) if isinstance(counts, dict) else {}
    if int(counts.get(name, 0) or 0) >= MAX_SPAWN_PER_AGENT:
        return {"ok": True, "spawned": False, "skipped": "agent_budget", "agent": name,
                "render": f"{name} 已派发 {MAX_SPAWN_PER_AGENT} 次，请换代理或先看已有结果"}
    keys = getattr(pl, "agent_spawn_keys", None)
    keys = list(keys) if isinstance(keys, list) else []
    if not retry and len(keys) >= MAX_SPAWN_TOTAL:
        return {"ok": True, "spawned": False, "skipped": "total_budget", "agent": name,
                "render": f"整场派发已达上限 {MAX_SPAWN_TOTAL}，请 wait_agents 汇总"}

    spec = specs.create(pl, name, text, steps=step_list, success=str(success or ""),
                        parent=str(parent or ""), round_no=rnd,
                        kind="dynamic" if valid_skills else "builtin",
                        skills=valid_skills)
    spec["key"] = key
    spec["attempts"] = (int(prior.get("attempts") or 0) + 1) if (retry and prior) else 1
    if retry and prior and not spec.get("parent"):
        spec["parent"] = str(prior.get("id") or "")
    queue = getattr(pl, "agent_spawn_queue", None)
    if not isinstance(queue, list):
        queue = []
    queue.append({"agent": name, "goal": text, "round": rnd, "spec_id": spec["id"],
                  "skills": valid_skills})
    if key not in keys:
        keys.append(key)
    per_round[str(rnd)] = int(per_round.get(str(rnd), 0) or 0) + 1
    counts[name] = int(counts.get(name, 0) or 0) + 1
    try:
        pl.agent_spawn_queue = queue
        pl.agent_spawn_keys = keys
        pl.agent_spawn_round = per_round
        pl.agent_spawn_counts = counts
    except Exception:  # noqa: BLE001
        pass
    goals = getattr(pl, "agent_goals", None)
    if not isinstance(goals, dict):
        goals = {}
    goals[name] = text
    try:
        pl.agent_goals = goals
    except Exception:  # noqa: BLE001
        pass
    tail = f"（第 {spec['attempts']} 次尝试，parent={spec['parent']}）" if spec["attempts"] > 1 else ""
    advice = ""
    if not step_list and not valid_skills:
        advice = ("该代理是确定性 planner，goal 文本只作提示、不改变它生成的任务：请用 steps 给"
                  "具体 tool+arguments（可为该代理工具集外的普通网关工具，如 deser 的 steps 里用 "
                  "execute_python 生成 pickle 载荷；编排工具除外），或先派 source/recon 产出它"
                  "需要的状态（如源码树），再 wait_agents 看结果；也可以传 skills 创建动态代理")
    render = f"已派发子代理 {name} [{spec['id']}]：{text[:120]}{tail}"
    if valid_skills:
        render += f"\n技能：{', '.join(valid_skills)}（动态代理，LLM 按技能与当前状态规划）"
    if advice:
        render += "\n注意：未给 steps，该代理只能按自身状态规划（常见 no_plan）。"
    return {"ok": True, "spawned": True, "agent": name, "goal": text,
            "spec_id": spec["id"], "attempts": spec["attempts"],
            "skills": valid_skills, "steps": len(step_list),
            "advice": advice, "render": render}


def list_skills(state: Any = None) -> Dict[str, Any]:
    """列出可用子代理技能（spawn_agent 的 skills 参数取值与说明）。"""
    rows = skill_registry.load_all().values()
    return {"ok": True, "skills": [{"name": s["name"], "description": s["description"],
                                    "tools": s.get("tools") or []} for s in rows],
            "max": skill_registry.MAX_SKILLS,
            "render": skill_registry.catalog() or "没有可用技能"}


def wait(state: Any, agent: str = "") -> Dict[str, Any]:
    """查看子代理会话状态与最近观察；不阻塞（root 轮次之间天然同步）。"""
    pl = planner_of(state)
    sessions = getattr(pl, "agent_sessions", None)
    sessions = sessions if isinstance(sessions, dict) else {}
    names = [str(agent)] if agent else list(sessions.keys())
    items: List[Dict[str, Any]] = []
    lines: List[str] = []
    for name in names:
        raw = sessions.get(name)
        if not isinstance(raw, dict):
            items.append({"agent": name, "status": "not_started", "rounds": 0, "steps": 0})
            lines.append(f"{name}: 未启动")
            continue
        messages = raw.get("messages") or []
        last = messages[-1] if messages else {}
        stop_reason = str(raw.get("stopped_reason") or "")
        hint = ("它按自身状态产不出计划：别原样重派，给它 steps，或先派 source/recon 补前置产出"
                if stop_reason == "no_plan" else "")
        item = {
            "agent": name,
            "status": str(raw.get("status") or ""),
            "rounds": int(raw.get("rounds") or 0),
            "steps": int(raw.get("steps") or 0),
            "stop_reason": stop_reason,
            "findings": len(raw.get("findings") or []),
            "hint": hint,
            "last": {k: last.get(k) for k in ("round", "tool", "note", "progress", "error") if k in last},
        }
        items.append(item)
        lines.append(f"{name}: {item['status']} rounds={item['rounds']} steps={item['steps']} "
                     f"findings={item['findings']} stop={item['stop_reason']}")
        if hint:
            lines.append(f"  → {hint}")
    spec_rows = [
        {"id": str(s.get("id") or ""), "agent": str(s.get("agent") or ""),
         "status": str(s.get("status") or ""), "attempts": int(s.get("attempts") or 1),
         "goal": str(s.get("goal") or "")[:80], "reason": str(s.get("reason") or "")[:60],
         "parent": str(s.get("parent") or ""), "steps": len(s.get("steps") or []),
         "next_hint": str(s.get("next_hint") or "")[:120]}
        for s in specs._specs(pl).values()
        if isinstance(s, dict) and (not agent or str(s.get("agent") or "") == str(agent))
    ]
    for row in spec_rows[-4:]:
        lines.append(f"spec {row['id']} {row['agent']} [{row['status']}] "
                     f"attempts={row['attempts']} steps={row['steps']} {row['goal'][:50]}")
        reason = f" reason={row['reason']}" if row["reason"] else ""
        if row["next_hint"]:
            lines.append(f"  → {row['next_hint']}{reason}")
    return {"ok": True, "agents": items, "specs": spec_rows,
            "spec_summary": specs.summary(pl),
            "render": "\n".join(lines) or "还没有子代理会话"}


def status_digest(planner: Any, limit: int = 5) -> str:
    """一句话子代理状态摘要，直接进 planner 提示词（root 不必每轮先调 wait_agents）。

    只读：会话状态 + GoalSpec 统计；没会话也没 spec 时返回空串。
    """
    sessions = getattr(planner, "agent_sessions", None)
    sessions = sessions if isinstance(sessions, dict) else {}
    rows = []
    for name, raw in list(sessions.items())[-max(1, int(limit)):]:
        if not isinstance(raw, dict):
            continue
        rows.append(f"{name}({raw.get('status') or '?'}/{raw.get('stopped_reason') or '-'}"
                    f"/{len(raw.get('findings') or [])}f/{int(raw.get('steps') or 0)}s)")
    tally = specs.summary(planner)
    tail = ""
    if int(tally.get("total") or 0):
        tail = (f" spec: 总{tally['total']} 进行{tally['open']} 完{tally['done']} "
                f"败{tally['failed']}")
    return ("；".join(rows) + tail) if (rows or tail) else ""


def finish(state: Any, summary: str = "") -> Dict[str, Any]:
    """root 请求收尾：记录报告要点 + GoalSpec 汇总，交给主图的下一次 done 判定。"""
    pl = planner_of(state)
    tally = specs.summary(pl)
    payload = {"requested": True, "summary": str(summary or "")[:2000],
               "round": int(state_get(state, "execution_round", 0) or 0),
               "specs": tally}
    try:
        pl.scan_finished = payload
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, "finished": True, "summary": payload["summary"],
            "spec_summary": tally,
            "render": (f"已请求收尾；目标 {tally.get('total', 0)} 个、"
                       f"完成 {tally.get('done', 0)}、失败 {tally.get('failed', 0)}")}


_HANDLERS = {"spawn_agent": spawn, "wait_agents": wait, "finish_scan": finish,
             "list_subagent_skills": list_skills}


def handle(state: Any, task: Dict[str, Any]) -> Dict[str, Any]:
    """按任务名调对应 handler，只透传声明过的参数。"""
    tool = str((task or {}).get("tool") or "")
    fn = _HANDLERS.get(tool)
    if fn is None:
        return {"ok": False, "error": f"未知编排工具 {tool}"}
    args = (task or {}).get("arguments") or {}
    try:
        return fn(state, **{k: v for k, v in args.items()
                            if k in ("agent", "goal", "summary", "steps", "success",
                                     "parent", "skills")})
    except TypeError as exc:
        return {"ok": False, "error": f"参数不匹配：{exc}"}
