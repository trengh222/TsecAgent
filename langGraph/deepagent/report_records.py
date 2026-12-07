"""报告的结构化记录：把"这轮到底发生了什么"从状态里一次性算成数字。

为什么单独成模块：过去报告里的数字由 LLM 现写、兜底报告另算一套，同一个数字
在提示词、正文、兜底版本里可以有三个值（2026-11-29 实测：报告说"试了 500 组
弱口令"，日志里其实是 900 组全部 status=0）。这里只做一件事——给报告一个
**唯一来源**：LLM 被要求原样引用，兜底报告直接渲染同一份记录。
"""
from __future__ import annotations

from typing import Any, Dict, List

from . import chain as chain_lib
from . import surface_facts as sf


def _safe(obj: Any, name: str, default: Any = None) -> Any:
    return getattr(obj, name, default) if obj is not None else default


def _tool_stats(state: Any) -> Dict[str, Any]:
    history = _safe(_safe(state, "executor"), "execution_history", []) or []
    calls: Dict[str, int] = {}
    fails: Dict[str, int] = {}
    for entry in history:
        if not isinstance(entry, dict):
            continue
        tool = str((entry.get("task") or {}).get("tool") or "unknown")
        calls[tool] = calls.get(tool, 0) + 1
        if not entry.get("success"):
            fails[tool] = fails.get(tool, 0) + 1
    return {
        "total": sum(calls.values()),
        "calls": dict(sorted(calls.items(), key=lambda kv: -kv[1])),
        "failed": dict(sorted(fails.items(), key=lambda kv: -kv[1])),
        "failed_total": sum(fails.values()),
    }


def _chain_stats(chains: List[Dict[str, Any]]) -> Dict[str, Any]:
    have = missing = unknown = 0
    blocked = 0
    for c in chains or []:
        if not isinstance(c, dict):
            continue
        if str(c.get("blocked_at") or "").strip():
            blocked += 1
        for s in c.get("steps") or []:
            if not isinstance(s, dict):
                continue
            st = str(s.get("state") or "unknown")
            if st == "have":
                have += 1
            elif st == "missing":
                missing += 1
            else:
                unknown += 1
    return {"chains": len([c for c in chains or [] if isinstance(c, dict)]),
            "have": have, "missing": missing, "unknown": unknown, "blocked": blocked}


def collect(state: Any) -> Dict[str, Any]:
    """收集一份可被报告直接引用的记录（不调用 LLM、不读网络）。"""
    planner = _safe(state, "planner")
    surface = _safe(planner, "surface", {}) or {}
    surf = sf.stats(surface if isinstance(surface, dict) else {})
    chains = _safe(planner, "chains", []) or []
    questions = [q for q in (_safe(planner, "user_questions", []) or []) if isinstance(q, dict)]
    creds = [c for c in (_safe(planner, "credentials", []) or []) if isinstance(c, dict)]
    blockers = [b for b in (_safe(planner, "question_blockers", []) or []) if isinstance(b, dict)]
    artifact = _safe(planner, "goal_artifact", {}) or {}
    scan_seeds = _safe(planner, "scan_seeds", []) or []

    if isinstance(scan_seeds, dict):
        seed_total = sum(len(v or []) for v in scan_seeds.values())
    else:
        seed_total = len(scan_seeds or [])

    try:
        from . import capabilities as cap
        cap_missing = list((cap.LAST or {}).get("missing") or [])
        cap_summary = cap.summary()
    except Exception:  # noqa: BLE001
        cap_missing, cap_summary = [], ""

    return {
        "rounds": int(_safe(state, "execution_round", 0) or 0),
        "stop_reason": str(_safe(planner, "stop_reason", "") or ""),
        "artifact": str((artifact or {}).get("token") or "") if isinstance(artifact, dict) else "",
        "surface": {
            "routes": int(surf.get("routes") or 0),
            "real": int(surf.get("real") or 0),
            "unknown": int(surf.get("unknown") or 0),
            "soft": int(surf.get("soft") or 0),
            "soft_filtered": int(surf.get("soft_filtered") or 0),
            "forms": int(surf.get("forms") or 0),
            "seeds": seed_total,
        },
        "chains": _chain_stats(chains),
        "tools": _tool_stats(state),
        "credentials": creds[-5:],
        "auth_session": str(_safe(planner, "auth_session", "") or ""),
        "questions": {
            "total": len(questions),
            "pending": len([q for q in questions
                            if str(q.get("status") or "pending") == "pending"]),
            "answered": len([q for q in questions
                             if str(q.get("status")) == "answered"]),
            "derived": len([q for q in questions if q.get("source") == "derived"]),
        },
        "blockers": {"open": len([b for b in blockers
                                  if str(b.get("status") or "open") == "open"]),
                     "total": len(blockers)},
        "confirmed": len(_safe(planner, "confirmed_vulns", []) or []),
        "capability": {"missing": cap_missing, "summary": cap_summary},
    }


def render_text(rec: Dict[str, Any], max_chars: int = 1400) -> str:
    """给提示词用的紧凑文本（模型被要求原样引用这些数字）。"""
    if not rec:
        return ""
    s = rec.get("surface") or {}
    c = rec.get("chains") or {}
    t = rec.get("tools") or {}
    q = rec.get("questions") or {}
    lines = [
        "━━━ 运行记录（机器统计，报告里的数字必须与此一致）━━━",
        f"- 轮次: {rec.get('rounds')}；停止原因: {rec.get('stop_reason') or '未标记'}",
        f"- 攻击面: 路由 {s.get('routes')}（real={s.get('real')} unknown={s.get('unknown')} "
        f"soft={s.get('soft')}），表单 {s.get('forms')}，扫描种子 {s.get('seeds')}"
        + (f"，已折叠软404噪声 {s.get('soft_filtered')} 条" if s.get("soft_filtered") else ""),
        f"- 利用链: {c.get('chains')} 条（have={c.get('have')} missing={c.get('missing')} "
        f"unknown={c.get('unknown')}，卡住 {c.get('blocked')} 条）",
        f"- 工具: 共 {t.get('total')} 次调用，失败 {t.get('failed_total')} 次"
        + (f"（{', '.join(f'{k}×{v}' for k, v in list((t.get('failed') or {}).items())[:3])}）"
           if t.get("failed_total") else ""),
    ]
    _calls = (t.get("calls") or {})
    if _calls:
        lines.append("- 工具分布: " + "、".join(
            f"{k}×{v}" for k, v in list(_calls.items())[:6]))
    lines += [
        f"- 提问: 共 {q.get('total')} 条（待答 {q.get('pending')}，已答 {q.get('answered')}，"
        f"服务端推导 {q.get('derived')}）",
        f"- 已确认漏洞: {rec.get('confirmed')} 条；"
        f"目标物: {rec.get('artifact') or '未获取'}",
    ]
    creds = rec.get("credentials") or []
    if creds:
        lines.append("- 凭据: " + "；".join(
            f"{str(x.get('user'))}/{str(x.get('pass'))}（session={x.get('session') or '-'}）"
            for x in creds[:3])
            + (f"；认证会话={rec.get('auth_session')}" if rec.get("auth_session") else ""))
    gaps = (rec.get("capability") or {}).get("missing") or []
    if gaps:
        lines.append("- 环境缺失（不是目标的问题）: " + "、".join(str(g) for g in gaps))
    text = "\n".join(lines)
    return text[:max_chars]


def render_md(rec: Dict[str, Any]) -> List[str]:
    """兜底报告用的 Markdown 片段。"""
    if not rec:
        return []
    s = rec.get("surface") or {}
    t = rec.get("tools") or {}
    q = rec.get("questions") or {}
    out = ["", "## 运行记录（机器统计）",
           f"- 轮次: {rec.get('rounds')}；工具调用 {t.get('total')} 次（失败 {t.get('failed_total')} 次）",
           f"- 攻击面: 路由 {s.get('routes')} 条（real={s.get('real')} / unknown={s.get('unknown')} / "
           f"soft={s.get('soft')}），表单 {s.get('forms')} 个，扫描种子 {s.get('seeds')} 条",
           f"- 提问 {q.get('total')} 条（待答 {q.get('pending')} / 已答 {q.get('answered')}）"
           f"；已确认漏洞 {rec.get('confirmed')} 条"]
    calls = (t.get("calls") or {})
    if calls:
        out.append("- 工具分布: " + "、".join(f"{k}×{v}" for k, v in list(calls.items())[:8]))
    return out
