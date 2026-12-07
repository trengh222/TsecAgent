"""对话式小结（brief）：还在等用户 / 没有结论时的收尾形态。

背景：旧实现在**任何**收尾路径都调用 ReporterAgent 生成八节报告——包括"卡在提问、
等你回答"这种明显没跑完的情况。用户的原话是"按照正常 agent 总结即可，就像我和你
对话完你自己总结一样"，所以这里用确定性模板拼一段小结：做了什么、卡在哪、下一步。

不调 LLM（省一次调用，也不会因为模型抽风写出"已完成"的假结论）。
"""
from __future__ import annotations

from typing import Any, Dict, List


_MAX_QUESTIONS = 4


def _s(v: Any, default: str = "") -> str:
    try:
        return str(v) if v is not None else default
    except Exception:  # noqa: BLE001
        return default


def _pending_questions(planner) -> List[Dict[str, Any]]:
    out = []
    for q in (getattr(planner, "user_questions", None) or []):
        if isinstance(q, dict) and _s(q.get("status")) == "pending":
            out.append(q)
    return out


def _tool_counts(history) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for r in (history or []):
        if not isinstance(r, dict):
            continue
        t = _s(r.get("tool"))
        if t:
            counts[t] = counts.get(t, 0) + 1
    return counts


def should_brief(planner) -> bool:
    """这次收尾该出「小结」而不是八节报告吗？

    判据（任一成立）：stop_reason 是 blocked_by_user/blocked_partial、会话被标记挂起、
    或者还有待答问题且没拿到目标物。真拿到目标物/确认了漏洞就仍然走完整报告。
    """
    stop = _s(getattr(planner, "stop_reason", ""))
    pending = _pending_questions(planner)
    artifact = getattr(planner, "goal_artifact", None) or {}
    if artifact.get("token"):
        return False
    if stop in ("blocked_by_user", "blocked_partial"):
        return True
    if bool(getattr(planner, "suspended", False)):
        return True
    return bool(pending)


def compose(state) -> str:
    """拼一段对话式小结（3–8 行）。"""
    planner = getattr(state, "planner", None)
    executor = getattr(state, "executor", None)
    round_no = int(getattr(state, "execution_round", 0) or 0)
    stop = _s(getattr(planner, "stop_reason", ""))
    questions = _pending_questions(planner)
    history = getattr(executor, "execution_history", None) or []
    counts = _tool_counts(history)
    surface = getattr(planner, "surface", None) or {}
    routes = [r for r in (surface.get("routes") or []) if isinstance(r, dict)]
    real = [r for r in routes if _s(r.get("existence")) == "real"]
    creds = [c for c in (getattr(planner, "credentials", None) or []) if isinstance(c, dict)]
    confirmed = getattr(planner, "confirmed_vulns", None) or []
    artifact = getattr(planner, "goal_artifact", None) or {}
    chains = getattr(planner, "chains", None) or []
    focus = getattr(planner, "focus", None) or {}

    lines: List[str] = []

    # ① 一句话状态
    if artifact.get("token"):
        lines.append(f"拿到目标物了：`{artifact.get('token')}`（第 {artifact.get('round') or round_no} 轮）。")
    elif questions:
        lines.append(f"这一轮先停在这里：有 {len(questions)} 个前提需要你确认，"
                     f"回答后我接着从卡点往下走（同一轮，不会重扫）。")
    elif stop == "blocked_partial":
        lines.append("这一轮先停在这里：部分链推进了，但还有前提没拿到。")
    elif stop in ("no_finding", "coverage_complete"):
        lines.append(f"这一轮能测的都测过了，没有找到可利用的点（{round_no} 轮）。")
    elif stop == "rounds_exhausted":
        lines.append(f"这一轮把计划里的 {round_no} 轮跑完了，还没有收口结论。")
    else:
        lines.append(f"这一轮先停在这里（第 {round_no} 轮，原因：{stop or '未标注'}）。")

    # ② 做了什么（只报数字，不复述过程）
    facts: List[str] = []
    if history:
        top = sorted(counts.items(), key=lambda kv: -kv[1])[:4]
        facts.append("工具调用 " + "、".join(f"{k}×{v}" for k, v in top))
    if routes:
        facts.append(f"测绘 {len(routes)} 条路由（real={len(real)}）")
    if confirmed:
        facts.append(f"确认漏洞 {len(confirmed)} 个")
    if creds:
        c = creds[-1]
        facts.append(f"已拿到凭据 {c.get('user')}/{c.get('pass')}"
                     f"（session={c.get('session') or 'auth'}）")
    if facts:
        lines.append("做了什么：" + "；".join(facts) + "。")

    # ③ 卡在哪 / 需要什么
    if questions:
        for q in questions[:_MAX_QUESTIONS]:
            qid = _s(q.get("id"))
            text = _s(q.get("question")).replace("\n", " ")[:160]
            lines.append(f"- {qid}：{text}")
        if len(questions) > _MAX_QUESTIONS:
            lines.append(f"- 另外还有 {len(questions) - _MAX_QUESTIONS} 个问题，翻上面卡片。")
    elif not artifact.get("token"):
        blocked = [c for c in chains if isinstance(c, dict) and _s(c.get("blocked_at"))]
        if blocked:
            c0 = blocked[0]
            lines.append(f"卡在：{_s(c0.get('name') or c0.get('id'))} → {_s(c0.get('blocked_at'))[:80]}。")

    # ④ 下一步
    nxt = _s(focus.get("next_node"))
    if artifact.get("token"):
        lines.append("下一步：可以直接开始利用（要我把报告拉全就说一声）。")
    elif questions:
        lines.append("下一步：你把上面的前提给我，我直接用在同一轮里，不再问第二遍。")
    elif nxt:
        lines.append(f"下一步：继续推「{nxt[:60]}」。")
    else:
        nxt2 = ""
        for c in chains:
            if not isinstance(c, dict):
                continue
            for st in (c.get("steps") or []):
                if isinstance(st, dict) and _s(st.get("state")) != "have":
                    nxt2 = _s(st.get("node"))
                    break
            if nxt2:
                break
        lines.append(f"下一步：{('继续推「%s」' % nxt2[:60]) if nxt2 else '可以换个方向，或者你给我新的前提。'}")

    return "\n".join(lines)
