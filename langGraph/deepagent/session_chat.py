"""会话内问答：让 agent 能「就着上次的测试结果」回答，而不是重新跑一遍。

2026-12-03 诊断（`deepagent/chat_server.py:_classify_intent`）：
- 「还有什么接口可以利用」因为含"利用"被判成 test → 重新预扫 + 重新规划；
- 「继续测 mysql 那个点」因为不含测试词被判成 query → 拿通用知识库回答；
- 即使判成 query，`_answer_query` 也只查知识库，不看本会话的入口/参数事实。

本模块把三件事补上：
1. `classify`：新目标 → test；有会话上下文的追问 → answer；明确的"继续" → continue。
2. `render_facts`：把会话状态（入口/表单/技术/链条/已确认/事实层）渲染成**事实卡**。
3. `answer` / `continue_goal`：回答追问，或生成"只推进未完成节点"的续跑 goal。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

import structlog

logger = structlog.get_logger(__name__)

# 「继续推进」类：这些词说明用户想往下打，而不是想听解释
_CONTINUE_WORDS = (
    "继续", "接着", "下一步", "再测", "继续测", "往下", "推进", "接着打", "继续打",
    "接着来", "继续吧", "go on", "continue", "接着跑", "再跑一轮",
)
# 「重新扫」类：即使在会话内也要重扫（用户显式要求）
_RESCAN_WORDS = ("重新扫", "重扫", "再扫一遍", "重新测", "重测", "重新探测", "从头再测")
# 「要报告」类：用户想看上一次运行的成品报告，而不是重新测或泛泛而答
_REPORT_WORDS = (
    "报告", "总结一下", "汇总一下", "战果", "战绩", "结论", "测出什么", "都测了什么",
    "发了什么", "结果发我", "结果给我", "输出报告", "导出报告", "report",
)

# 「问进展」类：用户想看跑到哪了、还剩什么、卡在哪。
# 强词本身就表明在问进度；弱词要配合疑问语气（避免把「下一步」当成"继续跑"）。
_PROGRESS_STRONG = (
    "进展", "进度", "跑到哪", "到哪了", "还剩", "剩余", "卡在", "阻塞",
    "在做什么", "在干什么", "完成多少", "跑完没", "怎么样了", "现在什么情况",
    "做到哪", "完成情况", "还有哪些没",
)
_PROGRESS_WEAK = ("状态", "下一步", "接下来", "还差", "缺什么", "还缺")

_TLDS = (
    "com|cn|net|org|io|top|xyz|site|club|cc|info|biz|dev|app|me|co|ru|jp|hk|tw|"
    "asia|online|tech|store|vip|work|link|live|pro|mobi|name|tv|edu|gov|local"
)
_HOST_RE = re.compile(
    r"(?<![\w@.\-])((?:"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+(?:" + _TLDS + r")"
    r")(?::\d{1,5})?(?:/[\w\-./?%&=#+~!$'()*,;:@]*)?)"
)
_URL_TRAIL = ".,;:!?)]}>\"'，。；：！？）】》”’"


def _norm_target(u: str) -> str:
    s = str(u or "").strip().lower().rstrip("/")
    return re.sub(r"^https?://", "", s)


def target_hint(text: str) -> str:
    """从一句话里取目标（http(s)://… 或 host[:port][/path]），没有返回 ""。"""
    t = str(text or "")
    m = re.search(r"https?://[^\s<>\"'，。]+", t)
    if m:
        return m.group(0).rstrip(_URL_TRAIL)
    m = _HOST_RE.search(t)
    if not m:
        return ""
    host = m.group(1).rstrip(_URL_TRAIL)
    return f"http://{host}" if host else ""


def progress_question(text: str) -> bool:
    """这句话是不是在问"当前进展/剩余/下一步/阻塞"。"""
    t = str(text or "").lower()
    if any(w in t for w in _PROGRESS_STRONG):
        return True
    if any(w in t for w in _PROGRESS_WEAK):
        return bool(re.search(r"[？?]|什么|哪|多少|没|吗|呢|如何|怎么|还有", t))
    return False


def classify(text: str, snap: Dict[str, Any]) -> Dict[str, Any]:
    """判定一条会话内消息该怎么处理。

    返回 `{"mode": "test"|"answer"|"continue"|"legacy", "reason": str, "target": str}`
    - test：出现新目标（与已记录目标不同）→ 走正常测试流程
    - answer：就着会话事实回答（默认）
    - continue：明确要继续推进 → 带上下文续跑
    - legacy：没有任何会话上下文 → 交给旧的关键词分类（test/query）
    """
    t = str(text or "").strip()
    if not t:
        return {"mode": "legacy", "reason": "empty"}
    has_snap = bool(snap) and bool(str(snap.get("target") or ""))
    hint = target_hint(t)
    if hint and (not has_snap or _norm_target(hint) != _norm_target(str(snap.get("target") or ""))):
        return {"mode": "test", "reason": "new_target", "target": hint}
    if not has_snap:
        return {"mode": "legacy", "reason": "no_session"}
    if any(w in t.lower() for w in _RESCAN_WORDS):
        return {"mode": "continue", "reason": "explicit_rescan", "target": snap.get("target") or ""}
    if progress_question(t):
        return {"mode": "progress", "reason": "progress_word", "target": snap.get("target") or ""}
    if any(w in t.lower() for w in _REPORT_WORDS):
        # 要报告优先于"继续"：用户说"把报告发我，然后继续"时先给报告，
        # 报告本身就是上一轮的成品，不需要再跑一轮。
        return {"mode": "report", "reason": "report_word", "target": snap.get("target") or ""}
    if any(w in t.lower() for w in _CONTINUE_WORDS):
        return {"mode": "continue", "reason": "continue_word", "target": snap.get("target") or ""}
    return {"mode": "answer", "reason": "session_followup", "target": snap.get("target") or ""}


def snapshot(session_id: str, *, with_facts: bool = True) -> Dict[str, Any]:
    """读会话状态，并按需附上事实层的紧凑文本。"""
    from . import session_state  # 局部导入：避免模块初始化顺序问题

    snap = session_state.load(session_id)
    if not snap:
        return {}
    if with_facts:
        try:
            from . import caido_facts
            store = caido_facts.for_session(session_id)
            snap["facts_text"] = caido_facts.render_hint(store, limit=10, max_chars=900) or ""
        except Exception as e:  # noqa: BLE001
            logger.debug("session_snapshot_facts_failed", error=str(e)[:80])
    return snap


def _route_line(r: Dict[str, Any]) -> str:
    url = str(r.get("url") or "")
    method = str(r.get("method") or "GET").upper()
    path = re.sub(r"^https?://[^/]+", "", url) or url
    note = str(r.get("note") or "").strip()
    return f"· {method} {path}" + (f"  — {note}" if note else "")


def render_facts(snap: Dict[str, Any], max_chars: int = 2600) -> str:
    """把会话状态渲染成给 LLM 的事实卡（结构化、可引用、禁止编造）。"""
    if not snap:
        return ""
    lines: List[str] = ["━━━ 会话事实（服务端记录，回答只能引用这里的内容；这里没有的就说「没有记录」）━━━"]
    tgt = str(snap.get("target") or "")
    if tgt:
        lines.append(f"目标: {tgt}")
    meta = []
    if snap.get("stop_reason"):
        meta.append(f"上次停止原因={snap.get('stop_reason')}")
    if snap.get("rounds"):
        meta.append(f"轮次={snap.get('rounds')}")
    if meta:
        lines.append("上次运行: " + "，".join(meta))

    surface = snap.get("surface") or {}
    routes = [r for r in (surface.get("routes") or []) if isinstance(r, dict) and r.get("url")]
    if routes:
        real = [r for r in routes if str(r.get("existence") or "") in ("real", "unknown")]
        soft = [r for r in routes if r not in real]
        lines.append(f"入口（共 {len(routes)} 条，real/unknown {len(real)} 条）：")
        for r in real[:14]:
            lines.append(_route_line(r))
        if len(real) > 14:
            lines.append(f"· …另有 {len(real) - 14} 条 real/unknown 入口未列出")
        if soft:
            lines.append(f"（另有 {len(soft)} 条软404/低置信路径，默认不算入口）")
    forms = [f for f in (surface.get("forms") or []) if isinstance(f, dict) and f.get("action")]
    if forms:
        lines.append("表单/动作入口：")
        for f in forms[:6]:
            fields = ",".join(str(x) for x in (f.get("fields") or [])[:8])
            lines.append(f"· {str(f.get('method') or 'GET').upper()} {f.get('action')}"
                         + (f"  字段: {fields}" if fields else ""))
    tech = surface.get("tech") or []
    if tech:
        lines.append("技术指纹: " + "，".join(str(x) for x in tech[:8]))
    sof = surface.get("soft404") or {}
    if isinstance(sof, dict) and sof.get("baseline"):
        lines.append(f"软404基线长度: {sof.get('baseline')}"
                     + (f"（已折叠噪声 {sof.get('filtered')} 条）" if sof.get("filtered") else ""))

    chains = [c for c in (snap.get("chains") or []) if isinstance(c, dict)]
    if chains:
        lines.append("利用链状态：")
        for c in chains[:5]:
            nodes = c.get("nodes") or []
            have = sum(1 for n in nodes if str(n.get("status") or "") == "have")
            line = f"· {c.get('name') or c.get('id')}: {have}/{len(nodes)} 节点已具备"
            if c.get("blocked_at"):
                line += f"；卡在「{c.get('blocked_at')}」"
            if c.get("next"):
                line += f"；下一步「{c.get('next')}」"
            lines.append(line)

    conf = [v for v in (snap.get("confirmed") or []) if isinstance(v, dict)]
    if conf:
        lines.append("已确认：")
        for v in conf[:6]:
            lines.append(f"· [{v.get('vuln_type')}] {v.get('url')}"
                         + (f"  param={v.get('param')}" if v.get("param") else "")
                         + (f"  证据: {v.get('proof')}" if v.get("proof") else ""))

    if snap.get("facts_text"):
        lines.append("事实层（来自 Caido/工具回包的观测）：")
        lines.append(str(snap["facts_text"])[:900])

    pend = [q for q in (snap.get("pending_questions") or []) if isinstance(q, dict)]
    if pend:
        lines.append("尚未回答的卡点：")
        for q in pend[:4]:
            lines.append(f"· {q.get('id')}: {q.get('question')}")

    digest = str(snap.get("report_digest") or "").strip()
    if digest:
        lines.append("上次报告摘要：")
        lines.append(digest[:700])

    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[: max_chars - 40].rstrip() + "\n…（事实卡已截断）"
    return text


def build_answer_prompt(snap: Dict[str, Any], question: str) -> str:
    facts = render_facts(snap)
    return (
        "你是当前渗透测试会话的助手。用户在追问本次测试的情况。\n"
        "硬性要求：\n"
        "1) 只使用下面「会话事实」里的内容回答；事实里没有的，明确说「这一条没有记录」，禁止编造。\n"
        "2) 先给结论，再列依据；涉及接口/参数时原样引用（含 query 参数名）。\n"
        "3) 如果用户问「还能做什么」，按事实列出**尚未尝试**的入口/参数/链节点，并给一条最小验证动作。\n"
        "4) 不要重新描述整个渗透流程，不要输出报告格式，控制在 6 行以内。\n\n"
        f"{facts}\n\n"
        f"用户问题: {question}\n\n"
        "回答:"
    )


def build_continue_goal(snap: Dict[str, Any], text: str) -> str:
    """把"继续测"变成带上下文、禁止重扫的续跑 goal。"""
    facts = render_facts(snap, max_chars=2200)
    target = str(snap.get("target") or "")
    lines = [
        "【继续上次测试（服务端已加载会话事实，禁止重扫同一目标、禁止重复已确认结论）】",
        facts,
        "",
        "【本轮要求】",
        f"1) 目标保持不变：{target or '（沿用会话目标）'}；不要重新做全量预扫，需要新信息只用 http_surface / flow_query 做定点补充。",
        "2) 只推进未完成的链节点与未尝试的参数；先用 confirm_* 把已有线索做成结论（confirmed/refuted/inconclusive）。",
        "3) 不要向用户要已经在事实里出现过的前提（凭据/路径/参数/Cookie）。",
        f"4) 用户本轮补充: {text}",
    ]
    return "\n".join(lines)


# ── 报告模式：用户要"上次的报告"时把成品取回来 ────────────────────────────
_REPORT_ASK_STRIP = r"[\s，。、？?！!,;；:：\"']+"
# 去掉这些填充词后还剩什么，才是"真的在问报告里的内容"；否则就是单纯"要报告"
_REPORT_FILLERS = (
    "把上次的", "上次的", "这次的", "这份", "那份", "刚才的", "之前的", "完整", "全篇",
    "帮我", "麻烦", "请", "给我", "发我", "发一下", "发过来", "下发", "一份", "看看",
    "一下", "再", "我", "你", "的", "了", "吧", "呢", "把", "将", "输出", "导出", "生成",
)
_REPORT_QUESTION_MARKS = ("什么", "哪", "怎么", "为什么", "是否", "多少", "有没有", "如何", "吗", "呢")


def _events(session_id: str) -> List[Dict[str, Any]]:
    try:
        from . import event_log
        return event_log.read(session_id, since=0, limit=8000) or []
    except Exception:
        return []


def _task_label(t: Dict[str, Any]) -> str:
    args = t.get("arguments") or {}
    if isinstance(args, dict):
        bits = [f"{k}={str(v)[:40]}" for k, v in list(args.items())[:3]]
        return (str(t.get("tool") or "?") + (" " + " ".join(bits) if bits else "")).strip()
    return str(t.get("tool") or "?")


def _answer_pending(evs: List[Dict[str, Any]]) -> List[str]:
    asked: Dict[str, str] = {}
    answered: set = set()
    for e in evs:
        if e.get("type") == "question":
            qid = str(e.get("id") or "")
            if qid:
                asked[qid] = str(e.get("text") or e.get("title") or "")
        if e.get("type") == "answer_ack":
            answered.add(str(e.get("id") or ""))
    return [txt[:80] for qid, txt in asked.items() if qid not in answered][:3]


def progress_brief(session_id: str, goal: str = "") -> Dict[str, Any]:
    """从落盘数据（会话状态/事件流/事实层/报告）拼"现在到哪了"，不调模型。"""
    from . import session_state

    snap = session_state.load(session_id) or {}
    evs = _events(session_id)
    runs = sum(1 for e in evs if e.get("type") == "start"
               and str(e.get("mode") or "task") not in ("chat", "report", "progress"))
    rounds = [int(e.get("round") or 0) for e in evs if e.get("type") == "progress"]
    rnd = max(rounds) if rounds else 0
    prog = [e for e in evs if e.get("type") == "progress"]
    last = prog[-1] if prog else {}

    tools = [e for e in evs if e.get("type") == "tool_end"]
    failed = [t for t in tools if t.get("ok") is False]
    confirms = [t for t in tools if str(t.get("tool") or "").startswith("confirm_")]
    confirmed = [c for c in confirms if "confirmed" in str(c.get("brief") or "").lower()]
    blocked_tools = [t for t in (last.get("tasks") or [])
                     if str(t.get("status") or "") in ("blocked", "blocked_by_user", "stopped")]

    tasks = last.get("tasks") or []
    pending = [t for t in tasks if str(t.get("status") or "") in
               ("待执行", "执行中", "pending", "running")]

    plans = [e for e in evs if e.get("type") == "test_plan"]
    plan = plans[-1].get("plan") if plans else {}
    plan_cases = []
    for d in (plan or {}).get("directions") or []:
        for c in d.get("cases") or []:
            if str(c.get("status") or "待测") in ("待测", "pending", "running"):
                plan_cases.append(f"{c.get('id')} {str(c.get('desc') or '')[:60]}")

    chains = snap.get("chains") or []
    active = [c for c in chains if str(c.get("blocked_at") or strip(c.get("next") or ""))]
    next_hint = ""
    for c in active[:2]:
        nxt = str(c.get("next") or "").strip()
        if nxt:
            next_hint = nxt
            break

    last_type = str((evs[-1] or {}).get("type") or "") if evs else ""
    stop = str(snap.get("stop_reason") or "")
    _last_done = max((i for i, e in enumerate(evs) if e.get("type") == "done"), default=-1)
    _after_done = evs[_last_done + 1:] if _last_done >= 0 else evs
    _running_after = any(e.get("type") in ("progress", "tool_start", "question")
                         for e in _after_done)
    if _last_done >= 0 and not _running_after:
        status = "已结束" + (f"（{stop}）" if stop else "")
    elif last_type:
        status = "运行中"
    else:
        status = "无记录"
    report = ""
    try:
        report = session_state.load_report(session_id) or ""
    except Exception:
        report = ""
    artifacts = []
    for c in snap.get("confirmed") or []:
        tok = str(c.get("artifact") or c.get("token") or "")
        if tok and tok not in artifacts:
            artifacts.append(tok)
    if not artifacts and report:
        _toks = re.findall(r'(?i)\b(?:[a-z0-9_]{2,16}ctf|flag)\{[^{}\s"\'<>]{4,120}\}', report)
        artifacts = list(dict.fromkeys(_toks))[:3]

    blockers = []
    for t in blocked_tools[:3]:
        blockers.append(f"{_task_label(t)}（{t.get('status')}）")
    if stop == "blocked_by_user":
        blockers.append("等待用户回答/授权（stop_reason=blocked_by_user）")
    blockers += [f"待回答：{q}" for q in _answer_pending(evs)[:2]]

    brief = {
        "ok": bool(evs or snap),
        "target": snap.get("target") or "",
        "runs": runs,
        "round": rnd,
        "status": status,
        "stop_reason": stop,
        "tools_total": len(tools),
        "tools_failed": len(failed),
        "confirm_total": len(confirms),
        "confirm_hit": max(len(confirmed), len(snap.get("confirmed") or [])),
        "pending": [f"{_task_label(t)}" for t in pending][:6],
        "plan_pending": plan_cases[:6],
        "next": (next_hint or "")[:120],
        "blockers": blockers[:5],
        "last_summary": str(last.get("summary") or "")[:400],
        "artifacts": artifacts[:3],
        "report": {"has": bool(report), "chars": len(report)},
        "sources": ["events.jsonl", "session_state.json", "facts.jsonl", ".report.md"],
    }
    return brief


def strip(v: Any) -> str:
    return str(v or "").strip()


def render_progress(brief: Dict[str, Any]) -> str:
    """固定五段：当前进展 / 已完成 / 未完成 / 下一步 / 关键阻塞。"""
    if not brief.get("ok"):
        return ("当前会话还没有可汇报的数据（未开始跑或事件未落盘）。\n"
                "可以先把目标发我，或说「继续」让我接着跑。")
    done = []
    if brief.get("runs"):
        done.append(f"已执行 {brief['runs']} 次任务，最新在第 {brief['round']} 轮")
    if brief.get("tools_total"):
        done.append(f"工具调用 {brief['tools_total']} 次"
                    + (f"（失败 {brief['tools_failed']}）" if brief.get("tools_failed") else ""))
    if brief.get("confirm_total"):
        done.append(f"确证 {brief['confirm_total']} 次，命中 {brief['confirm_hit']}")
    if brief.get("artifacts"):
        done.append("已拿到目标物：" + "、".join(brief["artifacts"]))
    if brief.get("report", {}).get("has"):
        done.append(f"报告已生成（{brief['report']['chars']} 字）")
    if brief.get("last_summary"):
        done.append("最近一轮：" + brief["last_summary"])

    todo = list(brief.get("pending") or [])
    nxt = brief.get("next") or ""
    blockers = brief.get("blockers") or []

    def bullets(items, empty):
        return "\n".join("  - " + str(x) for x in items[:5]) if items else f"  - {empty}"

    return "\n".join([
        f"【当前进展】{brief.get('status', '?')}"
        + (f" · 目标 {brief['target']}" if brief.get("target") else ""),
        "【已完成】\n" + bullets(done, "暂无已完成的动作"),
        "【未完成】\n" + bullets(todo, "最近一轮没有待执行任务"),
        "【下一步】\n" + (f"  - {nxt}" if nxt else "  - 按未完成项继续（说「继续」即可）"),
        "【关键阻塞】\n" + bullets(blockers, "当前没有阻塞"),
        "（数据来源：会话事件流 + 会话状态 + 事实层 + 报告；不是模型推测）",
    ])


def report_bundle(session_id: str, goal: str) -> Dict[str, Any]:
    """取上次报告，并判断这句话是否还带具体问题。

    返回 `{"ok","asked","report_chars","report","prompt","missing_msg"}`。
    - `report` 是完整报告；`prompt` 仅在 asked 时非空，调用方拿去问 LLM。
    - 纯数据函数：不碰 WebSocket、不调 LLM，方便测试。
    """
    from . import session_state

    report = session_state.load_report(session_id)
    snap = session_state.load(session_id) or {}
    if not report:
        # 默认跑完只出小结、不落报告；用户点名要报告时按会话快照现场生成。
        try:
            report = session_state.build_report(session_id) or ""
        except Exception:  # noqa: BLE001
            report = ""
    if not report:
        digest = str(snap.get("report_digest") or "").strip()
        if digest:
            report = digest
    if not report:
        return {"ok": False, "asked": False, "report_chars": 0, "report": "", "prompt": "",
                "missing_msg": ("这个会话还没有生成过报告。先让我跑一轮测试（发一个目标给我），"
                                "结束后我会把报告直接推到界面上。")}

    _ask = str(goal or "")
    for _w in _REPORT_WORDS:
        _ask = _ask.replace(_w, "")
    for _w in _REPORT_FILLERS:
        _ask = _ask.replace(_w, "")
    _ask = re.sub(_REPORT_ASK_STRIP, "", _ask)
    has_mark = any(m in str(goal or "") for m in _REPORT_QUESTION_MARKS)
    asked = len(_ask) >= 6 or (has_mark and len(_ask) >= 2)
    prompt = ""
    if asked:
        prompt = (
            "下面是当前会话上一次运行的完整报告。用户就这份报告提了一个问题。\n"
            "硬性要求：只依据报告内容回答，报告里没有的写「报告里没有记录」；"
            "先给结论，再列 2–4 条依据；控制在 10 行以内，不要整篇复述。\n\n"
            f"报告:\n{report[:8000]}\n\n"
            f"用户问题: {goal}\n\n回答:")
    return {"ok": True, "asked": asked, "report_chars": len(report),
            "report": report, "prompt": prompt, "missing_msg": ""}


def compose_report_summary(bundle: Dict[str, Any], answer: str = "") -> str:
    """把"报告 + 可选的问题回答"拼成发给界面的文本。"""
    report = str(bundle.get("report") or "")
    ans = str(answer or "").strip()
    if ans:
        return f"{ans}\n\n———\n（下面是完整报告，共 {len(report)} 字）\n\n{report[:12000]}"
    return f"这是上一次运行的报告（{len(report)} 字）：\n\n{report[:12000]}"


