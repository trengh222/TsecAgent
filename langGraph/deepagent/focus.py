"""本轮焦点（focus）：把"该走哪条链的哪一步"从提示词搬进代码。

问题背景（2026-11-29 评测基线）：同一套代码对同一靶场，一次读到 flag、一次卡在
明文 ``theme`` 参数上；planner 每轮自由挑方向，没有任何机制保证"链没走完就继续走"。
更糟的是停滞收敛只看全局计数器，凭据已经命中、后台首页已经抓回来时照样
``rounds_converged → no_finding``。

本模块的职责很窄：
1. 从 ``planner.chains`` 里挑一条**活动链**（已满足前提的优先、进度高的优先、
   本轮还没试过的节点优先）；
2. 算出它的**下一个必做节点**与建议工具，渲染成一段 T0 提示（``focus_view``）；
3. 给 executor 一个**任务闸门**（``focus_gate``）：与焦点无关的探路任务只放行
   有限的几个，其余延后；
4. 给收敛判定一个**暂停信号**（``focus_pending``）：焦点节点还没试过时不允许
   判定"停滞收敛"。

纯函数、不写状态；状态由调用方（planner/executor）落到
``PlannerContext.focus`` / ``PlannerContext.focus_tried``。
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

# 链上节点 kind → 建议工具（顺序即优先级）
_KIND_TOOLS: Dict[str, Sequence[str]] = {
    "credential": ("cred_spray",),
    "session": ("http_request", "cred_spray"),
    "surface": ("http_surface", "http_request", "known_chain"),
    "entry": ("http_request", "known_chain", "http_fuzz"),
    "prereq": ("cred_spray", "http_request"),
    "file_read": ("http_request", "probe_param", "http_fuzz", "webshell_exec", "execute_python"),
    "file_write": ("http_request", "probe_param", "webshell_exec", "execute_python"),
    "upload": ("http_request", "webshell_exec"),
    "rce": ("webshell_exec", "http_request", "execute_python"),
    "db": ("http_request", "http_fuzz", "probe_param", "execute_python"),
    "ssrf": ("http_request", "http_fuzz"),
    "sink": ("http_request", "http_fuzz"),
    "verify": ("http_request",),
    "admin": ("http_request", "cred_spray"),
    "interact": ("http_request",),
    "other": ("http_request", "http_fuzz"),
}

# 与"会话/凭据"相关的中文词：用于判断 chain.blocked_at 是否已被现场证据解决
_SESSION_WORDS = ("会话", "session", "cookie", "登录", "后台", "认证", "鉴权", "admin")
_CRED_WORDS = ("凭据", "口令", "账号", "账密", "密码", "弱口令", "admin")

# 焦点节点文本里提取线索词时要丢掉的通用词
_STOPWORDS = {
    "http", "https", "www", "com", "php", "html", "index", "admin", "get", "post",
    "the", "and", "for", "with", "登录", "后台", "入口", "页面", "接口", "参数",
}

# 与焦点无关也可以放行的"侦察/验证"类工具：它们本身不会把方向带偏
_ALWAYS_OK_TOOLS = {"http_surface", "known_chain", "framework_probe", "filter_profile"}

# 通用工具：每轮都在用，不能"按工具名"算命中焦点，必须文本命中线索词
_GENERIC_TOOLS = {"http_request", "http_fuzz", "execute_python", "execute_py",
                  "execute_shell", "execute_terminal", "python"}

# 每轮最多放行几个非焦点任务（探路额度）
OFF_FOCUS_BUDGET = 2


def _state_of(step: Dict[str, Any]) -> str:
    return str(step.get("state") or "unknown").strip().lower()


def _mentions(text: str, words: Iterable[str]) -> bool:
    low = str(text or "").lower()
    return any(w.lower() in low for w in words)


def _keywords(text: str, limit: int = 6) -> List[str]:
    """从节点描述里抽可匹配的线索词（URL 片段、参数名、动作名）。"""
    raw = str(text or "")
    parts = re.findall(r"[A-Za-z_][A-Za-z0-9_.\-]{2,}|[\u4e00-\u9fa5]{2,}", raw)
    out: List[str] = []
    for part in parts:
        token = part.strip("._-").lower()
        if len(token) < 3 or token in _STOPWORDS:
            continue
        if token not in out:
            out.append(token)
        if len(out) >= limit:
            break
    return out


def _progress(chain: Dict[str, Any]) -> float:
    steps = [s for s in (chain.get("steps") or []) if isinstance(s, dict)]
    if not steps:
        return 0.0
    have = sum(1 for s in steps if _state_of(s) == "have")
    return have / len(steps)


def _blocked_satisfied(chain: Dict[str, Any], planner: Any) -> bool:
    """chain.blocked_at 描述的前提，现场是否已经有证据满足了。

    只做保守判断：会话/凭据两类。其它（参数名、特定文件）交给模型验证，
    这里不假装已经满足。
    """
    blocked = str(chain.get("blocked_at") or "")
    if not blocked:
        return False
    has_session = bool(str(getattr(planner, "auth_session", "") or ""))
    creds = [c for c in (getattr(planner, "credentials", None) or []) if isinstance(c, dict)]
    if has_session and _mentions(blocked, _SESSION_WORDS):
        return True
    if creds and (_mentions(blocked, _CRED_WORDS) or _mentions(blocked, _SESSION_WORDS)):
        return True
    return False


def chain_budget() -> int:
    """单条链最多占用多少轮焦点（链级预算）。0 或负数表示不限制。"""
    try:
        return max(0, int(os.environ.get("CHAIN_ROUND_BUDGET", "3")))
    except Exception:  # noqa: BLE001
        return 3


def stuck_rounds() -> int:
    """同一链同一卡点连续多少轮没推进就算"卡死"，允许强制换链。"""
    try:
        return max(1, int(os.environ.get("FOCUS_STUCK_ROUNDS", "2")))
    except Exception:  # noqa: BLE001
        return 2


def _stuck_count(planner: Any, cid: str, blocked_at: str) -> int:
    """从 focus_history 数出"同一链 + 同一卡点"连续出现了几轮。"""
    hist = [str(x) for x in (getattr(planner, "focus_history", None) or [])]
    token = f"{cid}|{blocked_at}"
    n = 0
    for item in reversed(hist):
        if item == token:
            n += 1
        else:
            break
    return n


def focus_of(planner: Any, round_no: int = 0) -> Dict[str, Any]:
    """挑出本轮焦点链与下一个必做节点；没有可用链时返回 ``{}``。"""
    chains = [c for c in (getattr(planner, "chains", None) or []) if isinstance(c, dict)]
    tried = {str(x) for x in (getattr(planner, "focus_tried", None) or [])}
    spent_map = getattr(planner, "chain_rounds", None)
    spent_map = spent_map if isinstance(spent_map, dict) else {}
    budget = chain_budget()
    best: Optional[Dict[str, Any]] = None
    for chain in chains:
        steps = [s for s in (chain.get("steps") or []) if isinstance(s, dict)]
        missing = [s for s in steps if _state_of(s) != "have"]
        if not steps or not missing:
            continue                       # 全 have 或空链：不需要焦点
        nxt = missing[0]
        node = str(nxt.get("node") or "")
        key = f"{chain.get('id') or chain.get('name') or 'chain'}::{node}"
        kind = str(nxt.get("kind") or "other").strip().lower()
        progress = _progress(chain)
        satisfied = _blocked_satisfied(chain, planner)
        _cid = str(chain.get("id") or "")
        spent = int(spent_map.get(_cid) or 0)
        score = progress
        if satisfied:
            score += 0.5                   # 前提已满足 → 立刻推进
        if key in tried:
            score -= 0.35                  # 这个节点已经试过 → 降权
        if not node:
            score -= 0.3
        # 链级预算：这条链已经吃掉 N 轮焦点还没推进完 → 让位给别的链。
        # 只降权不硬禁：如果它是唯一的链，仍然得继续推它。
        over_budget = bool(budget and spent >= budget and not satisfied)
        if over_budget:
            score -= 0.6
        # 卡点连续不动 → 这条链已经"打不动"：降权到任何其它链之下，
        # 并标记 exhausted（不再阻塞收敛）。2026-12-03 线上实测：blocked_at=后台会话
        # 连挂 5 轮，链预算早超了还在打同一条，focus_pending 又把收敛压住。
        _stuck = _stuck_count(planner, _cid, str(chain.get("blocked_at") or ""))
        exhausted = bool(over_budget and _stuck >= stuck_rounds())
        if exhausted:
            score -= 1.2
        item = {
            "chain_id": _cid,
            "chain_name": str(chain.get("name") or ""),
            "blocked_at": str(chain.get("blocked_at") or ""),
            "blocked_satisfied": satisfied,
            "next_node": node,
            "next_kind": kind,
            "next_key": key,
            "tried_already": key in tried,
            "progress": round(progress, 3),
            "score": round(score, 3),
            "rounds_spent": spent,
            "round_budget": budget,
            "over_budget": over_budget,
            "stuck_rounds": _stuck,
            "exhausted": exhausted,
            "suggested_tools": list(_KIND_TOOLS.get(kind, _KIND_TOOLS["other"])),
            "keywords": _keywords(node),
            "chain_next": str(chain.get("next") or ""),
        }
        # 未打死的链优先于已打死的链（分数只在同类里比较）
        if best is None:
            best = item
        elif best.get("exhausted") and not exhausted:
            best = item
        elif bool(best.get("exhausted")) == bool(exhausted) and item["score"] > best["score"]:
            best = item
    if not best:
        return {}
    best["round"] = int(round_no or 0)
    if best.get("exhausted"):
        best["reason"] = (f"该链已用 {best['rounds_spent']}/{best['round_budget']} 轮、"
                          f"同一卡点连续 {best['stuck_rounds']} 轮没推进：本轮必须换链"
                          "（改打会员越权 / 其它接口参数 / 别的链），不要再打同一条")
    elif best["over_budget"]:
        best["reason"] = (f"该链已用 {best['rounds_spent']}/{best['round_budget']} 轮仍未推进，"
                          "优先换其它链；若只有这一条，先换参数/方法再打")
    else:
        best["reason"] = (
            "前提已满足，直接推进" if best["blocked_satisfied"]
            else ("该节点已试过，换参数编码/方法再打" if best["tried_already"]
                  else "当前进度最高的链")
        )
    return best


def focus_view(focus: Dict[str, Any]) -> str:
    """把焦点渲染成一段提示词（T0 档，永不裁剪）。"""
    if not focus:
        return ""
    lines = [
        "━━━ 本轮焦点（服务端从利用链推导，必须优先推进）━━━",
        f"活动链: {focus.get('chain_id') or '-'} {focus.get('chain_name') or ''}".rstrip(),
        f"链进度: {focus.get('progress')}（{focus.get('reason')}）",
    ]
    if focus.get("blocked_at"):
        state = "已满足" if focus.get("blocked_satisfied") else "尚未满足"
        lines.append(f"原卡点: {focus['blocked_at']}（{state}）")
    lines.append(f"下一个必做节点: {focus.get('next_node') or '-'}（kind={focus.get('next_kind')}）")
    if focus.get("round_budget"):
        lines.append(
            f"链级预算: 已用 {focus.get('rounds_spent')}/{focus.get('round_budget')} 轮"
            + ("（已超预算，本轮应换链或换打法）" if focus.get("over_budget") else ""))
    if focus.get("exhausted"):
        lines.append(
            f"⚠ 该链已卡死: 同一卡点连续 {focus.get('stuck_rounds')} 轮没有推进，"
            "本轮**不要再打这条链的同一节点**——改打会员越权、其它接口参数、或别的链；"
            "如果确认没有别的路可走，直接给出结论。")
    if focus.get("chain_next"):
        lines.append(f"链上记录的建议动作: {focus['chain_next']}")
    lines.append(f"建议工具: {' / '.join(focus.get('suggested_tools') or [])}")
    if focus.get("keywords"):
        lines.append(f"线索词: {', '.join(focus['keywords'])}")
    lines.append(
        "规则: 本轮先把这个节点的证据打出来（拿不到就换参数编码/请求方法/路径变体，"
        f"不要换方向）；其它方向最多再做 {OFF_FOCUS_BUDGET} 个探路任务。"
    )
    return "\n".join(lines) + "\n"


def focus_matches_task(task: Dict[str, Any], focus: Dict[str, Any]) -> bool:
    """任务是否指向焦点节点（工具命中建议列表，或文本含线索词）。

    通用工具（http_request/http_fuzz/execute_python…）不能只看工具名——它们每轮
    都在用，只看工具名等于不设闸。这类工具必须文本命中线索词才算"指向焦点"；
    只有 cred_spray/webshell_exec 这种"用途很窄"的工具可以直接按工具名放行。
    """
    if not focus:
        return False
    import json as _json

    tool = str(task.get("tool") or "")
    blob = f"{task.get('description') or ''} {_json.dumps(task.get('arguments') or {}, ensure_ascii=False)}".lower()
    if any(str(k).lower() in blob for k in (focus.get("keywords") or [])):
        return True
    # 参数猎取/编码变换类任务本身就是"把当前接口打穿"的推进动作，直接算焦点：
    # 2026-11-29 实测里焦点节点名是"确认蝉知路由族"这种抽象短语，而任务描述是
    # "参数猎取：theme=<base64>/flag"，关键词永远对不上 → 全被 defer。
    if any(h in blob for h in _PARAM_HUNT_HINTS):
        return True
    if tool in _GENERIC_TOOLS:
        return False
    return tool in (focus.get("suggested_tools") or [])


_VAGUE_KINDS = ("other", "verify", "interact")
_PARAM_HUNT_HINTS = ("参数猎取", "编码变换", "穿越", "编码矩阵", "读文件", "读取文件")


def focus_gate(task: Dict[str, Any], focus: Dict[str, Any], *, off_used: int = 0,
               budget: int = OFF_FOCUS_BUDGET) -> Dict[str, Any]:
    """任务闸门：``{action: run|defer, status, reason}``。

    - 没有焦点 → 全部放行（没有链可依时不制造人为限制）；
    - 工具是侦察类（surface/known_chain/framework_probe）→ 放行，标记 recon；
    - 命中焦点建议工具或线索词 → 放行，标记 on_focus；
    - 其余：本轮还没用完探路额度就降级放行，否则延后（defer）。
    """
    if not focus:
        return {"action": "run", "status": "no_focus", "reason": ""}
    tool = str(task.get("tool") or "")
    # 焦点节点是"后台会话/会话确认"这类抽象关卡时，闸门没有可判定的目标，直接放行：
    # 2026-11-29 实测，这种焦点把"读 flag 的变体测试"全 defer 了，反而挡住推进。
    if str(focus.get("next_kind") or "other") in _VAGUE_KINDS:
        return {"action": "run", "status": "vague_focus", "reason": ""}
    if tool in _ALWAYS_OK_TOOLS:
        return {"action": "run", "status": "recon", "reason": ""}
    if focus_matches_task(task, focus):
        return {"action": "run", "status": "on_focus", "reason": ""}
    if off_used < budget:
        return {"action": "run", "status": "probe",
                "reason": f"非焦点任务，使用探路额度 {off_used + 1}/{budget}"}
    return {
        "action": "defer",
        "status": "off_focus",
        "reason": (f"与当前焦点链无关且探路额度已用完（{budget} 个/轮）；"
                   f"先把「{focus.get('next_node')}」的证据打出来再开新方向"),
    }


def focus_pending(planner: Any) -> bool:
    """焦点节点还没试过 → 收敛判定必须暂停（返回 True）。

    以 ``focus_tried`` 为准动态判断：focus 字典是上一轮算出来的，执行器每跑一个
    命中焦点的任务就会把 next_key 记进去，这里不能只看 focus["tried_already"]。
    """
    focus = getattr(planner, "focus", None) or {}
    if not isinstance(focus, dict) or not focus.get("next_node"):
        return False
    # 卡死的链不该继续阻止收敛（否则会一路空转到轮数耗尽）
    if focus.get("exhausted"):
        return False
    key = str(focus.get("next_key") or "")
    if not key:
        return False
    tried = {str(x) for x in (getattr(planner, "focus_tried", None) or [])}
    return key not in tried


def focus_brief(focus: Dict[str, Any]) -> Dict[str, Any]:
    """日志/状态用的精简版本。"""
    if not focus:
        return {}
    return {k: focus.get(k) for k in
            ("chain_id", "chain_name", "next_node", "next_kind", "progress",
             "blocked_at", "blocked_satisfied", "tried_already", "score",
             "rounds_spent", "round_budget", "over_budget", "stuck_rounds", "exhausted")}
