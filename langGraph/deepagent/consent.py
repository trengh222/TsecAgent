# -*- coding: utf-8 -*-
"""敏感动作确认闸门（consent gate）。

背景
----
2026-12-01 的真实目标运行（sess_04hio9fn）里，planner 在 round 1 直接注入
``cred_spray(mode=large, max_attempts=900)``，Caido 上出现成片登录请求，
而用户从头到尾没被问过一句。用户要求：敏感操作（弱口令/字典爆破、
写 webshell、大批量请求）在执行前必须"告知或询问是否允许"。

设计
----
* **按类别确认一次**：``brute``（弱口令/字典）、``shell``（webshell 写入/命令执行）、
  ``fuzz``（一次数百条 payload 的批量请求）。同一会话内同一类别只问一次，
  允许后不再反复打扰；用户答"只试默认口令/限 50 次"时按更小的上限执行。
* **先问后做**：planner 排完任务后过一遍闸门，命中未获批的敏感任务就把它
  从本轮摘掉、生成一条 ``kind="consent"`` 的提问，并让本轮就此收尾
  （``state.should_continue = False``），用户回答后自动续跑——
  这样不会出现"边问边爆破"。
* **状态存放**：``planner.consents``（本任务内）与 chat_server 的
  ``_SESSION_CONSENTS``（跨续跑，按 session 存储）；planner 每次规划前
  用 :func:`sync` 合并两边，回答到达时 :func:`note_answer` 落库。
* **可审计**：每次放行都写 ``chain_notes``，日志里有 ``consent_required`` /
  ``consent_granted`` / ``consent_denied``，报告与后续轮次都能看到"谁批的、批了多少"。

安全边界
--------
闸门只决定"要不要先问"，不做任何授权判断——目标白名单已按用户要求整块删除
（见 2026-11-29「直接删」）。因此这里的默认动作是**问**，而不是沉默执行。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

import structlog

logger = structlog.get_logger(__name__)

# ── 类别定义 ────────────────────────────────────────────────────────────
CLASS_LABELS: Dict[str, str] = {
    "brute": "弱口令/字典爆破",
    "shell": "webshell 写入与命令执行",
    "fuzz": "大批量请求（一次数百条 payload）",
}

#: 每类默认上限（获批后仍会用这个值夹一次，避免模型自己写 5000）
DEFAULT_CAPS: Dict[str, int] = {"brute": 900, "shell": 1, "fuzz": 300}

#: fuzz 类：payload 数超过这个门槛才需要确认
_FUZZ_THRESHOLD = 200

_APPROVE_WORDS = ("允许", "同意", "批准", "可以", "继续", "授权", "放行", "ok", "okay", "yes", "行")
_DENY_WORDS = ("不允许", "不同意", "禁止", "拒绝", "不要", "跳过", "取消", "否", "no")
_LIMIT_WORDS = ("只试", "默认口令", "少量", "限制", "限", "前", "小字典")


def _tool_of(task: Dict[str, Any]) -> str:
    return str((task or {}).get("tool") or "")


def _args_of(task: Dict[str, Any]) -> Dict[str, Any]:
    a = (task or {}).get("arguments")
    if isinstance(a, dict):
        return a
    # 也允许直接传"参数平铺"的任务描述（写问题文案、单测里手搓 items 时更省事）
    t = task or {}
    if any(k in t for k in ("url", "cmd", "payloads")):
        return {k: t.get(k) for k in ("url", "cmd", "payloads", "mode",
                                      "max_attempts", "param", "value") if k in t}
    return {}


def _payload_count(task: Dict[str, Any]) -> int:
    p = _args_of(task).get("payloads")
    if isinstance(p, (list, tuple)):
        return len(p)
    if isinstance(p, str):
        return len([x for x in re.split(r"[\r\n]+", p) if x.strip()])
    return 0


def classify_task(task: Dict[str, Any]) -> str:
    """任务 → 敏感类别（'' 表示不需要确认）。"""
    tool = _tool_of(task).lower()
    if tool == "cred_spray":
        return "brute"
    if tool == "webshell_exec":
        return "shell"
    if tool == "http_fuzz" and _payload_count(task) >= _FUZZ_THRESHOLD:
        return "fuzz"
    return ""


def _store(planner: Any) -> Dict[str, dict]:
    cur = getattr(planner, "consents", None)
    if not isinstance(cur, dict):
        cur = {}
        try:
            planner.consents = cur
        except Exception:  # noqa: BLE001
            return {}
    return cur


def _merge(planner: Any, incoming: Optional[Dict[str, dict]]) -> None:
    """把外部（chat_server 会话级）的批准合并进 planner，已有记录优先。"""
    if not isinstance(incoming, dict) or not incoming:
        return
    cur = _store(planner)
    for k, v in incoming.items():
        if isinstance(v, dict) and k not in cur:
            cur[k] = dict(v)


def approval(planner: Any, klass: str) -> Optional[dict]:
    """该类别的有效批准（approved/limited）；denied 返回 None。"""
    item = _store(planner).get(klass)
    if isinstance(item, dict) and str(item.get("status") or "") in ("approved", "limited"):
        return item
    return None


def _cap_of(approval_item: Optional[dict], klass: str) -> int:
    base = int(DEFAULT_CAPS.get(klass, 100) or 100)
    if isinstance(approval_item, dict):
        try:
            cap = int(approval_item.get("cap") or 0)
        except Exception:  # noqa: BLE001
            cap = 0
        if cap > 0:
            base = min(base, cap)
    return base


def parse_answer(answer: str, klass: str) -> Tuple[str, int, str]:
    """回答文本 → (status, cap, note)。语义不清时按"拒绝"处理（默认不问就不做）。"""
    text = str(answer or "").strip().lower()
    label = CLASS_LABELS.get(klass, klass)
    if not text:
        return "denied", 0, f"空回答，按不允许处理（{label}未执行）"
    # "按服务端上限执行"是完整的允许，不是"限得更少"；先把这类短语摘掉再判限量，
    # 否则用户点我们给的"允许，按服务端上限执行"会被记成 limited（2026-12-01 实测）。
    _soft = text
    for _p in ("服务端上限", "按上限", "默认上限", "服务端默认上限"):
        _soft = _soft.replace(_p, "")
    limit = any(w in _soft for w in _LIMIT_WORDS)
    approves = any(w in text for w in _APPROVE_WORDS)
    # "允许；不要越界"这类回答是"同意+边界说明"，不是拒绝（2026-12-10 flow-n23641g
    # 实测：用户回答"允许；授权范围内按你的判断执行，不要越界"被判 denied）
    _deny_text = text
    for _p in ("不要越界", "不要越权", "不要破坏", "不要影响", "别越界", "别乱来"):
        _deny_text = _deny_text.replace(_p, "")
    denies = any(w in _deny_text for w in _DENY_WORDS)
    cap = _cap_of(None, klass)
    m = re.search(r"(\d{1,4})\s*(?:次|组|个)", text)
    if m:
        try:
            cap = max(1, min(int(m.group(1)), cap))
        except Exception:  # noqa: BLE001
            pass
    if denies and not limit:
        return "denied", 0, f"用户不允许{label}"
    if limit:
        # "只试产品默认口令""最多 50 组"这类回答本身就是"同意但限量"，
        # 不需要再出现"允许"字样（否则用户选了我们给的选项却被判成拒绝）。
        if "默认口令" in text:
            return "limited", 8, f"用户只允许{label}中的产品默认口令（≤8 组）"
        return "limited", cap, f"用户限制{label}上限为 {cap} 次"
    if approves:
        return "approved", cap, f"用户允许{label}（上限 {cap} 次）"
    return "denied", 0, f"回答未明确允许，按不允许处理（{label}未执行）"


def _next_qid(planner: Any) -> str:
    nums = []
    for q in (getattr(planner, "user_questions", None) or []):
        if isinstance(q, dict):
            m = re.fullmatch(r"Q(\d+)", str(q.get("id") or ""))
            if m:
                nums.append(int(m.group(1)))
    return f"Q{(max(nums) + 1) if nums else 1}"


def _target_of(state: Any) -> str:
    try:
        from .graph_support import _goal_target_url  # 延迟导入避免循环
        return _goal_target_url(getattr(state, "current_goal", "") or "") or "本次目标"
    except Exception:  # noqa: BLE001
        return "本次目标"


def build_question(klass: str, items: List[Dict[str, Any]], target: str) -> Dict[str, Any]:
    """生成一条确认问题（question/options/reason/next_step）。"""
    label = CLASS_LABELS.get(klass, klass)
    cap = _cap_of(None, klass)
    if klass == "brute":
        urls = []
        attempts = 0
        modes = set()
        for t in items:
            a = _args_of(t)
            u = str(a.get("url") or "")
            if u and u not in urls:
                urls.append(u)
            try:
                attempts += int(a.get("max_attempts") or 0)
            except Exception:  # noqa: BLE001
                pass
            modes.add(str(a.get("mode") or "small"))
        q = (f"准备对 {target} 的 {len(urls)} 个登录口执行{label}："
             f"模式 {'/'.join(sorted(modes)) or 'small'}，最多 {attempts or cap} 次尝试"
             + (f"（首个目标 {urls[0][:90]}）" if urls else "")
             + "。这会向目标发送成片登录请求，是否允许？")
        options = [
            f"允许（最多 {attempts or cap} 次，遇锁定/验证码即停）",
            "只试产品默认口令（≤8 组）",
            "不允许，跳过弱口令",
        ]
        reason = "弱口令爆破会产生大量失败登录，可能触发锁定告警、影响业务，属于敏感动作"
        next_step = ("允许后按该模式执行一次，命中即用该 session 进后台并立即停止；"
                     "只试默认口令时用 product 档；不允许则改走信息泄露/越权等非爆破路径")
    elif klass == "shell":
        cmds = [str(_args_of(t).get("cmd") or "id")[:40] for t in items][:3]
        q = (f"准备在 {target} 上执行 webshell 写入/命令执行（命令示例：{', '.join(cmds) or 'id'}）。"
             "这会在目标上留下文件并执行系统命令，是否允许？")
        options = ["允许执行（只读命令）", "不允许，跳过 webshell"]
        reason = "写文件 + 执行系统命令是入侵性最强的一步，可能留下痕迹或影响目标稳定性"
        next_step = "允许后仅执行 id/uname 等只读命令取证；不允许则只用 http_request 读文件验证"
    else:
        n = max([_payload_count(t) for t in items] or [0])
        q = (f"准备向 {target} 发送一次批量 fuzz（单次 {n} 条 payload）。"
             "这会短时间产生大量请求，是否允许？")
        options = [f"允许（最多 {cap} 条）", "不允许，改用少量定向探测"]
        reason = "批量 fuzz 请求量接近扫描器，可能触发 WAF/限流并影响业务"
        next_step = "允许后按上限截断 payload 逐条发送；不允许则用 probe_param 做定向变体"
    return {
        "question": q,
        "options": options,
        "reason": reason,
        "next_step": next_step,
        "kind": "consent",
        "consent_class": klass,
    }


def ensure_question(state: Any, klass: str, items: List[Dict[str, Any]]) -> Optional[str]:
    """为某类别建一条待答确认；已有 pending 同类则返回 None。"""
    planner = state.planner
    for q in (getattr(planner, "user_questions", None) or []):
        if (isinstance(q, dict) and str(q.get("kind")) == "consent"
                and str(q.get("consent_class")) == klass
                and str(q.get("status") or "pending") == "pending"):
            return None
    plan = build_question(klass, items, _target_of(state))
    # 同一件事不要换个 run 再问一遍：续跑目标里带着"问过的文本"，
    # 这里按语义相似度挡（2026-12-02 实测用户被同一条确认反复弹）。
    try:
        from . import answer_facts as _af

        _asked = list(getattr(planner, "asked_texts", None) or []) + \
            [str(q.get("question") or "") for q in (getattr(planner, "user_questions", None) or [])
             if isinstance(q, dict)]
        if _af.is_repeat(plan["question"], _asked):
            logger.info("consent_question_deduped", klass=klass)
            return None
    except Exception:  # noqa: BLE001
        pass
    qid = _next_qid(planner)
    qd = {
        "id": qid,
        "question": plan["question"],
        "options": plan["options"],
        "reason": plan["reason"],
        "next_step": plan["next_step"],
        "kind": "consent",
        "consent_class": klass,
        "round": int(getattr(state, "execution_round", 0)) + 1,
        "status": "pending",
        "cases": [],
    }
    qs = [q for q in (getattr(planner, "user_questions", None) or []) if isinstance(q, dict)]
    qs.append(qd)
    planner.user_questions = qs[-24:]
    try:
        from .graph_support import _register_blocker
        _register_blocker(planner, qid,
                          desc=f"敏感操作确认：{CLASS_LABELS.get(klass, klass)}",
                          round_no=int(getattr(state, "execution_round", 0)) + 1)
    except Exception as _e:  # noqa: BLE001
        logger.warning("consent_blocker_failed", error=str(_e)[:120])
    logger.info("consent_question_created", qid=qid, klass=klass,
                count=len(items), cap=DEFAULT_CAPS.get(klass))
    return qid


def sync(state: Any, agent: Any = None) -> Dict[str, dict]:
    """合并会话级批准 + 结算已回答的确认问题，返回当前批准表。"""
    planner = state.planner
    _merge(planner, getattr(agent, "consents", None))
    # 回答已经到达但还没结算的（运行中通过 steering 回答的场景）
    for q in (getattr(planner, "user_questions", None) or []):
        if not isinstance(q, dict):
            continue
        if str(q.get("kind")) != "consent" or str(q.get("status")) != "answered":
            continue
        if q.get("consent_applied"):
            continue
        klass = str(q.get("consent_class") or "")
        if not klass:
            continue
        status, cap, note = parse_answer(str(q.get("answer") or ""), klass)
        _store(planner)[klass] = {
            "status": status, "cap": cap, "note": note,
            "qid": q.get("id"), "round": q.get("round"),
        }
        q["consent_applied"] = True
        log = logger.info if status != "denied" else logger.warning
        log("consent_resolved", klass=klass, status=status, cap=cap,
            qid=q.get("id"), note=note[:80])
    return _store(planner)


def filter_tasks(state: Any,
                 tasks: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, List[Dict[str, Any]]]]:
    """把未获批的敏感任务摘出来；返回 (可执行任务, {类别: 被摘任务})。"""
    planner = state.planner
    allowed: List[Dict[str, Any]] = []
    need: Dict[str, List[Dict[str, Any]]] = {}
    for t in (tasks or []):
        if not isinstance(t, dict):
            continue
        klass = classify_task(t)
        if not klass:
            allowed.append(t)
            continue
        appr = approval(planner, klass)
        if appr is None:
            need.setdefault(klass, []).append(t)
            continue
        allowed.append(apply_cap(t, klass, appr))
    return allowed, need


def apply_cap(task: Dict[str, Any], klass: str, appr: Optional[dict]) -> Dict[str, Any]:
    """按批准上限夹一次参数，避免"允许 50 次"却跑 900 次。"""
    t = dict(task)
    args = dict(_args_of(t))
    cap = _cap_of(appr, klass)
    if klass == "brute":
        try:
            cur = int(args.get("max_attempts") or 0)
        except Exception:  # noqa: BLE001
            cur = 0
        args["max_attempts"] = min([x for x in (cur, cap) if x > 0] or [cap])
        if isinstance(appr, dict) and appr.get("limited_default_only"):
            args["mode"] = "product"
    elif klass == "fuzz":
        p = args.get("payloads")
        if isinstance(p, (list, tuple)) and len(p) > cap:
            args["payloads"] = list(p)[:cap]
        elif isinstance(p, str):
            lines = [x for x in re.split(r"[\r\n]+", p) if x.strip()]
            if len(lines) > cap:
                args["payloads"] = "\n".join(lines[:cap])
    t["arguments"] = args
    return t


def note_answer(answer: str, klass: str) -> Dict[str, Any]:
    """把一次回答转成会话级批准记录（chat_server 用）。"""
    status, cap, note = parse_answer(answer, klass)
    return {"status": status, "cap": cap, "note": note,
            "limited_default_only": status == "limited" and "默认口令" in note}


def grants_summary(planner: Any) -> str:
    """给提示词/报告用的一行摘要。"""
    items = _store(planner)
    if not items:
        return ""
    parts = []
    for klass, v in items.items():
        if not isinstance(v, dict):
            continue
        label = CLASS_LABELS.get(klass, klass)
        st = str(v.get("status") or "")
        if st == "denied":
            parts.append(f"{label}=未允许")
        else:
            parts.append(f"{label}={st}（上限 {v.get('cap')}）")
    return "；".join(parts)
