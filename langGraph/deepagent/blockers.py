"""服务端推导卡点：从链节点 + 现场证据判断"缺哪个前提"。

背景（2026-11-29 评测）：卡点原先完全由模型自述（``chain.blocked_at`` 是 LLM
写的一段中文），服务端只校验格式。于是出现两种坏情况：

* 模型不写 blocked_at，但链确实卡在"没有会话"上 → 流程跑空、最后报
  ``rounds_exhausted``，用户看不到任何卡点；
* 模型写一句"卡在后台会话"，却没有对应证据 → 提问内容空泛。

本模块只做一件事：**用现场证据（焦点节点 kind、credentials、auth_session、
surface 里的真实路由）推导出"该问什么"**，再交给既有的提问/卡点登记逻辑落库。

触发条件刻意保守：
* 只在第 2 轮之后（前两轮由确定性 cred_spray/测绘负责，别抢跑）；
* 已有凭据 / 已有待回答问题 / 已有 2 个 open blocker → 不问；
* 焦点节点的 kind 本身表达"需要身份"（credential/session/prereq/admin）或
  "需要精确参数"（file_read/upload/db…且 surface 已有带参数的真实入口）。
"""
from __future__ import annotations

from typing import Any, Dict, List

# 需要"身份前提"的节点 kind
_IDENTITY_KINDS = ("credential", "session", "prereq", "admin")
# 需要"精确请求/参数"的节点 kind
_PARAM_KINDS = ("file_read", "file_write", "upload", "db", "sink")

_MAX_DERIVED = 2
_DERIVE_FROM_ROUND = 2


def _focus(planner: Any) -> Dict[str, Any]:
    focus = getattr(planner, "focus", None)
    return focus if isinstance(focus, dict) else {}


def _has_creds(planner: Any) -> bool:
    return any(isinstance(c, dict) and c.get("user")
               for c in (getattr(planner, "credentials", None) or []))


def _has_session(planner: Any) -> bool:
    return bool(str(getattr(planner, "auth_session", "") or ""))


def _pending(planner: Any) -> int:
    return sum(1 for q in (getattr(planner, "user_questions", None) or [])
               if isinstance(q, dict) and str(q.get("status") or "pending") == "pending")


def _open_blockers(planner: Any) -> List[Dict[str, Any]]:
    return [b for b in (getattr(planner, "question_blockers", None) or [])
            if isinstance(b, dict) and str(b.get("status") or "open") == "open"]


def _real_routes(planner: Any) -> List[Dict[str, Any]]:
    surface = getattr(planner, "surface", None)
    routes = (surface or {}).get("routes") if isinstance(surface, dict) else None
    out: List[Dict[str, Any]] = []
    for r in routes or []:
        if not isinstance(r, dict):
            continue
        if str(r.get("existence") or "") != "real":
            continue
        url = str(r.get("url") or "")
        if "?" in url:
            out.append(r)
    return out


def derive(planner: Any, round_no: int = 0) -> List[Dict[str, Any]]:
    """推导当前该问的卡点（最多 ``_MAX_DERIVED`` 条）。"""
    if int(round_no or 0) < _DERIVE_FROM_ROUND:
        return []
    if _has_creds(planner) or _pending(planner) or len(_open_blockers(planner)) >= _MAX_DERIVED:
        return []
    focus = _focus(planner)
    if not focus:
        return []
    kind = str(focus.get("next_kind") or "other").strip().lower()
    node = str(focus.get("next_node") or "")
    chain_id = str(focus.get("chain_id") or "")
    blocked = str(focus.get("blocked_at") or "")
    out: List[Dict[str, Any]] = []

    if kind in _IDENTITY_KINDS and not _has_session(planner):
        out.append({
            "kind": "credential",
            "chain_id": chain_id,
            "node": node,
            "blocked_at": blocked or node,
            "reason": (f"链 {chain_id or '-'} 的下一节点「{node}」需要登录态，"
                       f"但现场既没有凭据（credentials 为空）也没有认证会话（auth_session 为空）；"
                       f"服务端已按顺序试过产品默认口令与字典，仍未拿到。"),
            "next_step": ("拿到回答后立即：http_request 用该凭据登录 → 命中后用同一 session "
                          "回访后台页确认 200 → 再按链的下一节点继续。"),
        })
        return out

    if kind in _PARAM_KINDS:
        routes = _real_routes(planner)
        if routes:
            sample = str(routes[0].get("url") or "")
            out.append({
                "kind": "param",
                "chain_id": chain_id,
                "node": node,
                "blocked_at": blocked or node,
                "reason": (f"链 {chain_id or '-'} 的下一节点「{node}」需要该入口的精确参数，"
                           f"现场只有入口（{sample[:120]}），参数名/取值无法从页面推断；"
                           f"probe_param 的编码矩阵已试过，仍无差异。"),
                "next_step": ("拿到回答后立即：按给出的完整请求发一次，对比软404基线的长度/状态，"
                              "命中则继续沿链推进，否则把这次响应写进证据。"),
            })
    return out


def ensure_questions(state: Any, max_new: int = 1) -> int:
    """把推导出的卡点落成问题 + blocker（返回新增条数）。

    只走 ``graph_support`` 里已有的登记函数，保证与模型自述的卡点共用同一套
    状态（``user_questions`` / ``question_blockers``），回答回来时由
    ``_resolve_blockers`` 统一解锁。
    """
    planner = getattr(state, "planner", None)
    if planner is None:
        return 0
    from . import graph_support as gs

    round_no = int(getattr(state, "execution_round", 0) or 0)
    derived = derive(planner, round_no)
    if not derived:
        return 0
    goal_txt = str(getattr(state, "current_goal", "") or "")
    try:
        target = gs._goal_url_of(state)
    except Exception:                                   # noqa: BLE001
        target = ""
    existing_ids = {str(q.get("id") or "") for q in
                    (getattr(planner, "user_questions", None) or []) if isinstance(q, dict)}
    added = 0
    for item in derived[:max_new]:
        chain_id = str(item.get("chain_id") or "")
        node = str(item.get("node") or "")
        dup = any(str(b.get("chain_id") or "") == chain_id
                  and str(b.get("node") or "") == node
                  for b in _open_blockers(planner))
        if dup:
            continue
        plan = gs._fallback_question_plan(
            item["kind"], str(item.get("blocked_at") or ""),
            str(item.get("next_step") or ""), target, goal_txt,
        )
        n = 1
        while f"Q{n}" in existing_ids:
            n += 1
        qid = f"Q{n}"
        existing_ids.add(qid)
        question = {
            "id": qid,
            "question": plan.get("question") or "",
            "options": list(plan.get("options") or []),
            "reason": plan.get("reason") or item.get("reason") or "",
            "next_step": plan.get("next_step") or item.get("next_step") or "",
            "kind": item["kind"],
            "chain_id": chain_id,
            "case_id": "",
            "round": round_no,
            "status": "pending",
            "source": "derived",
        }
        planner.user_questions = list(getattr(planner, "user_questions", None) or []) + [question]
        try:
            gs._register_blocker(
                planner, qid, chain_id=chain_id, node=node, direction=chain_id,
                desc=str(item.get("reason") or "")[:120], round_no=round_no,
            )
        except Exception:                               # noqa: BLE001
            pass
        added += 1
        try:
            from ..logging_setup import logger           # type: ignore
            logger.info("blocker_derived", qid=qid, kind=item["kind"],
                        chain=chain_id[:40], node=node[:60])
        except Exception:                               # noqa: BLE001
            pass
    return added
