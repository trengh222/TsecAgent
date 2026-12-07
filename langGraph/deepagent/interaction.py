"""同一轮内的暂停/恢复（S5）。

问题：此前"卡点提问"是**结束本次 run**，用户回答后由前端再发起一次 run。
观感上像"换了个会话"，而且新 run 要重新测绘、重新读上下文，授权/凭据还得再带一遍。

做法：reflector 决定"要问用户"时不进 summarizer，而是走 `pause` 节点原地等待；
`chat_server` 收到 answer 时直接把答案交给这个 Future，同一张图继续从 planner 跑。

约束：
- 只有**有待回答问题**才暂停；没有问题的收尾（轮数耗尽/收敛）照旧 summary；
- 每次 run 最多暂停 `INTERACTIVE_MAX_PAUSES` 次（默认 3），防止反复停下；
- 等待超时（默认 30 分钟）→ 回到 summarizer，按 blocked_by_user 收尾，前端会看到
  "已挂起，回答后从卡点继续"的旧语义（此时走的是新 run 路径）。
"""
from __future__ import annotations

import asyncio
import os
import time
from typing import Any, Dict, List, Optional

import structlog

logger = structlog.get_logger(__name__)

_SLOTS: Dict[str, Dict[str, Any]] = {}


def enabled() -> bool:
    return str(os.environ.get("INTERACTIVE_PAUSE", "1")).lower() not in ("0", "false", "no", "off")


def max_pauses() -> int:
    try:
        return max(1, int(os.environ.get("INTERACTIVE_MAX_PAUSES", "3")))
    except Exception:  # noqa: BLE001
        return 3


def timeout_seconds() -> float:
    try:
        return max(30.0, float(os.environ.get("INTERACTIVE_PAUSE_SECONDS", "1800")))
    except Exception:  # noqa: BLE001
        return 1800.0


def has_slot(session_id: str) -> bool:
    """该会话当前是否有一次 run 正暂停等待回答。"""
    return str(session_id or "") in _SLOTS


def pending(session_id: str) -> List[Dict[str, Any]]:
    slot = _SLOTS.get(str(session_id or "")) or {}
    return list(slot.get("questions") or [])


def _open(session_id: str, questions: List[Dict[str, Any]]) -> asyncio.Future:
    fut: asyncio.Future = asyncio.get_running_loop().create_future()
    _SLOTS[str(session_id)] = {
        "future": fut,
        "questions": [dict(q) for q in questions if isinstance(q, dict)],
        "created": time.time(),
    }
    return fut


def close(session_id: str) -> None:
    slot = _SLOTS.pop(str(session_id or ""), None)
    if not slot:
        return
    fut = slot.get("future")
    if fut is not None and not fut.done():
        fut.cancel()


def deliver(session_id: str, qid: str, answer: str) -> bool:
    """把回答交给正在等待的 run。返回 False 表示没有在等（调用方应退回"新 run"路径）。"""
    slot = _SLOTS.get(str(session_id or ""))
    if not slot:
        return False
    fut = slot.get("future")
    if fut is None or fut.done():
        return False
    try:
        fut.set_result({"qid": str(qid or ""), "answer": str(answer or "")})
    except asyncio.InvalidStateError:  # 并发两次回答
        return False
    logger.info("interaction_answer_delivered", session_id=session_id,
                qid=str(qid or ""), answer_chars=len(str(answer or "")))
    return True


_ANSWER_LOOKUP: Dict[str, Any] = {"fn": None}


def set_answer_lookup(fn) -> None:
    """注册"按 qid 取已存回答"的回调（chat_server 提供）。

    背景：前端/脚本常常在 question 事件到达时就回答了，那时图还没走到
    pause 节点（状态还停在 executor）。回答先被记进 _SESSION_ANSWERS，
    等 pause 打开时没人再发一次 —— 图就一直等到超时。有了这个回调，
    pause 打开瞬间就能把已有回答递进去。
    """
    _ANSWER_LOOKUP["fn"] = fn


def _replay_stored(session_id: str, questions: List[Dict[str, Any]]) -> bool:
    fn = _ANSWER_LOOKUP.get("fn")
    if not callable(fn):
        return False
    for q in questions or []:
        qid = str((q or {}).get("id") or "")
        if not qid:
            continue
        try:
            ans = str(fn(qid) or "")
        except Exception:  # noqa: BLE001
            ans = ""
        if ans:
            logger.info("interaction_answer_replayed", session_id=session_id, qid=qid)
            return deliver(session_id, qid, ans)
    return False


async def wait(session_id: str, questions: List[Dict[str, Any]],
               timeout: Optional[float] = None) -> Dict[str, Any]:
    """暂停等待回答；超时抛 asyncio.TimeoutError。"""
    fut = _open(session_id, questions)
    _t = timeout_seconds() if timeout is None else float(timeout)
    logger.info("interaction_pause_opened", session_id=session_id,
                questions=len(questions), timeout=_t)
    _replay_stored(session_id, questions)
    try:
        payload = await asyncio.wait_for(fut, timeout=_t)
        return dict(payload or {})
    finally:
        _SLOTS.pop(str(session_id or ""), None)


def reset() -> None:
    """测试用：清空所有槽位。"""
    for sid in list(_SLOTS):
        close(sid)
