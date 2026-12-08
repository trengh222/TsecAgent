"""P0-2 滚动状态卡（State Brief）。

把每轮 planner 需要的状态压到一张 ≤1600 字符的卡：目标/产出/事实/否证/开放假设/阻塞/下一手。
确定性生成，避免把 surface/chains/facts 全量塞进提示词。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

MAX_REPORTED = 5
MAX_HYP = 5
MAX_BLOCK = 4
MAX_NEXT = 3
MAX_CHARS = 1800


def _s(v: Any, cap: int = 80) -> str:
    return re.sub(r"\s+", " ", str(v or "")).strip()[:cap]


def build(
    *,
    round_no: int = 0,
    max_rounds: int = 0,
    target: str = "",
    artifact: str = "",
    reportable: List[Dict[str, Any]] | None = None,
    hypotheses: List[Dict[str, Any]] | None = None,
    blockers: List[Dict[str, Any]] | None = None,
    next_steps: List[str] | None = None,
    tool_calls: int = 0,
    tools_limit: int = 0,
) -> str:
    from . import hypothesis as _hyp

    lines: List[str] = [f"【状态卡】目标 {target or '未定'}；轮次 {round_no}/{max_rounds or '?'}"
                        f"；工具 {tool_calls}/{tools_limit or '?'}"]
    if artifact:
        lines.append(f"目标物：{_s(artifact, 100)}（已拿到）")

    items = [f for f in (reportable or []) if isinstance(f, dict)]
    confirmed = [f for f in items if str(f.get("status") or "").upper() in ("CONFIRMED", "SURVIVED")]
    if confirmed:
        lines.append("已确认：" + "；".join(
            f"{_s(f.get('title') or f.get('vuln_type'), 40)}（{_s(f.get('confidence') or 'L?', 4)}）"
            for f in confirmed[:MAX_REPORTED]
        ))

    opens = _hyp.open_items(hypotheses or [], MAX_HYP)
    if opens:
        lines.append("开放假设：" + "；".join(
            f"{h.get('id')} {_s(h.get('claim'), 50)}" for h in opens
        ))
    refs = _hyp.refuted_items(hypotheses or [], 4)
    if refs:
        lines.append("已否证：" + "；".join(
            f"{h.get('id')} {_s(h.get('claim'), 40)}" for h in refs
        ))

    bl = [b for b in (blockers or []) if isinstance(b, dict)]
    if bl:
        lines.append("阻塞：" + "；".join(
            f"{_s(b.get('desc') or b.get('note'), 50)}" for b in bl[:MAX_BLOCK]
        ))

    nx = [n for n in (next_steps or []) if str(n).strip()][:MAX_NEXT]
    if nx:
        lines.append("下一手候选：" + "；".join(_s(n, 60) for n in nx))

    text = "\n".join(lines)
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS].rstrip() + "…"
    return text


def render(hypotheses: List[Dict[str, Any]] | None, limit: int = MAX_HYP) -> str:
    from . import hypothesis as _hyp
    return _hyp.render(hypotheses or [], limit_open=limit)
