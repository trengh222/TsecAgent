# -*- coding: utf-8 -*-
"""报告数据附录（Strix P0-2）：A 发现表 / B 覆盖账本 / C 预算 / D 结构化证据。"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List

_LABEL = {"reported": "已上报", "no_issue_found": "无问题", "ruled_out": "已排除",
          "needs_follow_up": "待跟进", "not_applicable": "不适用"}


def _rows(findings: Iterable[Any]) -> List[Any]:
    if isinstance(findings, dict):
        return list(findings.values())
    return list(findings or [])


def _g(f, k, d=""):
    if isinstance(f, dict):
        return f.get(k, d)
    return getattr(f, k, d)


def appendix(findings: Any, coverage: Dict[str, Any] | None, budget: Dict[str, Any] | None) -> str:
    rows = [f for f in _rows(findings) if f is not None]
    parts: List[str] = []
    if rows:
        parts.append("## 附录 A：发现数据表\n\n| 编号 | 类型 | 状态 | 置信度 | 严重度 | 证据 |\n|---|---|---|---|---|---|")
        for f in rows[:20]:
            ev = _g(f, "evidence") or ""
            if isinstance(ev, dict):
                ev = (ev.get("response") or {}).get("body_excerpt") or ""
            parts.append(f"| {_g(f, 'id')} | {_g(f, 'vuln_type')} | {_g(f, 'status')} | "
                         f"{_g(f, 'confidence')} | {_g(f, 'severity')} | {str(ev)[:50].replace('|', '/')} |")
    cov = coverage or {}
    if isinstance(cov, dict) and cov:
        counts: Dict[str, int] = {}
        ruled: List[str] = []
        for key, item in cov.items():
            st = str((item or {}).get("state") or "") if isinstance(item, dict) else ""
            if not st:
                continue
            counts[st] = counts.get(st, 0) + 1
            if st == "ruled_out":
                ruled.append(f"- `{key}`：{str((item or {}).get('evidence') or '')[:120]}")
        parts.append("## 附录 B：覆盖账本\n\n" + "、".join(
            f"{_LABEL.get(k, k)} {v}" for k, v in counts.items()))
        if ruled:
            parts.append("排除证据（ruled_out）：\n" + "\n".join(ruled[:8]))
    b = budget or {}
    if isinstance(b, dict) and b.get("limits"):
        lim, used = b.get("limits") or {}, b.get("used") or {}
        parts.append("## 附录 C：预算\n\n"
                     f"- 轮次：{used.get('rounds', 0)}/{lim.get('max_rounds')}\n"
                     f"- 工具调用：{used.get('tool_calls', 0)}/{lim.get('max_tool_calls')}\n"
                     f"- LLM token：{used.get('llm_tokens', 0)}/{lim.get('max_llm_tokens')}\n"
                     f"- 运行时长：{b.get('wall_s', 0)}s/{lim.get('max_wall_s')}s")
    return "\n\n".join(parts)
