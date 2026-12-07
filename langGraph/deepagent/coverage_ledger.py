# -*- coding: utf-8 -*-
"""覆盖账本（Layer 2d / P2）：把"同一路由×参数反复打"变成硬约束与提示。

背景（2026-12-05/06 实测）：planner 喜欢"换一个 id 重打同一接口"或"同一
参数换几个值连打十几发"，度量里能看到 `params_tried=0`、`duplicate_task_skipped`
拦不住换值的重复。这里做两件事：

1) 执行层硬上限：同一 `path?param` 打满 ``_LIMIT`` 次仍无信号 → 本轮跳过，
   日志 ``coverage_repeat_skipped``（返回 ``skipped_coverage``）；
2) 提示层账本：给 planner 一段"已反复尝试 / 还没试过的参数"，防止它凭记忆
   再派一遍；``untried_params`` 同时供链自动推进挑选文件读取参数。
"""

from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlsplit

# 只约束"重试型"工具：confirm_* 是证据重放，cred_spray 是多口令（不算重复）
_RETRY_TOOLS = {"http_request", "http_fuzz", "response_diff", "probe_param"}
_LIMIT = 3


def _args(task: Any) -> Dict[str, Any]:
    if isinstance(task, dict) and isinstance(task.get("arguments"), dict):
        return task["arguments"]
    return {}


def route_param_key(task: Any) -> str:
    """``{path}?{第一个参数名}``；无 URL/参数返回空串（不参与计数）。"""
    args = _args(task)
    url = str(args.get("url") or "")
    if not url:
        return ""
    sp = urlsplit(url)
    path = sp.path or "/"
    names = [k for k, _ in parse_qsl(sp.query, keep_blank_values=True)]
    p = str(args.get("param") or "").strip()
    if p and p not in names:
        names.append(p)
    if not names:
        return ""
    return f"{path}?{'&'.join(sorted(set(names)))}"


def should_skip(task: Any, counts: Dict[str, int], limit: int = _LIMIT) -> bool:
    tool = str((task or {}).get("tool") or "") if isinstance(task, dict) else ""
    if tool not in _RETRY_TOOLS:
        return False
    key = route_param_key(task)
    return bool(key) and int((counts or {}).get(key, 0) or 0) >= limit


def note_task(task: Any, counts: Dict[str, int]) -> str:
    key = route_param_key(task)
    if key:
        counts[key] = int(counts.get(key, 0) or 0) + 1
    return key


def render_hint(counts: Dict[str, int], untried: List[str]) -> str:
    parts: List[str] = []
    hot = sorted((counts or {}).items(), key=lambda kv: -int(kv[1] or 0))[:3]
    hot = [f"{k}×{n}" for k, n in hot if int(n or 0) >= 2]
    if hot:
        parts.append("已反复尝试（换入口/换参数，别再原样重打）：" + "、".join(hot))
    if untried:
        parts.append("还没试过的参数：" + "、".join(untried[:5])
                     + "（链卡文件读取时优先用这些）")
    return ("覆盖账本：" + "；".join(parts)) if parts else ""


def untried_from_history(history: Any) -> List[str]:
    """从执行历史算"事实里列了但没被 confirm/probe 试过的参数"。"""
    try:
        from . import metrics as _m
        cov = _m.fact_coverage(_m._usage_rows(history or []))
        return [str(p) for p in (cov.get("untried_params") or []) if str(p)]
    except Exception:  # noqa: BLE001
        return []


# ── Strix P0-1：五态覆盖 + 证据 ────────────────────────────────────────────
STATES = ("reported", "no_issue_found", "ruled_out", "needs_follow_up", "not_applicable")


def classify_result(task: Any, out: Any) -> tuple:
    """工具结果 → (state, evidence)。只对"测试型"工具定态，其余不适用。"""
    tool = str((task or {}).get("tool") or "") if isinstance(task, dict) else ""
    payload = out if isinstance(out, dict) else {}
    verdict = str(payload.get("verdict") or "")
    status = payload.get("status") or (payload.get("hit_row") or {}).get("status")
    if tool.startswith("confirm_"):
        if verdict == "confirmed":
            return "reported", f"{tool} confirmed" + (f" status={status}" if status else "")
        if verdict == "refuted":
            return "ruled_out", f"{tool} refuted" + (f" status={status}" if status else "")
        return "needs_follow_up", f"{tool} {verdict or 'inconclusive'}: {str(payload.get('evidence') or '')[:100]}"
    if tool in _RETRY_TOOLS:
        if status in (401, 403):
            return "needs_follow_up", f"{tool} 需要认证/被拒 status={status}"
        if status == 404:
            return "no_issue_found", f"{tool} 404"
        if payload.get("ok") is False or payload.get("error"):
            return "needs_follow_up", f"{tool} 执行失败"
        return "no_issue_found", f"{tool} status={status}"
    return "not_applicable", ""


def record(states: Dict[str, Any], task: Any, out: Any, *, round_no: int = 0) -> str:
    """把结果写进五态账本；返回 key（空 key 不记）。"""
    key = route_param_key(task) or (str((task or {}).get("tool") or "") if isinstance(task, dict) else "")
    if not key:
        return ""
    st, ev = classify_result(task, out)
    states[key] = {"state": st, "evidence": ev[:200], "round": int(round_no or 0)}
    return key


def render_ledger(states: Dict[str, Any]) -> str:
    if not isinstance(states, dict) or not states:
        return ""
    counts: Dict[str, int] = {}
    ruled: List[str] = []
    for key, item in states.items():
        st = str((item or {}).get("state") or "") if isinstance(item, dict) else ""
        if not st:
            continue
        counts[st] = counts.get(st, 0) + 1
        if st == "ruled_out":
            ruled.append(f"{key}（{str((item or {}).get('evidence') or '')[:60]}）")
    line = "覆盖账本：" + "、".join(f"{k}={v}" for k, v in counts.items()) +            (f"；排除：{'；'.join(ruled[:3])}" if ruled else "")
    return line
