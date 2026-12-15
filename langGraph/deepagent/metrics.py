"""运行度量：把"这一轮到底白跑了多少"变成可机器核对的数字。

三张表，全部只统计**可验证**的事实，不做主观打分：

1. ``fact_coverage`` —— 事实层里发现的入口/参数，有多少真的在后续请求里被用到。
   - 端点事实 ``GET /admin.php``：之后是否有任意 http 类工具打过同一路径；
   - 参数事实 ``GET /admin.php params=theme,file``：之后是否有 ``confirm_*`` /
     ``response_diff`` / ``probe_param`` 带同名参数；
   - 认证态事实：之后是否有带 session 的有效请求。
2. ``skill_usage`` —— 技能是被"读到"了还是被"执行"了，读到之后有没有产生确认。
3. ``tool_gap`` —— 注册了却一次没用过的工具，以及用了多次却从未产出信号的工具。

这些数字的用途：每次改流程/提示词之后，看得见"事实利用率""技能执行率""空转工具"
有没有变化，而不是靠读日志猜。2026-12-03 首次落地时的实测：一次 145s 的成功 run 里
``fact_coverage`` 端点利用率约 6/13、``skill_get`` 1 次而 ``skill_expanded`` 0 次
——这正是要暴露的问题。
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

try:  # 事实层是可选依赖：没有它也能算工具/技能
    from . import caido_facts as _facts
except Exception:  # noqa: BLE001
    _facts = None  # type: ignore

_HTTP_TOOLS = {
    "http_request", "http_fuzz", "http_surface", "http_history", "http_history_detail",
    "flow_query", "response_diff", "probe_param", "enumerate_actions", "verify_session",
    "confirm_file_read", "confirm_sqli", "confirm_idor", "confirm_upload",
    "confirm_cmdi", "confirm_ssti", "confirm_xss", "confirm_redirect",
    "confirm_ssrf", "confirm_xxe", "confirm_jwt", "confirm_deser",
    "cred_spray", "framework_probe", "webshell_exec", "caido_replay", "filter_profile",
}
_PROBE_TOOLS = {"response_diff", "probe_param", "confirm_file_read", "confirm_sqli",
                "confirm_idor", "confirm_upload", "confirm_cmdi", "confirm_ssti",
                "confirm_xss", "confirm_redirect", "confirm_ssrf",
                "confirm_xxe", "confirm_jwt", "confirm_deser", }
_SIGNAL_MARKERS = ("已确认", "命中目标物", "confirmed", "different", "hit", "\"found\": true")


def _result_tool(result: Dict[str, Any]) -> str:
    task = result.get("task") if isinstance(result.get("task"), dict) else {}
    return str(task.get("tool") or result.get("tool") or "")


def _result_args(result: Dict[str, Any]) -> Dict[str, Any]:
    task = result.get("task") if isinstance(result.get("task"), dict) else {}
    args = task.get("arguments") if isinstance(task.get("arguments"), dict) else {}
    out = result.get("output")
    if isinstance(out, dict):
        # confirm_*/response_diff 的返回里也带 url/param（历史里有的条目 task 被裁掉）
        merged = {k: out[k] for k in ("url", "param", "session") if out.get(k)}
        merged.update(args)
        return merged
    return args or {}


def _result_text(result: Dict[str, Any]) -> str:
    out = result.get("output")
    if isinstance(out, dict):
        parts = [str(out.get(k) or "") for k in ("probe", "verdict", "error", "text", "best_text", "artifact")]
        return " ".join(parts)[:4000]
    return str(out or "")[:4000]


def _signal(result: Dict[str, Any]) -> bool:
    text = _result_text(result).lower()
    return any(m.lower() in text for m in _SIGNAL_MARKERS)


def _path_of(url: str) -> str:
    text = str(url or "")
    if "://" in text:
        text = text.split("://", 1)[1]
        text = text.split("/", 1)[1] if "/" in text else ""
        text = "/" + text
    return (text.split("?", 1)[0] or "/").rstrip("/") or "/"


def _usage_rows(history: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for r in history or []:
        if not isinstance(r, dict):
            continue
        tool = _result_tool(r)
        if not tool:
            continue
        args = _result_args(r)
        rows.append({
            "tool": tool,
            "ok": bool(r.get("success")),
            "url": str(args.get("url") or args.get("base_url") or ""),
            "param": str(args.get("param") or ""),
            "session": str(args.get("session") or args.get("session_auth") or ""),
            "signal": _signal(r),
        })
    return rows


def fact_coverage(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """端点/参数/认证态事实被后续请求利用的比例。"""
    if _facts is None:
        return {"available": False}
    try:
        store = _facts.for_session()
        facts = store.all()
    except Exception:  # noqa: BLE001
        return {"available": False}

    endpoints = [f for f in facts if getattr(f, "type", "") == _facts.T_ENDPOINT]
    params = [f for f in facts if getattr(f, "type", "") == _facts.T_PARAM]
    auth = [f for f in facts if getattr(f, "type", "").startswith("auth")]

    http_rows = [r for r in rows if r["tool"] in _HTTP_TOOLS and r["ok"]]
    used_paths = {_path_of(r["url"]) for r in http_rows if r["url"]}
    used_params = {r["param"] for r in http_rows if r["tool"] in _PROBE_TOOLS and r["param"]}
    session_used = any(r["session"] for r in http_rows)

    endpoint_paths = []
    for f in endpoints:
        key = str(getattr(f, "key", "") or "")
        parts = key.split(" ", 1)
        endpoint_paths.append(parts[1] if len(parts) > 1 else key)

    param_names: Dict[str, List[str]] = {}
    for f in params:
        key = str(getattr(f, "key", "") or "")
        names: List[str] = []
        if "params=" in key:
            names = [n.strip() for n in key.split("params=", 1)[1].split(",") if n.strip()]
        path = key.split(" params=", 1)[0].split(" ", 1)[-1]
        param_names[path] = names

    hit_endpoints = [p for p in endpoint_paths if _path_of(p) in used_paths]
    all_param_names = {n for names in param_names.values() for n in names}
    hit_params = sorted(all_param_names & used_params)

    total_endpoints = len(endpoint_paths)
    total_params = len(all_param_names)
    rate = (len(hit_endpoints) + len(hit_params)) / max(1, total_endpoints + total_params)
    return {
        "available": True,
        "endpoints": total_endpoints,
        "endpoints_used": len(hit_endpoints),
        "params": total_params,
        "params_tried": len(hit_params),
        "auth_facts": len(auth),
        "session_used": session_used,
        "rate": round(rate, 3),
        "unused_endpoints": [p for p in endpoint_paths if p not in hit_endpoints][:8],
        "untried_params": sorted(all_param_names - used_params)[:8],
    }


def skill_usage(rows: Sequence[Dict[str, Any]], confirmed_count: int = 0) -> Dict[str, Any]:
    reads = [r for r in rows if r["tool"] == "skill_get"]
    expanded = [r for r in rows if r["tool"] == "skill"]
    # 读技能之后是否出现确证调用（近似"技能带来了动作"）
    followed = 0
    for i, r in enumerate(rows):
        if r["tool"] != "skill_get":
            continue
        if any(x["tool"].startswith("confirm_") for x in rows[i + 1:]):
            followed += 1
    return {
        "reads": len(reads),
        "expanded": len(expanded),
        "reads_followed_by_confirm": followed,
        "confirmed": int(confirmed_count),
        "executed_rate": round(len(expanded) / max(1, len(reads)), 3),
    }


def tool_gap(rows: Sequence[Dict[str, Any]], available: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    signals: Dict[str, int] = {}
    for r in rows:
        counts[r["tool"]] = counts.get(r["tool"], 0) + 1
        if r["signal"]:
            signals[r["tool"]] = signals.get(r["tool"], 0) + 1
    never = []
    if available:
        never = sorted({str(t) for t in available} - set(counts))
    silent = sorted(
        f"{t}×{n}"
        for t, n in counts.items()
        if n >= 2 and signals.get(t, 0) == 0 and t not in ("execute_python", "http_request", "http_surface")
    )
    return {
        "used": len(counts),
        "calls": sum(counts.values()),
        "never_used": never[:12],
        "silent": silent[:10],
        "top": sorted(counts.items(), key=lambda kv: -kv[1])[:6],
    }


def _get(obj: Any, key: str, default: Any = None) -> Any:
    """LangGraph 的状态是 dict，但单元测试里常用对象——两种都支持。"""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _cache_stats() -> Dict[str, int]:
    try:
        from . import tool_cache as _tc
        st = dict(getattr(_tc, "_STATS", {}) or {})
    except Exception:  # noqa: BLE001
        return {}
    return {k: int(v) for k, v in st.items() if isinstance(v, (int, float))}


def _subagent_rows(planner: Any) -> Dict[str, Any]:
    """子代理产出：agent -> {planned, executed, ok, confirmed} + 汇总。"""
    try:
        from .subagents import stats as _stats
        rows = _stats.snapshot(planner)
        return {"rows": rows, "total": _stats.summary(planner)}
    except Exception:  # noqa: BLE001
        return {"rows": {}, "total": {}}


def collect(state: Any, *, available_tools: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    planner = _get(state, "planner")
    executor = _get(state, "executor")
    history = list(_get(executor, "execution_history", None) or [])
    rows = _usage_rows(history)
    confirmed = list(_get(planner, "confirmed_vulns", None) or [])
    rec = {
        "rounds": int(_get(planner, "total_rounds", 0) or 0),
        "stop_reason": str(_get(planner, "stop_reason", "") or ""),
        "tool_calls": len(rows),
        "tool_failed": sum(1 for r in rows if not r["ok"]),
        "facts": fact_coverage(rows),
        "skills": skill_usage(rows, len(confirmed)),
        "tools": tool_gap(rows, available_tools),
        "confirmed": len(confirmed),
        "tool_cache": _cache_stats(),
        "subagents": _subagent_rows(planner),
        "questions": len([q for q in (_get(planner, "user_questions", None) or [])
                          if isinstance(q, dict)]),
    }
    return rec


def render_md(rec: Dict[str, Any]) -> str:
    if not rec:
        return ""
    fc = rec.get("facts") or {}
    sk = rec.get("skills") or {}
    tg = rec.get("tools") or {}
    lines = ["", "## 运行度量（机器统计）"]
    if fc.get("available"):
        lines.append(
            f"- 事实利用：端点 {fc.get('endpoints_used', 0)}/{fc.get('endpoints', 0)}，"
            f"参数 {fc.get('params_tried', 0)}/{fc.get('params', 0)}，"
            f"整体 {fc.get('rate', 0):.0%}；认证态事实 {fc.get('auth_facts', 0)} 条、"
            f"带会话请求 {'有' if fc.get('session_used') else '无'}"
        )
        if fc.get("unused_endpoints"):
            lines.append(f"- 没用到的入口：{', '.join(fc['unused_endpoints'][:5])}")
        if fc.get("untried_params"):
            lines.append(f"- 没试过的参数：{', '.join(fc['untried_params'][:5])}")
    tc = rec.get("tool_cache") or {}
    if tc:
        lines.append(
            f"- 工具缓存：命中 {tc.get('hit', 0)} 次、未命中 {tc.get('miss', 0)} 次"
            f"（省去约 {tc.get('hit', 0)} 次重复探针请求）"
        )
    lines.append(
        f"- 技能：读 {sk.get('reads', 0)} 次、执行展开 {sk.get('expanded', 0)} 次、"
        f"读后出现确证 {sk.get('reads_followed_by_confirm', 0)} 次"
    )
    if tg.get("silent"):
        lines.append(f"- 有调用无信号：{', '.join(tg['silent'][:6])}")
    if tg.get("never_used"):
        lines.append(f"- 一次没用过的工具：{', '.join(tg['never_used'][:8])}")
    sub = rec.get("subagents") or {}
    rows = sub.get("rows") or {}
    if rows:
        parts = [f"{name} {r.get('planned', 0)}/{r.get('executed', 0)}/{r.get('ok', 0)}"
                 for name, r in sorted(rows.items())]
        lines.append("- 子代理（计划/执行/成功）：" + "，".join(parts))
    return "\n".join(lines).rstrip() + "\n"


def render_text(rec: Dict[str, Any], max_chars: int = 700) -> str:
    """给提示词的紧凑版：只写最需要注意的三行。"""
    if not rec:
        return ""
    fc = rec.get("facts") or {}
    sk = rec.get("skills") or {}
    tg = rec.get("tools") or {}
    bits = []
    if fc.get("available"):
        bits.append(f"事实利用率 {fc.get('rate', 0):.0%}（端点 {fc.get('endpoints_used', 0)}/{fc.get('endpoints', 0)}）")
    bits.append(f"技能读取 {sk.get('reads', 0)} 次/展开 {sk.get('expanded', 0)} 次")
    if tg.get("silent"):
        bits.append("有调用无信号: " + ", ".join(tg["silent"][:4]))
    sub_total = ((rec.get("subagents") or {}).get("total") or {})
    if sub_total.get("planned"):
        bits.append(f"子代理 计划 {sub_total.get('planned', 0)}/执行 {sub_total.get('executed', 0)}"
                    f"/成功 {sub_total.get('ok', 0)}/确证 {sub_total.get('confirmed', 0)}")
    text = "━━━ 运行度量（机器统计，写报告时引用）━━━\n" + "\n".join(f"- {b}" for b in bits)
    return text[:max_chars]
