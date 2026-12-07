"""从 Caido 已记录的流量里提炼"本目标已观测到的路径"，并让模型直接用。

背景（用户 2026-12-01）：Caido 是单独给 agent 用的代理，它记录的是**本目标的真实
往返**（含上游真实状态码/长度）。把这些记录下来能解决两件事：

1. **去重**：模型经常把同一条路重打十几遍（``shape_repeat_skipped`` 只是事后拦），
   把"已观测路径 + 真实状态"直接放进上下文，模型不必再自己探一遍；
2. **识别**：哪些路径是 200 且正文非空（真实存在）、哪些是 3xx（入口/跳转）、
   哪些是 5xx（可能是代理页或目标错误）——比单看"长度像软404"更可靠。

本模块只读 Caido 工程库（``caido_history.CaidoHistory``），不写、不改请求。
- ``intel(url, ...)``：按 host 聚合最近流量 → 路由表；
- ``render(intel)``：渲染成 Planner 的 T1 提示段；
- ``seeds(intel, limit)``：把 200/3xx 路径转成预扫种子（预扫通道用）；
- ``record/latest/reset``：按 origin 缓存，让 chat_server 写、Planner 读。
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import structlog

logger = structlog.get_logger(__name__)

_MAX_ROUTES = 60
_RECORDS: Dict[str, Dict[str, Any]] = {}
_MAX_RECORDS = 8
_CACHE: Dict[str, Any] = {"ts": 0.0, "host": "", "rows": [], "ttl": 20.0}


def _origin(url: str) -> str:
    try:
        p = urlsplit(str(url))
        return f"{p.scheme}://{p.netloc}".lower()
    except Exception:  # noqa: BLE001
        return ""


def _host(url: str) -> str:
    try:
        return urlsplit(str(url)).hostname or ""
    except Exception:  # noqa: BLE001
        return ""


def _netloc(url: str) -> str:
    """``host:port``（补默认端口）。

    只按 host 聚合会把**同一个域名下不同端口**的流量混在一起：2026-12-04 线上实测，
    21824 的旧流量被当成 26506 的"已观测入口"，agent 拿着死端口去确认，全部 502。
    """
    try:
        p = urlsplit(str(url))
        host = (p.hostname or "").lower()
        if not host:
            return ""
        port = p.port or (443 if p.scheme == "https" else 80)
        return f"{host}:{port}"
    except Exception:  # noqa: BLE001
        return ""


def _rows(host: str, since_minutes: int, netloc: str = "") -> List[Dict[str, Any]]:
    now = time.time()
    cache_key = f"{host}|{netloc}"
    if (_CACHE.get("host") == cache_key and _CACHE.get("rows")
            and now - float(_CACHE.get("ts") or 0) < float(_CACHE.get("ttl") or 20)):
        return list(_CACHE["rows"])
    try:
        from .mcp.executors.caido_history import CaidoHistory

        rows = CaidoHistory().recent(limit=200, host=host, since_minutes=since_minutes)
    except Exception as exc:  # noqa: BLE001
        logger.debug("caido_intel_unavailable", error=str(exc)[:120])
        rows = []
    if netloc:
        rows = [r for r in (rows or []) if _netloc(r.get("url") or "") == netloc]
    if rows:
        _CACHE.update({"ts": now, "host": cache_key, "rows": rows})
    return rows or []


def intel(url: str, since_minutes: int = 240, limit: int = _MAX_ROUTES) -> Dict[str, Any]:
    """按 host:port 聚合 Caido 记录 → ``{ok, host, routes, stats, probe}``。"""
    host = _host(url)
    if not host:
        return {"ok": False, "host": "", "routes": [], "probe": "没有可用的目标 host。"}
    rows = _rows(host, since_minutes, _netloc(url))
    routes: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        try:
            pu = urlsplit(str(row.get("url", "")))
            path = pu.path or "/"
            if pu.query:
                path += "?" + pu.query
        except Exception:  # noqa: BLE001
            continue
        key = f"{str(row.get('method') or 'GET').upper()} {path}"
        status = row.get("status")
        length = row.get("length")
        item = routes.get(key)
        if item:
            item["count"] = int(item.get("count") or 0) + 1
            item["status"] = status if status is not None else item.get("status")
            item["len"] = length if length is not None else item.get("len")
        else:
            routes[key] = {"route": key, "method": str(row.get("method") or "GET").upper(),
                           "path": path, "url": row.get("url"), "status": status,
                           "len": length, "count": 1, "time": row.get("time")}
    items = sorted(routes.values(), key=lambda r: (str(r.get("path") or ""), r.get("method") or ""))
    # 同长兜底页识别：200 文本若大量重复同一长度，多半是站点的软404 页。
    # Caido 看到的是上游真实响应，所以这个判断比客户端侧可靠（代理 502 页不会同长重复）。
    lens: Dict[int, int] = {}
    for r in items:
        if int(r.get("status") or 0) == 200 and int(r.get("len") or 0) > 0:
            ln = int(r.get("len") or 0)
            lens[ln] = lens.get(ln, 0) + 1
    soft_len = 0
    if lens:
        cand_len, cand_cnt = max(lens.items(), key=lambda kv: kv[1])
        if cand_cnt >= 3:
            soft_len = cand_len
    for r in items:
        ln = int(r.get("len") or 0)
        tol = max(32, int(soft_len * 0.02)) if soft_len else 0
        r["soft_like"] = bool(soft_len and int(r.get("status") or 0) == 200
                              and ln > 0 and abs(ln - soft_len) <= tol)
    stats = {
        "routes": len(items),
        "ok200": sum(1 for r in items if int(r.get("status") or 0) == 200
                     and int(r.get("len") or 0) > 0 and not r.get("soft_like")),
        "soft_200": sum(1 for r in items if r.get("soft_like")),
        "redirect": sum(1 for r in items if int(r.get("status") or 0) in (301, 302, 303, 307, 308)),
        "server_error": sum(1 for r in items if 500 <= int(r.get("status") or 0) < 600),
        "soft_len": soft_len,
        "total_flows": len(rows),
    }
    probe = ""
    if not items:
        probe = ("Caido 里还没有这个目标的流量（或工程库不可用）——"
                 "先发几个请求，下一轮再来看观测结果。")
    else:
        probe = (f"Caido 已记录 {stats['total_flows']} 条流量、{stats['routes']} 条路径"
                 f"（200 有正文 {stats['ok200']} 条，3xx {stats['redirect']} 条，5xx {stats['server_error']} 条）。")
    return {"ok": bool(items), "host": host, "routes": items[:limit],
            "stats": stats, "probe": probe}


def render(intel_data: Dict[str, Any], max_chars: int = 1400) -> str:
    """渲染成 Planner 提示段（无数据返回空串）。"""
    if not intel_data or not intel_data.get("ok"):
        return ""
    routes = list(intel_data.get("routes") or [])
    if not routes:
        return ""
    def _label(r: Dict[str, Any]) -> str:
        st, ln, cn = r.get("status"), r.get("len"), r.get("count") or 1
        extra = f" ×{cn}" if int(cn) > 1 else ""
        ln_s = f" {ln}B" if ln not in (None, "") else ""
        return f"{r.get('method')} {r.get('path')} → {st}{ln_s}{extra}"

    ok = [r for r in routes if int(r.get("status") or 0) == 200 and int(r.get("len") or 0) > 0
          and not r.get("soft_like")]
    soft = [r for r in routes if r.get("soft_like")]
    red = [r for r in routes if int(r.get("status") or 0) in (301, 302, 303, 307, 308)]
    err = [r for r in routes if 500 <= int(r.get("status") or 0) < 600]
    other = [r for r in routes if r not in ok and r not in red and r not in err and r not in soft]
    lines = ["━━━ Caido 实测路径（本目标真实往返，含上游状态，别重复探这些）━━━"]
    if ok:
        lines.append("200 且有正文（真实存在的入口，优先在这里找参数）: "
                     + "; ".join(_label(r) for r in ok[:12]))
    if soft:
        soft_len = int((intel_data.get("stats") or {}).get("soft_len") or 0)
        lines.append(f"200 但同长/近同长 {soft_len}B（疑似软404 兜底页，别当成「存在」）: "
                     + "; ".join(_label(r) for r in soft[:8]))
    if red:
        lines.append("跳转（入口/登录跳转，跟一次看落到哪）: "
                     + "; ".join(_label(r) for r in red[:8]))
    if err:
        lines.append("5xx（可能是代理页或目标错误，别当成「存在」）: "
                     + "; ".join(_label(r) for r in err[:6]))
    if other:
        lines.append("其它状态: " + "; ".join(_label(r) for r in other[:10]))
    lines.append("（同一路径重复请求不会带来新信息；要新信息就换参数值/参数名或换入口。）")
    return "\n".join(lines)[:max_chars]


def seeds(intel_data: Dict[str, Any], limit: int = 16) -> List[Dict[str, Any]]:
    """把 200/3xx 的观测路径转成预扫种子（kind=endpoint）。"""
    out: List[Dict[str, Any]] = []
    if not intel_data or not intel_data.get("ok"):
        return out
    for r in list(intel_data.get("routes") or []):
        status = int(r.get("status") or 0)
        if status != 200 and status not in (301, 302, 303, 307, 308):
            continue
        if status == 200 and int(r.get("len") or 0) <= 0:
            continue
        if status == 200 and r.get("soft_like"):
            continue  # 同长兜底页不是"已覆盖的入口"，别让它挤掉真入口
        out.append({
            "kind": "endpoint",
            "desc": f"Caido 已观测: {r.get('method')} {r.get('path')} → {status}"[:160],
            "evidence": str(r.get("url") or "")[:200],
            "covered": True if status == 200 else False,
        })
        if len(out) >= limit:
            break
    return out


def record(url: str, intel_data: Dict[str, Any]) -> None:
    key = _origin(url)
    if not key or not intel_data:
        return
    _RECORDS[key] = intel_data
    while len(_RECORDS) > _MAX_RECORDS:
        _RECORDS.pop(next(iter(_RECORDS)))


def latest(url: str) -> Dict[str, Any]:
    return dict(_RECORDS.get(_origin(url)) or {})


def get_record(url: str) -> Dict[str, Any]:
    return latest(url)


def reset() -> None:
    _RECORDS.clear()
    _CACHE.update({"ts": 0.0, "host": "", "rows": []})
