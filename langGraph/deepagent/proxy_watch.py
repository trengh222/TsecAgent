"""区分「代理自己生成的页面」与「目标的真实响应」，并用 Caido 记录交叉验证。

为什么需要它（2026-12-01 实测）：
    agent 的 HTTP 走 Caido 代理。代理连不上上游时会**自己**回一个 502 错误页
    （带 Caido 品牌、长度固定），客户端拿到的 ``status=502 / len=9xxx`` 看起来
    和目标的错误页没有区别，于是：
      * 软 404 基线取到代理错误页 → 所有路径"同长"→ 整片测绘被折叠成噪声；
      * 会话/弱口令验证把代理页当成目标页 → 假阳性；
      * 报告写"目标返回 502"，其实是代理层的问题。

本模块只做三件事：
1. ``sniff(status, headers, text)``：判断一个响应像不像代理/网关自己生成的；
2. ``lookup(url, method, ...)``：到 Caido 工程库里找同一请求的记录（真实状态/长度）；
3. ``reconcile(result, url, ...)``：合成结论 ``real / proxy_error / proxy_shadow``，
   挂在 http 结果的 ``proxy`` 字段上，下游（软404、会话判定、报告）据此降级。

设计约束：
- 只读、只判定，不改请求本身；
- Caido 库读不到/没配代理时安静降级（``verdict="unknown"``），不影响主流程；
- 判定保守：必须同时看到「代理品牌词」或「5xx + 网关词」才认定，避免把目标的
  502 页面误伤成代理错误。
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import structlog

logger = structlog.get_logger(__name__)

# 代理/中间件的品牌词（出现在 Server 头或正文里）
_PROXY_BRANDS = ("caido", "mitmproxy", "proxyman", "burp", "zap-proxy", "charles")
# 网关/隧道类错误词
_GATEWAY_WORDS = (
    "bad gateway", "gateway", "upstream", "proxy error", "proxy failed",
    "connection refused", "could not connect", "tunnel connection failed",
    "no route to host", "name or service not known", "dns", "连接失败", "无法连接",
)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")

# 每个 host 的 Caido 记录缓存（避免每个请求都复制一次数据库）
_CACHE: Dict[str, Any] = {"ts": 0.0, "host": "", "rows": [], "ttl": 20.0}


def _flat(text: Any, limit: int = 4000) -> str:
    t = _TAG_RE.sub(" ", str(text or ""))[:limit]
    return _WS_RE.sub(" ", t).strip().lower()


def _headers_text(headers: Any) -> str:
    if not isinstance(headers, dict):
        return ""
    return " ".join(f"{k}:{v}" for k, v in headers.items()).lower()


def sniff(status: Any, headers: Any = None, text: Any = "") -> Dict[str, Any]:
    """判断响应像不像代理/网关自己生成的错误页。

    返回 ``{"proxy_like": bool, "reason": str, "brand": str, "snippet": str}``。
    """
    try:
        code = int(status or 0)
    except Exception:  # noqa: BLE001
        code = 0
    blob = _flat(text)
    htxt = _headers_text(headers)
    brand = next((b for b in _PROXY_BRANDS if b in blob or b in htxt), "")
    words = [w for w in _GATEWAY_WORDS if w in blob][:4]
    reason = ""
    proxy_like = False
    if brand and (words or code in (502, 503, 504) or "error" in blob[:800]):
        # 品牌词 + 网关词/5xx：几乎可以确定是代理自己生成的页面
        proxy_like = True
        reason = f"品牌词 {brand} + {'/'.join(words) if words else f'HTTP {code}'}"
    elif code in (502, 503, 504) and words:
        proxy_like = True
        reason = f"HTTP {code} + {'/'.join(words)}"
    snippet = ""
    if proxy_like:
        i = max(0, blob.find(brand) if brand else 0)
        snippet = blob[i: i + 120]
    return {"proxy_like": proxy_like, "reason": reason, "brand": brand,
            "snippet": snippet, "status": code}


def _recent(host: str, method: str = "", since_minutes: int = 180) -> List[Dict[str, Any]]:
    """读 Caido 最近流量（带 20s 内存缓存）。"""
    now = time.time()
    if (_CACHE.get("host") == host and _CACHE.get("rows")
            and now - float(_CACHE.get("ts") or 0) < float(_CACHE.get("ttl") or 20)):
        rows = _CACHE["rows"]
        if method:
            rows = [r for r in rows if str(r.get("method", "")).upper() == method.upper()]
        return rows
    try:
        from .mcp.executors.caido_history import CaidoHistory

        rows = CaidoHistory().recent(limit=120, host=host, method=method,
                                     since_minutes=since_minutes)
    except Exception as exc:  # noqa: BLE001
        logger.debug("proxy_watch_caido_unavailable", error=str(exc)[:120])
        rows = []
    if rows:
        _CACHE.update({"ts": now, "host": host, "rows": rows})
    return rows or []


def lookup(url: str, method: str = "", since_minutes: int = 180) -> Optional[Dict[str, Any]]:
    """在 Caido 记录里找同一 host+path 的最近一条（真实上游状态/长度）。"""
    try:
        pu = urlsplit(str(url))
        host = pu.hostname or ""
        path = pu.path or "/"
    except Exception:  # noqa: BLE001
        return None
    if not host:
        return None
    rows = _recent(host, method=method, since_minutes=since_minutes)
    matches = []
    for row in rows:
        try:
            if (urlsplit(str(row.get("url", ""))).path or "/") == path:
                matches.append(row)
        except Exception:  # noqa: BLE001
            continue
    if not matches:
        return None
    # recent() 已按时间倒序，取最新一条
    return dict(matches[0], match="path")


def reconcile(result: Dict[str, Any], url: str, method: str = "GET",
              via_proxy: bool = False) -> Dict[str, Any]:
    """给 http 结果补一个 ``proxy`` 结论。

    verdict:
      * ``real``          —— 看起来是目标自己的响应；
      * ``proxy_error``   —— 代理错误页，且 Caido 里没有对应记录（请求没到上游）；
      * ``proxy_shadow``  —— 代理错误页，但 Caido 记录到了真实状态（以 Caido 为准）；
      * ``unknown``       —— 没走代理或无法判定。
    """
    if not isinstance(result, dict):
        return {"verdict": "unknown", "via": bool(via_proxy)}
    status = result.get("status")
    headers = result.get("headers")
    text = result.get("text") or ""
    sn = sniff(status, headers, text)
    out: Dict[str, Any] = {"via": bool(via_proxy), "verdict": "real",
                           "reason": "", "canonical": None}
    if not sn["proxy_like"]:
        if not via_proxy:
            out["verdict"] = "real"
        return out
    rec = lookup(url, method=method)
    out["reason"] = sn["reason"]
    out["snippet"] = sn["snippet"]
    if rec and rec.get("status"):
        out["verdict"] = "proxy_shadow"
        out["canonical"] = {"status": rec.get("status"), "len": rec.get("length"),
                            "time": rec.get("time"), "id": rec.get("id")}
        out["reason"] = (f"{sn['reason']}；Caido 记录的真实响应是 "
                         f"{rec.get('status')}/{rec.get('length')}B")
    else:
        out["verdict"] = "proxy_error"
        out["reason"] = f"{sn['reason']}；Caido 里没有该请求的记录（未到达上游）"
    try:
        logger.info("proxy_page_detected", url=str(url)[:160], verdict=out["verdict"],
                    status=status, reason=out["reason"][:160])
    except Exception:  # noqa: BLE001
        pass
    return out


def is_proxy_error(result: Dict[str, Any]) -> bool:
    """便捷判定：结果是否是代理错误页（proxy_error / proxy_shadow）。"""
    if not isinstance(result, dict):
        return False
    verdict = str(((result.get("proxy") or {}) if isinstance(result.get("proxy"), dict) else {}).get("verdict") or "")
    if verdict in ("proxy_error", "proxy_shadow"):
        return True
    # 结果没带 proxy 字段时做一次廉价嗅探（例如历史数据/别的工具造的字典）
    sn = sniff(result.get("status"), result.get("headers"), result.get("text"))
    return bool(sn.get("proxy_like"))


def note(result: Dict[str, Any]) -> str:
    """给模型看的一句话说明（非代理错误时返回空串）。"""
    if not is_proxy_error(result):
        return ""
    info = result.get("proxy") or {}
    verdict = info.get("verdict") or "proxy_error"
    canon = info.get("canonical") or {}
    if verdict == "proxy_shadow" and canon:
        return (f"⚠ 这个响应是代理错误页（{info.get('reason', '')[:80]}），"
                f"Caido 记录的真实响应是 {canon.get('status')}/{canon.get('len')}B；"
                f"请以真实响应为准，不要把代理页当成目标行为。")
    return ("⚠ 这个响应是代理/网关自己生成的错误页，请求没有真正到达目标；"
            "不要把它的状态码或长度当成目标行为（换直连或确认目标可达后重试）。")


def reset_cache() -> None:
    _CACHE.update({"ts": 0.0, "host": "", "rows": []})
