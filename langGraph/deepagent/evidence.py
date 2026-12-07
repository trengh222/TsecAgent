# -*- coding: utf-8 -*-
"""结构化证据：请求/响应字段化 + 密钥掩码（Strix P0-1）。"""
from __future__ import annotations

import hashlib
import time
from typing import Any, Dict

_SECRET = ("cookie", "authorization", "password", "passwd", "token", "secret", "session")


def _redact(value: Any, key: str = "") -> Any:
    if isinstance(value, dict):
        return {str(k): _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v, key) for v in value]
    if key and any(s in key.lower() for s in _SECRET):
        return "***"
    return str(value or "")[:800]


def build(result: Dict[str, Any], task: Dict[str, Any], round_no: int = 0) -> Dict[str, Any]:
    args = dict((task or {}).get("arguments") or {})
    out = dict(result or {})
    rows = out.get("rows") or []
    hit = out.get("hit_row") or (rows[0] if isinstance(rows, list) and rows else {})
    hit = hit if isinstance(hit, dict) else {}
    _method = str(args.get("method") or "GET").upper()
    _url = str(args.get("url") or out.get("url") or "")
    _ts = round(time.time(), 3)
    _ex = "EV-" + hashlib.sha1(
        ("%s|%s|%s|%s" % (_method, _url, round_no, _ts)).encode("utf-8", "ignore")
    ).hexdigest()[:10]
    return {
        "exchange_id": _ex,
        "request": {"method": _method,
                    "url": str(args.get("url") or out.get("url") or ""),
                    "headers": _redact(args.get("headers") or {}),
                    "body": _redact(args.get("body") or args.get("payload") or "")},
        "response": {"status": hit.get("status"),
                     "length": hit.get("length") or hit.get("len"),
                     "headers": _redact(hit.get("headers") or {}),
                     "body_excerpt": str(hit.get("body") or out.get("evidence") or "")[:600]},
        "op": str(args.get("param") or ""),
        "round": int(round_no or 0),
        "ts": _ts,
        "verdict": str(out.get("verdict") or ""),
    }


def summarize(ev: Dict[str, Any] | None) -> str:
    if not isinstance(ev, dict):
        return ""
    req, resp = ev.get("request") or {}, ev.get("response") or {}
    return f"{req.get('method', 'GET')} {req.get('url', '')} -> {resp.get('status')}/{resp.get('length')}B"[:200]
