# -*- coding: utf-8 -*-
"""参数发现：对已知端点探测隐藏参数（GET query / POST form / JSON），并可从页面与 JS 中收集候选参数名。

只做"发现"，不做注入判定；命中（长度/状态与基线不同）交给 probe_param/confirm_* 收口。
"""
from __future__ import annotations

import random
import re
import string
from typing import Any, Dict, List, Optional

# 常见参数名（中性词，不绑定任何产品/目标）
COMMON_PARAMS = [
    "id", "uid", "user", "userid", "username", "name", "account", "email", "mobile", "phone",
    "page", "pageSize", "limit", "offset", "size", "start", "end", "sort", "order", "orderBy",
    "q", "query", "search", "keyword", "filter", "type", "kind", "category", "tag", "status",
    "action", "op", "do", "cmd", "method", "module", "m", "c", "f", "a", "route", "path",
    "url", "uri", "link", "next", "redirect", "return", "back", "target", "host", "domain",
    "file", "filename", "filename", "dir", "folder", "template", "theme", "view", "lang",
    "token", "auth", "session", "sid", "key", "sign", "code", "captcha", "verify",
    "price", "amount", "num", "count", "total", "data", "json", "format", "callback", "debug",
]

_JS_URL = re.compile(r"""(?:fetch|axios\.(?:get|post)|\.ajax|url)\s*\(\s*['"`]([^'"`]{2,300})""", re.I)
_JS_QS = re.compile(r"""[?&]([A-Za-z_][A-Za-z0-9_]{1,30})=["'`]?""")
_HTML_INPUT = re.compile(r"""<(?:input|select|textarea)[^>]+name=["']([^"']+)["']""", re.I)


def _rand() -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(6))


def _names_from_text(text: str, base_path: str = "") -> List[str]:
    names: List[str] = []
    for m in _HTML_INPUT.findall(text or ""):
        names.append(m)
    for u in _JS_URL.findall(text or ""):
        for n in _JS_QS.findall(u):
            names.append(n)
    for n in _JS_QS.findall(text or ""):
        names.append(n)
    seen, out = set(), []
    for n in names:
        n = str(n).strip()
        if 1 < len(n) <= 30 and n.lower() not in seen:
            seen.add(n.lower())
            out.append(n)
    return out[:60]


def _baseline(client, url: str, method: str, session: str) -> Dict[str, Any]:
    r = client.request(method, url, session=session, label="param_discover_base")
    return {"ok": bool(r.get("ok")), "status": int(r.get("status") or 0),
            "len": int(r.get("length") or len(r.get("text") or "")), "error": str(r.get("error") or "")}


def _same(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    return a.get("status") == b.get("status") and abs(int(a.get("len") or 0) - int(b.get("len") or 0)) <= 8


def discover(client, url: str, method: str = "GET", session: str = "",
             extra_names: Optional[List[str]] = None, max_candidates: int = 48) -> Dict[str, Any]:
    """探测隐藏参数；返回命中的参数名与证据（状态/长度差异）。"""
    method = (method or "GET").upper()
    base = _baseline(client, url, method, session)
    if not base.get("ok") and base.get("status") == 0:
        return {"ok": False, "error": base.get("error") or "不可达", "url": url}
    src = _baseline(client, url, method, session)  # 二次基线，防抖动
    if not _same(base, src):
        base = src
    # 候选：常见名 + 页面/JS 名 + 调用方补充
    names = list(COMMON_PARAMS) + list(extra_names or [])
    try:
        page = client.request("GET", url, session=session, label="param_discover_page")
        if page.get("ok"):
            names += _names_from_text(str(page.get("text") or ""))
    except Exception:  # noqa: BLE001
        pass
    seen, ordered = set(), []
    for n in names:
        if n and n.lower() not in seen and len(n) <= 30:
            seen.add(n.lower())
            ordered.append(n)
    ordered = ordered[: max(4, int(max_candidates or 48))]
    hits: List[Dict[str, Any]] = []
    tried = 0
    for name in ordered:
        val = "pd" + _rand()
        tried += 1
        if method == "GET":
            sep = "&" if "?" in url else "?"
            test_url = f"{url}{sep}{name}={val}"
            r = client.request("GET", test_url, session=session, label="param_discover_probe")
        else:
            r = client.request(method, url, session=session,
                               headers={"Content-Type": "application/x-www-form-urlencoded"},
                               data={name: val}, label="param_discover_probe")
        ok = bool(r.get("ok"))
        cur = {"status": int(r.get("status") or 0), "len": int(r.get("length") or len(r.get("text") or ""))}
        if ok and not _same(base, cur):
            hits.append({"name": name, "status": cur["status"], "baseline": base["status"],
                         "len": cur["len"], "baseline_len": base["len"],
                         "evidence": f"加参数 {name} 后 status {base['status']}->{cur['status']}, len {base['len']}->{cur['len']}"})
    return {"ok": True, "url": url, "method": method, "tried": tried,
            "hits": hits[:20], "count": len(hits), "baseline": base}
