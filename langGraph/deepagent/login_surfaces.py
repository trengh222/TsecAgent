# -*- coding: utf-8 -*-
"""登录面知识库（Layer 4）：产品 → 前后台登录口。

cred_spray 原先只按 URL 关键字猜登录口，导致两个问题：
  1) 同一产品有两个登录口（前台 / 后台）时，先猜中的常常是**前台**，
     拿到的会话打不开后台，后续链全卡在“有会话但没权限”；
  2) 登录页的 path 与真正接收 POST 的 action 不一致时（蝉知表单提交到
     `/admin.php?m=user&f=login`，页面却在 `/admin.php`），只靠关键字会漏。

本模块把已知产品的入口写成结构化知识，`find_login_targets` 先查表、
再用启发式补足。知识是“候选”，仍然要靠现场登录验证会话是否有效。
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

_KNOWLEDGE = "knowledge/reference/login-surfaces.yaml"


@lru_cache(maxsize=1)
def _load() -> Dict[str, Any]:
    import yaml
    from pathlib import Path

    path = Path(__file__).resolve().parent / _KNOWLEDGE
    if not path.exists():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return {}
    return data if isinstance(data, dict) else {}


def products() -> Dict[str, Any]:
    return _load().get("products") or {}


def _norm(s: str) -> str:
    return str(s or "").strip().lower()


def match_product(name: str) -> Optional[str]:
    """按产品名/别名匹配知识库 key；匹配不到返回 None。"""
    low = _norm(name)
    if not low:
        return None
    for key, spec in products().items():
        if low == _norm(key) or any(_norm(a) and _norm(a) in low for a in (spec.get("aliases") or [])):
            return key
    return None


def entries_for(product: str) -> List[Dict[str, Any]]:
    """返回该产品的登录口列表：`[{role, method, path, fields, note}]`。"""
    key = match_product(product)
    if not key:
        return []
    spec = products().get(key) or {}
    out: List[Dict[str, Any]] = []
    for role in ("front", "back"):
        ent = spec.get(role)
        if isinstance(ent, dict) and ent.get("url"):
            out.append({
                "role": role,
                "method": str(ent.get("method") or "POST").upper(),
                "path": str(ent.get("url")),
                "fields": [str(x) for x in (ent.get("fields") or [])],
                "note": str(spec.get("note") or ""),
                "product": key,
            })
    return out


def _surface_origin(surface: Optional[Dict[str, Any]]) -> str:
    # 归一化后的 surface 里 routes/forms 都是相对路径，origin 只能从 target 取；
    # 取不到时不要退回相对路径——相对 URL 交给 http client 会拼成 `:///x`
    # 或者直接 status=0，整轮爆破白烧（P1 验证时踩到）。
    t = str((surface or {}).get("target") or "").strip()
    p = urlparse(t)
    if p.scheme and p.netloc:
        return "%s://%s" % (p.scheme, p.netloc)
    for r in (surface or {}).get("routes") or []:
        url = str((r or {}).get("url") or "")
        p = urlparse(url)
        if p.scheme and p.netloc:
            return "%s://%s" % (p.scheme, p.netloc)
    for f in (surface or {}).get("forms") or []:
        url = str((f or {}).get("action") or "")
        p = urlparse(url)
        if p.scheme and p.netloc:
            return "%s://%s" % (p.scheme, p.netloc)
    return ""


def known_targets(surface: Optional[Dict[str, Any]], product: str,
                  limit: int = 4) -> List[Dict[str, Any]]:
    """把知识库入口转成绝对 URL 的登录目标（后备台优先，便于先拿高权限会话）。"""
    origin = _surface_origin(surface)
    out: List[Dict[str, Any]] = []
    _entries = list(entries_for(product))
    _entries.sort(key=lambda e: (
        0 if "admin" in str(e.get("role") or "").lower() else 1,
        0 if any("pass" in str(f).lower() for f in (e.get("fields") or [])) else 1,
    ))
    for ent in _entries:
        if len(out) >= limit:
            break
        if not origin:
            # 拿不到 origin 时宁可不给候选，也不要给相对路径
            continue
        url = urljoin(origin + "/", ent["path"].lstrip("/"))
        fields = [str(x) for x in (ent.get("fields") or []) if str(x).strip()]
        nxt = {
            "url": url,
            "method": ent["method"],
            "fields": fields,
            "source": "login-surface:%s/%s" % (ent.get("product"), ent.get("role")),
            "role": ent.get("role"),
        }
        # 字段名直接来自知识库：spray 的默认 username/password 对 chanzhi
        # （account/password）是错的，不填这两个键会整轮打空。
        if fields:
            nxt["user_field"] = next(
                (f for f in fields if f.lower() in
                 ("user", "username", "uname", "name", "account", "email", "login", "uid", "log")), "")
            nxt["pass_field"] = next(
                (f for f in fields if f.lower() in
                 ("pass", "password", "passwd", "pwd", "userpass", "secret")), "")
        out.append(nxt)
    out.sort(key=lambda t: 0 if t.get("role") == "back" else 1)
    return out[:limit]


def merge_targets(existing: List[Dict[str, Any]],
                  known: List[Dict[str, Any]],
                  limit: int = 4) -> List[Dict[str, Any]]:
    """已知入口优先、去重（按 path 比较），再补启发式结果。"""
    def _path(u: str) -> str:
        return urlparse(str(u or "")).path or "/"

    out: List[Dict[str, Any]] = []
    seen = set()
    for t in list(known) + list(existing):
        p = _path(str(t.get("url") or ""))
        if p in seen:
            continue
        seen.add(p)
        out.append(t)
        if len(out) >= limit:
            break
    return out
