# -*- coding: utf-8 -*-
"""目标指纹（Layer 1）：同一会话可能先后打多个靶场，事实/证据必须按目标隔离。

2026-12-05 事故：`lab21824` 与 `lab26506` 的事实文件同名，且旧 facts 里没有
目标字段，26506 起跑时把 21824 的入口当成"已知入口"，confirm 直接打 502。

指纹 = `scheme://host:port`（默认端口归一化），既用于 facts 文件命名，
也用于 `_find_goal_artifact` 的来源校验。
"""
from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}


def target_fingerprint(url: str) -> str:
    """`http://h:8080/x?y` → `http://h:8080`；解析失败返回空串。"""
    raw = str(url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    try:
        u = urlsplit(raw)
    except Exception:  # noqa: BLE001
        return ""
    scheme = (u.scheme or "http").lower()
    host = (u.hostname or "").lower()
    if not host:
        return ""
    port = u.port or _DEFAULT_PORTS.get(scheme, 0)
    return f"{scheme}://{host}:{port}" if port else f"{scheme}://{host}"


def slug(fp: str) -> str:
    """指纹 → 文件名安全片段：`http://127.0.0.1:28935` → `http_127.0.0.1_28935`。"""
    text = str(fp or "").strip()
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text)[:80] or ""


def same_target(a: str, b: str) -> bool:
    """两个 URL/指纹是否指向同一目标（端口不同视为不同目标）。"""
    fa, fb = target_fingerprint(a), target_fingerprint(b)
    return bool(fa) and fa == fb


def target_from_goal(goal: str) -> str:
    """从目标描述里取第一个 URL 的指纹（`对 http://x:1/ 做渗透` → `http://x:1`）。"""
    text = str(goal or "")
    m = re.search(r"https?://[^\s，。；;）)】\]\"'<>]+", text)
    return target_fingerprint(m.group(0)) if m else ""


def is_same_or_child(url: str, fp: str) -> bool:
    """url 是否属于该目标指纹（用于证据来源校验）。"""
    return same_target(url, fp) if fp else True
