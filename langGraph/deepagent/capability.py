# -*- coding: utf-8 -*-
"""能力台账（Strix 式）：从现有状态派生"已具备能力"和"信息缺口"。

不做目标特判：只看 facts 的结构字段（入口/参数/会话/源码/目标物）。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import urlparse

_LOGIN_RE = re.compile(r"(login|signin|sign-in|auth|session)", re.I)
_WRITE_RE = re.compile(r"(update|save|upload|edit|create|write|import)", re.I)


def _origin(state: Any) -> str:
    m = re.search(r"https?://[^\s'\"<>)\]]+", str(getattr(state, "current_goal", "") or ""))
    if not m:
        return ""
    u = urlparse(m.group(0))
    return f"{u.scheme}://{u.netloc}"


def _surf(state: Any) -> Dict[str, Any]:
    pl = getattr(state, "planner", None)
    surf = getattr(pl, "surface", None)
    if surf is None:
        surf = {}
    if hasattr(surf, "to_dict"):
        try:
            return surf.to_dict() or {}
        except Exception:  # noqa: BLE001
            return {}
    return dict(surf) if isinstance(surf, dict) else {}


def collect(state: Any) -> Dict[str, Dict[str, Any]]:
    """返回 {能力: {evidence, source}}；每轮重算，避免状态漂移。"""
    pl = getattr(state, "planner", None)
    caps: Dict[str, Dict[str, Any]] = {}
    sess = getattr(pl, "auth_session", None)
    if isinstance(sess, dict) and (sess.get("cookie") or sess.get("verified") or sess.get("url")):
        caps["session"] = {"evidence": str(sess.get("cookie") or sess.get("url") or "")[:120],
                           "source": "auth_session"}
    sa = getattr(pl, "source_audit", None) or {}
    if isinstance(sa, dict) and (sa.get("sinks") or sa.get("unauth_actions") or sa.get("version")):
        caps["source"] = {"evidence": f"v{sa.get('version') or '?'} sinks={len(sa.get('sinks') or [])}",
                          "source": "source_audit"}
    artifact = (getattr(pl, "goal_artifact", None) or {})
    if isinstance(artifact, dict) and artifact.get("token"):
        caps["artifact"] = {"evidence": str(artifact.get("token"))[:40], "source": "goal_artifact"}
    surf = _surf(state)
    entries = surf.get("entries") or []
    if not entries and isinstance(surf.get("urls"), list):
        entries = [{"url": u} for u in surf["urls"]]
    with_params = []
    for e in entries if isinstance(entries, list) else []:
        if not isinstance(e, dict):
            continue
        params = e.get("params") or (e.get("query") or {}).keys() if isinstance(e.get("query"), dict) else e.get("params") or []
        if params:
            with_params.append((e, list(params)))
    if with_params:
        caps["entry_params"] = {"evidence": str(len(with_params)) + " entries with params",
                                "source": "prescan"}
    leaked = getattr(pl, "leaked_creds", None) or []
    if leaked:
        caps["credentials"] = {"evidence": f"{len(leaked)} leaked creds", "source": "cred_leak"}
    return caps


def gaps(state: Any) -> List[Dict[str, str]]:
    """按优先级给出信息缺口；每项 {kind, reason, url, param, tool}。"""
    pl = getattr(state, "planner", None)
    caps = collect(state)
    out: List[Dict[str, str]] = []
    origin = _origin(state)
    sa = getattr(pl, "source_audit", None) or {}
    surf = _surf(state)
    entries = surf.get("entries") or []
    # 1) 源码缺口：facts 里出现过源码包 URL（压缩包/源码目录），但没完成审计
    #    不预设文件名，只按 URL 的扩展名/关键词识别（通用规则）
    _archive_re = re.compile(r"(https?://[^\s'\"<>]+?\.(?:zip|tar\.gz|tgz|tar|rar|7z))(?:[?\s'\"<>]|$)", re.I)
    _src_key_re = re.compile(r"(https?://[^\s'\"<>]+?(?:/www|/src|/source|/backup|/wwwroot)[^\s'\"<>]*)", re.I)
    src_url = ""
    for f in (getattr(pl, "facts", None) or []):
        txt = str(f)
        m = _archive_re.search(txt) or _src_key_re.search(txt)
        if m:
            src_url = m.group(1)
            break
    if src_url and "source" not in caps:
        out.append({"kind": "source", "reason": f"已发现源码包/源码地址但未完成审计：{src_url[:120]}",
                    "tool": "http_request", "url": src_url, "param": ""})
    # 2) 参数可控性缺口：有参数、但没有任何 probe 证据
    has_probe = False
    for f in (getattr(pl, "facts", None) or []):
        if "probe_param" in str(f) or "param_effective" in str(f):
            has_probe = True
            break
    def _abs(u: str) -> str:
        u = str(u or "")
        if u.startswith("/"):
            return origin + u
        return u if u.startswith("http") else ""

    if not has_probe:
        found = False
        for e in entries if isinstance(entries, list) else []:
            if not isinstance(e, dict):
                continue
            params = e.get("params") or e.get("query") or []
            if isinstance(params, dict):
                params = list(params.keys())
            if not params:
                continue
            url = _abs(e.get("url") or e.get("path") or "")
            if not url:
                continue
            out.append({"kind": "param", "reason": f"参数 {params[0]} 未验证可控性",
                        "tool": "probe_param", "url": url, "param": str(params[0])})
            found = True
            break
        if not found:
            # surface_facts 的实际形态：forms[{action,method,params}] + 全局 params
            for f in (surf.get("forms") or []) if isinstance(surf, dict) else []:
                if not isinstance(f, dict) or not f.get("params"):
                    continue
                url = _abs(f.get("action") or "")
                if not url and entries:
                    first = entries[0] if isinstance(entries[0], dict) else {}
                    url = _abs(first.get("url") or first.get("path") or "")
                if not url:
                    continue
                out.append({"kind": "param", "reason": f"表单参数 {f['params'][0]} 未验证可控性",
                            "tool": "probe_param", "url": url, "param": str(f["params"][0])})
                found = True
                break
        if not found and isinstance(surf, dict) and surf.get("params") and entries:
            first = entries[0] if isinstance(entries[0], dict) else {}
            url = _abs(first.get("url") or first.get("path") or "")
            if url:
                out.append({"kind": "param", "reason": f"参数 {surf['params'][0]} 未验证可控性",
                            "tool": "probe_param", "url": url, "param": str(surf["params"][0])})
    # 3) 会话缺口：有登录入口、但无有效会话
    if "session" not in caps:
        for e in entries if isinstance(entries, list) else []:
            if not isinstance(e, dict):
                continue
            path = str(e.get("url") or e.get("path") or "")
            if _LOGIN_RE.search(path):
                _lc = getattr(pl, "leaked_creds", None) or []
                out.append({"kind": "session",
                            "reason": ("存在登录入口但无有效会话；已有泄露凭据，可直接 cred_spray 验证"
                                       if _lc else "存在登录入口但无有效会话"),
                            "tool": "cred_spray" if _lc else "", "url": path, "param": ""})
                break
    return out[:3]


def render_hint(gaps: List[Dict[str, str]], max_chars: int = 400) -> str:
    if not gaps:
        return ""
    lines = ["信息缺口（优先补，最多 1 条缺口任务/轮）："]
    for g in gaps[:3]:
        lines.append(f"- {g.get('kind')}: {g.get('reason')} | 建议工具 {g.get('tool') or '—'}")
    return "\n".join(lines)[:max_chars]


def gap_tasks(state: Any) -> List[Dict[str, Any]]:
    """把最高优先级缺口落成 1 条确定性任务（返回 [] 表示无需注入）。"""
    for g in gaps(state):
        if g.get("kind") == "param" and g.get("url") and g.get("param"):
            return [{"tool": "probe_param",
                     "arguments": {"url": g["url"], "param": g["param"]},
                     "description": f"能力台账：补参数可控性 {g['param']}",
                     "priority": 6, "cap_gap": "param"}]
        if g.get("kind") == "source" and g.get("url"):
            return [{"tool": "http_request",
                     "arguments": {"method": "GET", "url": g["url"], "session": "anon"},
                     "description": "能力台账：补源码审计",
                     "priority": 6, "cap_gap": "source"}]
    return []
