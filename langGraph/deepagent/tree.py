# -*- coding: utf-8 -*-
"""审计树：把源码审计/事实整理成可覆盖账本，驱动确定性任务。

树是惰性扩展的：只有新事实才追加节点；coverage 用节点 id 记账。
所有函数纯 Python，不调用 LLM；一次构建毫秒级。
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


_SINK_PARAM_DEFAULTS = {
    "file_read": ["file", "path", "filename", "download"],
    "unserialize": ["data", "serialize", "payload"],
    "deser": ["data", "serialize", "payload"],
    "exec": ["cmd", "command", "exec"],
    "cmdi": ["cmd", "command"],
    "sqli": ["id", "q", "keyword", "search"],
    "upload": ["file", "upload"],
    "ssrf": ["url", "target", "host"],
    "xxe": ["xml", "data"],
}


def _bind_sink_params(tree):
    """给每个 sink 预设一个该类型最常见的参数名，供 probe_param 定向验证。"""
    for s in tree.get("sinks") or []:
        if not s.get("param"):
            vals = _SINK_PARAM_DEFAULTS.get(str(s.get("kind") or "")) or ["id", "q"]
            s["param"] = vals[0]
    return tree


_STATES = ("untested", "unverified", "covered", "refuted", "unreachable")
_DATA_DIR = os.path.join(os.path.dirname(__file__), "data", "sessions")


def _sid(state: Any) -> str:
    return str(getattr(state, "session_id", "") or "default")


def _origin(state: Any) -> str:
    m = re.search(r"https?://[^\s'\"<>)\]]+", str(getattr(state, "current_goal", "") or ""))
    if not m:
        return ""
    from urllib.parse import urlparse
    u = urlparse(m.group(0).rstrip(".,;)"))
    return f"{u.scheme}://{u.netloc}"


def _parse_action(item: Any, default_auth: bool = False) -> tuple[str, str, bool]:
    """兼容 dict / dict-repr / 'GET /path' 三种来源格式；返回 (method, path, auth)。"""
    if isinstance(item, dict):
        return (str(item.get("method") or "GET").upper(),
                str(item.get("path") or item.get("url") or ""),
                bool(item.get("auth", default_auth)))
    t = str(item or "").strip()
    if t.startswith("{"):
        mm = re.search(r"'method':\s*'([A-Za-z]+)'", t)
        mp = re.search(r"'path':\s*'([^']+)'", t) or re.search(r"'url':\s*'([^']+)'", t)
        ma = re.search(r"'auth':\s*(True|False|true|false)", t)
        auth = (ma.group(1).lower() == "true") if ma else default_auth
        if mm and mp:
            return mm.group(1).upper(), mp.group(1), auth
        return "GET", "", auth
    m = re.match(r"^\s*(GET|POST)\s+(\S+)", t)
    return (m.group(1), m.group(2), default_auth) if m else ("GET", "", default_auth)


def build_tree(state: Any, audit: Optional[Dict[str, Any]] = None,
               extra_entries: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    audit = audit or {}
    origin = _origin(state)
    tree: Dict[str, Any] = {"version": str(audit.get("version") or ""),
                            "assets": [{"id": "A1", "kind": "source", "target": str(audit.get("target") or "")}],
                            "entries": [], "params": [], "sinks": [], "chains": [],
                            "coverage": {}}
    seen = set()

    def _add_entry(method: str, path: str, auth: bool) -> Optional[str]:
        if not path.startswith("/"):
            return None
        key = f"{method} {path}"
        if key in seen:
            return None
        seen.add(key)
        eid = f"E{len(tree['entries']) + 1}"
        tree["entries"].append({"id": eid, "method": method, "path": path,
                                "auth": bool(auth), "params": [],
                                "depends_on": [],
                                "source": "audit" if auth is False else "audit"})
        tree["coverage"][eid] = "unverified"
        return eid

    for item in audit.get("unauth_actions") or []:
        m, p, a = _parse_action(item, default_auth=False)
        _add_entry(m, p, auth=a)
    # 已鉴权 action 也要进树：否则 /api/list、/api/update 这类"登录后才可打"的
    # 链路端点永远不可见，planner 只能围着未鉴权入口打转（26872 实测）。
    for item in audit.get("actions") or []:
        if not isinstance(item, dict):
            continue
        m = str(item.get("method") or "GET").upper()
        p = str(item.get("path") or "")
        if p:
            _add_entry(m, p, auth=bool(item.get("auth", True)))
    for item in extra_entries or []:
        _add_entry(str(item.get("method") or "GET").upper(), str(item.get("path") or ""),
                   bool(item.get("auth", True)))

    for s in audit.get("sinks") or []:
        if isinstance(s, dict):
            sid = f"S{len(tree['sinks']) + 1}"
            kind = str(s.get("kind") or "sink")
            file = str(s.get("file") or "")
            param = str(s.get("param") or "")
            sink = {"id": sid, "kind": kind, "file": file, "param": param,
                    "param_source": str(s.get("param_source") or ""),
                    "guard": str(s.get("guard") or ""),
                    "snippet": str(s.get("snippet") or "")[:200],
                    "reachable": True, "depends_on": []}
        else:
            txt = str(s)
            m_kind = re.match(r"^([a-z_]+):", txt)
            f = re.search(r"([\w./-]+\.php(?::\d+)?)", txt)
            sid = f"S{len(tree['sinks']) + 1}"
            sink = {"id": sid, "kind": (m_kind.group(1) if m_kind else "sink"),
                    "file": (f.group(1) if f else txt[:80]),
                    "param": "", "param_source": "", "guard": "",
                    "snippet": "", "reachable": True, "depends_on": []}
        tree["sinks"].append(sink)
        tree["coverage"][sid] = "untested"

    # 反序列化/危险 sink（audit.deser）单独登记，kind 保留 unserialize，
    # 供 planner 生成"写入→触发"存储型链路提示。
    _seen_sink = {str(s.get("file") or "") for s in tree["sinks"]}
    for d in audit.get("deser") or []:
        if not isinstance(d, dict):
            continue
        f = str(d.get("file") or "")
        if not f or f in _seen_sink:
            continue
        _seen_sink.add(f)
        sid = f"S{len(tree['sinks']) + 1}"
        tree["sinks"].append({"id": sid, "kind": "unserialize", "file": f,
                              "param": str(d.get("param") or ""),
                              "param_source": "", "guard": "",
                              "snippet": str(d.get("snippet") or "")[:200],
                              "reachable": True, "depends_on": []})
        tree["coverage"][sid] = "untested"

    # 依赖边：sink 依赖同文件 stem 的入口；入口之间无依赖
    for sink in tree["sinks"]:
        _stem = str(sink.get("file") or "").split("/")[-1].split(".")[0].lower()
        for e in tree["entries"]:
            if _stem and _stem in str(e.get("path") or "").lower():
                sink["depends_on"] = [e["id"]]
                break

    for line in audit.get("route_lines") or []:
        m = re.match(r"^\s*([A-Za-z/]+)\s+(\S+)", str(line))
        if m:
            _add_entry(m.group(1).upper(), m.group(2), auth=True)

    for ch in audit.get("chains") or [] if isinstance(audit.get("chains"), list) else []:
        tree["chains"].append(dict(ch))
    return tree


def save(sid: str, tree: Dict[str, Any]) -> str:
    os.makedirs(_DATA_DIR, exist_ok=True)
    p = os.path.join(_DATA_DIR, f"{sid}.tree.json")
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(tree, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)
    return p


def load(sid: str) -> Dict[str, Any]:
    p = os.path.join(_DATA_DIR, f"{sid}.tree.json")
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def next_tasks(tree: Dict[str, Any], origin: str = "", limit: int = 4) -> List[Dict[str, Any]]:
    """按固定优先级给出确定性任务：未鉴权入口 → sink 验证 → 已 refuted 不再排。"""
    if not tree:
        return []
    out: List[Dict[str, Any]] = []
    _bind_sink_params(tree)
    for e in tree.get("entries") or []:
        if len(out) >= max(1, limit // 2):
            break
        if e.get("auth") is False and (tree.get("coverage") or {}).get(e["id"]) in ("unverified", "untested"):
            path = e.get("path") or "/"
            url = (origin.rstrip("/") + path) if origin else path
            out.append({"tool": "http_request",
                        "arguments": {"method": e.get("method") or "GET", "url": url, "session": "anon"},
                        "description": f"覆盖树：未鉴权入口 {e.get('method')} {path}",
                        "priority": 6, "tree_id": e["id"]})
    for s in tree.get("sinks") or []:
        if len(out) >= limit:
            break
        if (tree.get("coverage") or {}).get(s.get("id")) not in ("untested", "unverified") or not s.get("param"):
            continue
        _deps = [d for d in (s.get("depends_on") or []) if (tree.get("coverage") or {}).get(d) != "covered"]
        if _deps:
            continue
        _stem = str(s.get("file") or "").split("/")[-1].split(".")[0].lower()
        _path = ""
        for e in tree.get("entries") or []:
            _ep = str(e.get("path") or "").lower()
            if _stem and _stem in _ep:
                _path = e["path"]
                break
        _url = (origin.rstrip("/") + _path) if (origin and _path) else ((origin.rstrip("/") + "/") if origin else "/")
        out.append({"tool": "probe_param",
                    "arguments": {"url": _url, "param": s["param"]},
                    "description": f"覆盖树：sink 定向验证 {s.get('file')}（{s.get('kind')}@{s['param']}）"
                                   + (f"；参数来源 {s.get('param_source')}" if s.get("param_source") else ""),
                    "priority": 5, "tree_id": s["id"]})
    return out


def update_coverage(tree: Dict[str, Any], results: List[Any]) -> int:
    """按 (method,path) 与 param 回写覆盖状态；返回变化条数。"""
    if not tree:
        return 0
    changed = 0
    cov = tree.setdefault("coverage", {})
    by_key = {f"{(e.get('method') or 'GET').upper()} {e.get('path')}": e for e in tree.get("entries") or []}
    idx = {}
    for item in results or []:
        if not isinstance(item, dict):
            continue
        t = item.get("task") or {}
        args = t.get("arguments") or {}
        m = str(args.get("method") or "GET").upper()
        u = str(args.get("url") or "")
        try:
            if u.startswith("http"):
                from urllib.parse import urlparse
                u = urlparse(u).path or "/"
        except Exception:
            pass
        key = f"{m} {u}"
        e = by_key.get(key)
        ok = bool(item.get("success"))
        _tool = str(t.get("tool") or "")
        _out_txt = json.dumps(item.get("output"), ensure_ascii=False) if isinstance(item.get("output"), (dict, list)) else str(item.get("output") or "")
        if e:
            if ok:
                new = "covered"
            elif "unreachable" in _out_txt or "10061" in _out_txt or "拒绝" in _out_txt:
                new = "unreachable"
            else:
                new = "unverified"
            if cov.get(e["id"]) != new:
                cov[e["id"]] = new
                changed += 1
        if _tool == "probe_param":
            _low = _out_txt.lower()
            _refuted = any(k in _low for k in ("no_diff", "无差异", "refut", '"same"'))
            _covered = any(k in _low for k in ("different", "差异", "hit", "confirmed"))
            for s_ in tree.get("sinks") or []:
                if s_.get("param") and s_["param"] in _out_txt and (tree.get("coverage") or {}).get(s_["id"]) == "untested":
                    tree.setdefault("coverage", {})[s_["id"]] = "covered" if _covered else ("refuted" if _refuted else "unverified")
                    changed += 1
        out = item.get("output")
        txt = json.dumps(out, ensure_ascii=False) if isinstance(out, (dict, list)) else str(out or "")
        m = re.search(r"[\"']?(?:param|name)[\"']?\s*[:=]\s*[\"']?([A-Za-z_][\w-]{1,30})", txt)
        if m:
            pname = m.group(1)
            for s in tree.get("sinks") or []:
                if not s.get("param"):
                    s["param"] = pname
                    idx[s["id"]] = pname
                    changed += 1
    return changed


def render_hint(tree: Dict[str, Any], max_chars: int = 600) -> str:
    if not tree:
        return ""
    cov = tree.get("coverage") or {}
    entries = tree.get("entries") or []
    un = [f"{e['method']} {e['path']}" for e in entries if cov.get(e["id"]) in ("untested", "unverified")]
    sinks = [s for s in tree.get("sinks") or [] if cov.get(s["id"]) == "untested"]
    if not un and not sinks:
        return ""
    txt = (f"覆盖树：入口 {len(entries)}（未覆盖 {len(un)}）；sink {len(tree.get('sinks') or [])}"
           f"（未验证 {len(sinks)}）\n未覆盖入口：{'；'.join(un[:6]) or '无'}")
    if sinks:
        txt += "\n未验证 sink：" + "；".join(
            f"{s.get('kind')}@{s.get('file')}"
            + (f"[{s.get('param_source')}]" if s.get("param_source") else "")
            + (f" 片段:{s.get('snippet')[:80]}" if s.get("snippet") else "")
            for s in sinks[:4])
    return txt[:max_chars]


def blockers(tree: Dict[str, Any]) -> List[Dict[str, str]]:
    """返回“需要用户提供信息才能推进”的树节点（供 planner 转成卡点提问）。"""
    out: List[Dict[str, str]] = []
    cov = tree.get("coverage") or {}
    for e in tree.get("entries") or []:
        if e.get("auth") and cov.get(e["id"]) in ("unverified", "untested"):
            out.append({"node": e["id"], "kind": "auth",
                        "text": f"{e.get('method')} {e.get('path')} 需要登录/会话才能覆盖"})
        if len(out) >= 2:
            break
    for s_ in tree.get("sinks") or []:
        if cov.get(s_["id"]) == "untested" and not s_.get("param"):
            _deps = s_.get("depends_on") or []
            if _deps and cov.get(_deps[0]) != "covered":
                continue
            out.append({"node": s_["id"], "kind": "param",
                        "text": f"sink {s_.get('file')} 缺少参数名，无法定向验证"})
        if len(out) >= 2:
            break
    return out[:2]


_DESER_KINDS = {"unserialize", "deser", "deserialization", "phar"}


def _sink_rank(s: dict) -> int:
    f = str((s or {}).get("file") or "").lower()
    if f.startswith("app/") or "/controller/" in f:
        return 0
    return 2 if "vendor/" in f else 1


def render_chain_hint(tree: Dict[str, Any], max_chars: int = 420) -> str:
    """存储型 sink 的写入→触发候选边（确定性，不带目标特定字面量）。"""
    if not isinstance(tree, dict):
        return ""
    sinks = sorted([s for s in (tree.get("sinks") or [])
                    if str(s.get("kind") or "").lower() in _DESER_KINDS], key=_sink_rank)
    if not sinks:
        return ""
    entries = [e for e in (tree.get("entries") or []) if isinstance(e, dict)]
    if not entries:
        return ""
    s0 = sinks[0]
    file = str(s0.get("file") or "")
    ctrl = file.split("/")[-1].split(".")[0].lower() if file else ""
    scoped = [e for e in entries if ctrl and ctrl in str(e.get("path") or "").lower()]
    scope = scoped or entries
    writes = [e for e in scope if str(e.get("method") or "").upper() in ("POST", "PUT", "PATCH")]
    reads = [e for e in scope if str(e.get("method") or "").upper() == "GET"]
    if not (writes and reads):
        return ""

    def _wscore(e):
        p = str(e.get("path") or "").lower()
        s = 0
        for k in ("update", "save", "add", "create", "edit", "upload", "write", "import"):
            if k in p:
                s += 3
        for bad in ("login", "logout", "register", "signup"):
            if bad in p:
                s -= 5
        return s

    def _rscore(e):
        p = str(e.get("path") or "").lower()
        s = 0
        for k in ("list", "detail", "info", "index", "view", "read", "get"):
            if k in p:
                s += 2
        for bad in ("login", "logout", "test"):
            if bad in p:
                s -= 4
        return s

    w = sorted(writes, key=_wscore, reverse=True)[0]
    r = sorted(reads, key=_rscore, reverse=True)[0]
    return ("\n【存储型 sink 链】" + f"{file} 含反序列化 sink；"
            f"写入边候选 {w.get('method')} {w.get('path')}（字段名以源码 post()/input() 为准），"
            f"触发边候选 {r.get('method')} {r.get('path')}；先带有效会话按写入→触发顺序验证，"
            "写入成功不等于利用成功，要看到触发端的新证据。\n")[:max_chars]



def stored_chain_step(tree: Dict[str, Any], origin: str = "") -> Dict[str, Any]:
    """存储型 sink 链的确定性四元组：源码包 / 写入边 / 触发边 / 字段候选。"""
    if not isinstance(tree, dict):
        return {}
    sinks = sorted([s for s in (tree.get("sinks") or [])
                    if str(s.get("kind") or "").lower() in _DESER_KINDS], key=_sink_rank)
    entries = [e for e in (tree.get("entries") or []) if isinstance(e, dict)]
    if not (sinks and entries):
        return {}
    # 优先选"控制器名出现在入口路径里"的 sink（如 Api.php ↔ /api/*），
    # 避免拿 vendor 里的示例反序列化当主链。
    _paths = " ".join(str(e.get("path") or "").lower() for e in entries)
    _scoped = [s for s in sinks
               if str(s.get("file") or "").split("/")[-1].split(".")[0].lower() in _paths]
    s0 = (_scoped or sinks)[0]
    file = str(s0.get("file") or "")
    ctrl = file.split("/")[-1].split(".")[0].lower() if file else ""
    scoped = [e for e in entries if ctrl and ctrl in str(e.get("path") or "").lower()]
    scope = scoped or entries
    writes = [e for e in scope if str(e.get("method") or "").upper() in ("POST", "PUT", "PATCH")]
    reads = [e for e in scope if str(e.get("method") or "").upper() == "GET"]
    if not (writes and reads):
        return {}

    def _w(e):
        p = str(e.get("path") or "").lower()
        s = sum(3 for k in ("update", "save", "add", "create", "edit", "write", "import") if k in p)
        return s - sum(5 for k in ("login", "logout", "register", "signup") if k in p)

    def _r(e):
        p = str(e.get("path") or "").lower()
        s = sum(2 for k in ("list", "detail", "info", "index", "view", "read", "get") if k in p)
        return s - sum(4 for k in ("login", "logout", "test") if k in p)

    w = sorted(writes, key=_w, reverse=True)[0]
    r = sorted(reads, key=_r, reverse=True)[0]
    wpath = str(w.get("path") or "")
    fname = wpath.rstrip("/").split("/")[-1]
    org = str(origin or "").rstrip("/")

    def _abs(p):
        p = str(p or "")
        return org + p if (org and p.startswith("/")) else p

    field = str(s0.get("param") or "").strip() or "data"
    src = str(tree.get("source") or "")
    if not src:
        for _a in tree.get("assets") or []:
            if isinstance(_a, dict) and _a.get("target"):
                src = str(_a.get("target"))
                break
    return {"source": src, "sink_file": file,
            "write_url": _abs(wpath), "write_method": str(w.get("method") or "POST").upper(),
            "trigger_url": _abs(str(r.get("path") or "")), "func": fname, "field": field}


def write_urls(sid: str = "", url: str = "", limit: int = 80) -> List[str]:
    """返回当前目标所有可写边 URL。

    优先用本会话的树；会话号缺失时按目标 host 在最近落盘的树里找
    （2026-12-13 25421：会话号取空 → 只读 default 树 → 写守卫静默放行）。
    """
    out: List[str] = []
    t = load(sid) if sid else {}
    if t:
        step = stored_chain_step(t)
        if step.get("write_url"):
            out.append(str(step["write_url"]))
        return out
    host = ""
    try:
        host = (urlparse(str(url or "")).netloc or "").lower()
    except Exception:  # noqa: BLE001
        host = ""
    try:
        names = sorted(
            (os.path.join(_DATA_DIR, n) for n in os.listdir(_DATA_DIR) if n.endswith(".tree.json")),
            key=lambda p: os.path.getmtime(p), reverse=True)
    except Exception:  # noqa: BLE001
        return out
    for p in names[:limit]:
        try:
            with open(p, encoding="utf-8") as f:
                cand = json.load(f)
            target = str(cand.get("target") or "")
            if not target:
                for _a in cand.get("assets") or []:
                    if isinstance(_a, dict) and _a.get("target"):
                        target = str(_a["target"])
                        break
            if host and target:
                try:
                    if (urlparse(target).netloc or "").lower() != host:
                        continue
                except Exception:  # noqa: BLE001
                    pass
            step = stored_chain_step(cand)
            w = str(step.get("write_url") or "")
            if w and w not in out:
                out.append(w)
        except Exception:  # noqa: BLE001
            continue
    return out
