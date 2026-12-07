"""攻击面事实层：把预扫种子与 http_surface 结果归一成"可引用的事实"。

这里只回答「有什么」：路由 / 表单 / 参数 / 技术栈 / 软404 基线 / 证据。
场景标签与利用链由 Planner(LLM) 从这些事实上总结，服务端只做可追溯性校验
（见 docs/attack-surface-chain-plan.md 附录 C）——不要在 facts 里写"这是后台
弱口令"之类的判断，否则又回到规则硬编码。

统一结构::

    {
      "target": "http://host:port/",
      "title": "", "server": "", "powered_by": "", "generator": "",
      "tech": ["Nginx:1.14.2", ...],
      "grammar": "query(?m=&f=)",
      "soft404": {"known": true, "baseline": 20786, "note": "..."},
      "routes": [{"url","method","status","size","existence","source","note"}],
      "forms": [{"action","method","params"}],
      "params": ["m", "f", ...],
      "modules": ["user", "book"],
      "notes": ["22/tcp ssh OpenSSH ..."],
      "stats": {"routes": 12, "real": 3, "soft": 7, "unknown": 2, "forms": 2},
    }

存在性 `existence` 三态：
- ``real``   已确认可达（http_surface.verified_entries / 预扫"可达入口"）；
- ``soft``   命中疑似软404 兜底页（状态 200 但长度≈基线）；
- ``unknown`` 只有枚举值，未验证。
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from . import param_hunt

# 事实条数上限（防止一个宽泛匹配站把提示词撑爆；调用方可再截字符数）
MAX_ROUTES = 160
MAX_FORMS = 24
MAX_TECH = 24
MAX_NOTES = 24
MAX_EVIDENCE = 40

# 归一后 route 的排序权重：真的在前，未验证其次，疑似兜底页最后
_EXISTENCE_RANK = {"real": 0, "unknown": 1, "soft": 2}

_DIR_RE = re.compile(r"^(/\S*?)\s*\[(\d{3})\]", re.M)
_ENDPOINT_RE = re.compile(r"端点[:：]\s*(/[^\s（(]+)")
_FORM_LINE_RE = re.compile(r"表单[:：]\s*(GET|POST|PUT|DELETE)\s+(/\S*)", re.I)
_SOFT_PROBE_RE = re.compile(r"probe=(\d{3})/(\d+)")
_BASE_RE = re.compile(r"基线[:：]\s*(\d{3})\s+len=(\d+)")
_TARGET_RE = re.compile(
    r"status=(\d{3})\s+len=(\d+)\s+title=(.*?)\s+server=(\S+)\s+tech=\[(.*?)\]",
    re.S,
)
_LEN_EVIDENCE_RE = re.compile(r"len=(\d+)")


# ── 小工具 ────────────────────────────────────────────────────────────────

def _norm_url(url: str) -> str:
    """只保留 path+query，去掉 scheme/host/锚点，保证同源去重可靠。"""
    u = str(url or "").strip()
    if not u:
        return ""
    if u.startswith(("http://", "https://")):
        sp = urlsplit(u)
        u = sp.path + (("?" + sp.query) if sp.query else "")
    u = u.split("#", 1)[0]
    if not u.startswith("/"):
        u = "/" + u
    return re.sub(r"/{2,}", "/", u)


def _route_key(route: Dict[str, Any]) -> str:
    return f"{route.get('method') or 'GET'} {route.get('url') or ''}"


def _mk_route(
    url: str,
    *,
    method: str = "GET",
    status: int = 0,
    size: int = -1,
    existence: str = "unknown",
    source: str = "",
    note: str = "",
) -> Optional[Dict[str, Any]]:
    u = _norm_url(url)
    if not u:
        return None
    return {
        "url": u,
        "method": (method or "GET").upper(),
        "status": int(status or 0),
        "size": int(size if size is not None else -1),
        "existence": existence if existence in _EXISTENCE_RANK else "unknown",
        "source": str(source or "")[:40],
        "note": str(note or "")[:120],
    }


def empty_surface(target: str = "") -> Dict[str, Any]:
    return {
        "target": str(target or ""),
        "title": "",
        "server": "",
        "powered_by": "",
        "generator": "",
        "tech": [],
        "grammar": "",
        "soft404": {"known": False, "baseline": 0, "note": "", "filtered": 0},
        "routes": [],
        "forms": [],
        "params": [],
        "modules": [],
        "notes": [],
        "stats": {},
    }


def _add_route(surface: Dict[str, Any], route: Optional[Dict[str, Any]]) -> None:
    if not route:
        return
    key = _route_key(route)
    idx = {_route_key(r): i for i, r in enumerate(surface["routes"])}
    if key in idx:
        old = surface["routes"][idx[key]]
        # 保留更强的存在性结论，其余字段取新值
        if _EXISTENCE_RANK[route["existence"]] < _EXISTENCE_RANK.get(old.get("existence"), 9):
            old["existence"] = route["existence"]
        for f in ("status", "size", "note"):
            if route.get(f):
                old[f] = route[f]
        if route.get("source") and not old.get("source"):
            old["source"] = route["source"]
    else:
        surface["routes"].append(route)


def _add_unique(lst: List[str], values: Iterable[str], limit: int) -> None:
    for v in values:
        s = str(v or "").strip()
        if s and s not in lst:
            lst.append(s)
        if len(lst) >= limit:
            return


def _set_soft404(surface: Dict[str, Any], baseline: int, note: str) -> None:
    if baseline and int(baseline) > 0:
        surface["soft404"]["known"] = True
        surface["soft404"]["baseline"] = int(baseline)
    if note:
        surface["soft404"]["note"] = str(note)[:160]


# ── 预扫种子 ──────────────────────────────────────────────────────────────

def _parse_inventory(desc: str, surface: Dict[str, Any]) -> None:
    m = _BASE_RE.search(desc)
    if m:
        surface["status"] = int(m.group(1))
        surface["baseline_len"] = int(m.group(2))
    for raw in str(desc or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith(("基线:", "基线：")):
            continue
        if line.startswith("Server:"):
            surface["server"] = line.split(":", 1)[1].strip()[:60]
        elif line.startswith("X-Powered-By:"):
            surface["powered_by"] = line.split(":", 1)[1].strip()[:60]
            _add_unique(surface["tech"], [surface["powered_by"]], MAX_TECH)
        elif line.startswith("标题:"):
            surface["title"] = line.split(":", 1)[1].strip()[:120]
        elif line.startswith("generator:"):
            surface["generator"] = line.split(":", 1)[1].strip()[:60]
            _add_unique(surface["tech"], [surface["generator"]], MAX_TECH)
        elif line.startswith("Cookie:"):
            pass
        elif line.startswith("同源入口:"):
            for u in re.findall(r"(/\S+)", line.split(":", 1)[1]):
                _add_route(surface, _mk_route(u, source="inventory:html"))
        elif line.startswith("可达入口:"):
            body = line.split(":", 1)[1]
            for part in body.split("|"):
                part = part.strip()
                if not part:
                    continue
                mm = re.match(r"(/\S+?)\s+(\d{3})\s*[/／]\s*(\d+)\s*(.*)$", part)
                if not mm:
                    continue
                title = (mm.group(4) or "").strip()[:60]
                _add_route(surface, _mk_route(
                    mm.group(1), status=int(mm.group(2)),
                    size=int(mm.group(3) or -1), existence="real",
                    source="inventory:reachable", note=title,
                ))
        elif line.startswith("表单:"):
            for meth, action in _FORM_LINE_RE.findall(line):
                surface["forms"].append({
                    "action": _norm_url(action),
                    "method": meth.upper(),
                    "params": [],
                })
        elif line.startswith("表单参数:"):
            names = [x.strip() for x in re.split(r"[,，、\s]+", line.split(":", 1)[1]) if x.strip()]
            if names:
                if surface["forms"]:
                    surface["forms"][-1]["params"] = names[:12]
                _add_unique(surface["params"], names, 40)
        elif line.startswith("软404探测:"):
            mm = _SOFT_PROBE_RE.search(line)
            _set_soft404(surface, int(mm.group(2)) if mm else 0,
                         line.split(":", 1)[1].strip())
        elif line.startswith("语法族:"):
            surface["grammar"] = line.split(":", 1)[1].strip()[:60]
        elif line.startswith(("模块:", "模块：")):
            _add_unique(surface["modules"], re.split(r"[,，、\s]+", line.split(":", 1)[1]), 24)


def from_scan_seeds(seeds: List[Dict[str, Any]], target: str = "") -> Dict[str, Any]:
    """把预扫种子归一成 surface 事实（只做解析，不做筛选）。"""
    surface = empty_surface(target)
    if not isinstance(seeds, list):
        return surface
    for seed in seeds:
        if not isinstance(seed, dict):
            continue
        kind = str(seed.get("kind") or "")
        desc = str(seed.get("desc") or "")
        ev = str(seed.get("evidence") or "")
        if kind == "inventory":
            _parse_inventory(desc, surface)
        elif kind == "directory":
            m = _DIR_RE.search(desc)
            if not m:
                continue
            status = int(m.group(2))
            size_m = _LEN_EVIDENCE_RE.search(ev)
            size = int(size_m.group(1)) if size_m else -1
            _baseline = int((surface.get("soft404") or {}).get("baseline") or 0)
            soft = ("软404" in ev) or (size > 0 and _baseline
                                       and abs(size - _baseline) <= 8)
            if soft:
                # 软404 仍登记（chain 校验要能认出"同长兜底页不能证明 have"），
                # 但计入 filtered：渲染提示词时折叠，不让 253 条噪声淹没 4 条真实路由
                # （2026-11-29 实测：258 条 ffuf 结果里 253 条是同一个兜底页）。
                sf = surface.setdefault("soft404", {})
                sf["filtered"] = int(sf.get("filtered") or 0) + 1
                _add_route(surface, _mk_route(
                    m.group(1), status=status, size=size, existence="soft",
                    source="dirsearch", note="疑似软404",
                ))
                continue
            if status == 200 and not _baseline:
                # 没有软404基线时，200 无法证明路径存在（蝉知这类站点任意路径都回 200 兜底页）
                _add_route(surface, _mk_route(
                    m.group(1), status=status, size=size, existence="unknown",
                    source="dirsearch", note="未验证（缺软404基线，200 不代表存在）",
                ))
                continue
            _add_route(surface, _mk_route(
                m.group(1), status=status, size=size,
                existence="real" if status < 400 else "unknown",
                source="dirsearch", note="",
            ))
        elif kind == "endpoint":
            m = _ENDPOINT_RE.search(desc)
            if m:
                _add_route(surface, _mk_route(m.group(1), source="endpoint", note=ev[:80]))
        elif kind == "js-info":
            # JS 线索里的同源 URL 也记成未验证路由，供 LLM 参考
            for u in re.findall(r"['\"]?(/[A-Za-z0-9_./-]+\.(?:js|json|php|html|xml|mhtml))", desc):
                _add_route(surface, _mk_route(u, source="js", note="JS 线索"))
            _add_unique(surface["notes"], [desc[:140]], MAX_NOTES)
        elif kind == "tech":
            _add_unique(surface["tech"], [desc.split("[")[0].strip()], MAX_TECH)
        elif kind == "target-info":
            m = _TARGET_RE.search(desc)
            if m:
                surface["baseline_len"] = int(m.group(2))
                if not surface["title"]:
                    surface["title"] = m.group(3).strip()[:120]
                surface["server"] = surface["server"] or m.group(4).strip()[:60]
                for t in re.split(r"[,，]\s*", m.group(5)):
                    _add_unique(surface["tech"], [t.strip()], MAX_TECH)
        elif kind in ("port", "subdomain", "dns-record", "historical-url"):
            _add_unique(surface["notes"], [f"[{kind}] {desc[:120]}"], MAX_NOTES)
    surface["stats"] = stats(surface)
    return surface


# ── http_surface 结果 ────────────────────────────────────────────────────

def from_tool_result(result: Dict[str, Any], target: str = "") -> Dict[str, Any]:
    """归一 http_surface 工具返回值（`mcp/executors/http_client.py:392`）。"""
    surface = empty_surface(target or str((result or {}).get("url") or ""))
    if not isinstance(result, dict) or not result.get("ok"):
        return surface
    surface["status"] = int(result.get("status") or 0)
    surface["len"] = int(result.get("len") or 0)
    surface["server"] = str(result.get("server") or "")[:60]
    surface["powered_by"] = str(result.get("powered_by") or "")[:60]
    surface["title"] = str(result.get("title") or "")[:120]
    surface["generator"] = str(result.get("generator") or "")[:60]
    surface["grammar"] = str(result.get("grammar") or "")[:60]
    _add_unique(surface["tech"], [x for x in (surface["server"], surface["powered_by"],
                                             surface["generator"]) if x], MAX_TECH)
    if result.get("soft_404"):
        _set_soft404(surface, int(result.get("len") or 0),
                     str(result.get("soft_404_note") or ""))
    for ent in (result.get("entries") or [])[:MAX_ROUTES]:
        _add_route(surface, _mk_route(str(ent), source="surface:html"))
    for ver in (result.get("verified_entries") or [])[:MAX_ROUTES]:
        if isinstance(ver, dict):
            _add_route(surface, _mk_route(
                str(ver.get("url") or ""), status=int(ver.get("status") or 0),
                size=int(ver.get("len") or -1), existence="real",
                source="surface:verified", note=str(ver.get("title") or "")[:60],
            ))
    # 取资源类入口：从认证后的页面抽出来的链接，按"真实存在"记账，
    # 后续 param_hunt 以它为参数矩阵的输入（判定见 param_hunt.looks_like_action）。
    for act in (result.get("actions") or [])[:MAX_ROUTES]:
        if not isinstance(act, dict) or not act.get("url"):
            continue
        _url = str(act.get("url") or "")
        try:
            _sp = urlsplit(_url)
            _note = (str(act.get("label") or "")
                     or _action_note(_sp.query, _sp.path))[:80]
        except Exception:  # noqa: BLE001
            _note = ""
        _add_route(surface, _mk_route(
            _url, status=int(result.get("status") or 0),
            size=int(result.get("len") or -1), existence="real",
            source="surface:action", note=_note,
        ))
    for fm in (result.get("forms") or [])[:MAX_FORMS]:
        if not isinstance(fm, dict):
            continue
        params = [str(x) for x in (fm.get("params") or []) if x][:12]
        surface["forms"].append({
            "action": _norm_url(str(fm.get("action") or "")) or _norm_url(target),
            "method": str(fm.get("method") or "GET").upper(),
            "params": params,
        })
        _add_unique(surface["params"], params, 40)
    _add_unique(surface["params"], [str(p) for p in (result.get("params") or [])], 40)
    _add_unique(surface["modules"], [str(m) for m in (result.get("modules") or [])], 24)
    surface["stats"] = stats(surface)
    return surface


# ── 任意 HTML 输出里的动作路由（http_request 抓到的后台页等）──────────────

_QUERY_URL_RE = re.compile(
    r"(?:https?://[^\s\"'<>()]+|/[^\s\"'<>()]*)\?[^\s\"'<>()]*",
    re.I,
)


def _action_note(query: str, path: str = "") -> str:
    """入口备注：就是它的 query；没有 query 时退回路径末段。

    不把 query 归一成任何产品的参数骨架（旧实现按 m/c/f/a 重建标签），
    因为那样等于在抽取层写死产品语法。
    """
    label = param_hunt._label(query)
    if label:
        return label
    segs = [s for s in str(path or "").split("/") if s]
    return f"path={segs[-1]}"[:80] if segs else ""


def actions_from_html(html: str, base: str = "") -> Dict[str, Any]:
    """从任意 HTML/JS 文本里抽动作路由，归一成事实层结构。

    http_request 抓到的认证后页面不会经过 http_surface，但页面里的
    <a href="/admin.php?m=ui&f=downloadtheme"> 正是参数矩阵需要的输入，
    所以这里做一次纯文本抽取，抽不到就返回空 surface。

    2026-11-29 泛化（第三版）：**抽取只记事实，挑不挑是下游策略**。早期版本
    只认蝉知 ``?m=&f=``，后来改成认一套参数键表（``m/c/f/a/act/op``）——两种
    都是"把某个 CMS 的语法写进 Python"，换目标即失效或变噪声。现在凡是同源、
    带 query 的链接都记进 routes（页面自己暴露的入口就是事实），是否值得做
    参数矩阵由 ``param_hunt.action_routes()`` 按"像不像取资源"判定，两件事分开。
    """
    surface = empty_surface(base)
    text = str(html or "")
    if not text:
        return surface
    host = ""
    try:
        p = urlsplit(base or "")
        if p.scheme and p.netloc:
            host = f"{p.scheme}://{p.netloc}"
    except Exception:  # noqa: BLE001
        host = ""
    seen = set()
    for raw in _QUERY_URL_RE.findall(text):
        token = raw.replace("&amp;", "&").strip()
        if not token or token in seen:
            continue
        seen.add(token)
        url = token
        if host and not token.lower().startswith(("http://", "https://")):
            url = host + ("" if token.startswith("/") else "/") + token
        try:
            parts = urlsplit(url)
        except Exception:  # noqa: BLE001
            continue
        if not parts.query:
            continue
        _add_route(surface, _mk_route(
            parts.path + (("?" + parts.query) if parts.query else ""),
            method="GET", existence="real", source="html:action",
            note=_action_note(parts.query, parts.path),
        ))
    surface["stats"] = stats(surface)
    return surface


# ── 合并 / 统计 / 渲染 ────────────────────────────────────────────────────

def merge(base: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """把 new 合并进 base（base 不被原地修改以外的新对象返回）。"""
    out = empty_surface(str((base or {}).get("target") or (new or {}).get("target") or ""))
    out.update({k: v for k, v in (base or {}).items() if k not in ("routes", "forms", "tech", "params", "modules", "notes", "stats")})
    for src in (base or {}, new or {}):
        if not isinstance(src, dict):
            continue
        for f in ("title", "server", "powered_by", "generator", "grammar", "status", "len"):
            if src.get(f) and not out.get(f):
                out[f] = src[f]
        _add_unique(out["tech"], [str(x) for x in (src.get("tech") or [])], MAX_TECH)
        _add_unique(out["params"], [str(x) for x in (src.get("params") or [])], 40)
        _add_unique(out["modules"], [str(x) for x in (src.get("modules") or [])], 24)
        _add_unique(out["notes"], [str(x) for x in (src.get("notes") or [])], MAX_NOTES)
        sf = src.get("soft404") or {}
        if isinstance(sf, dict) and (sf.get("known") or sf.get("baseline")):
            _set_soft404(out, int(sf.get("baseline") or 0), str(sf.get("note") or ""))
        for r in (src.get("routes") or []):
            _add_route(out, dict(r) if isinstance(r, dict) else None)
        for fm in (src.get("forms") or []):
            if not isinstance(fm, dict):
                continue
            key = (fm.get("method"), fm.get("action"))
            if not any((f.get("method"), f.get("action")) == key for f in out["forms"]):
                out["forms"].append({
                    "action": str(fm.get("action") or ""),
                    "method": str(fm.get("method") or "GET").upper(),
                    "params": [str(x) for x in (fm.get("params") or [])][:12],
                })
    out["routes"] = out["routes"][:MAX_ROUTES]
    out["forms"] = out["forms"][:MAX_FORMS]
    out["stats"] = stats(out)
    return out


def stats(surface: Dict[str, Any]) -> Dict[str, int]:
    routes = [r for r in (surface.get("routes") or []) if isinstance(r, dict)]
    real = sum(1 for r in routes if r.get("existence") == "real")
    soft = sum(1 for r in routes if r.get("existence") == "soft")
    return {
        "routes": len(routes),
        "real": real,
        "soft": soft,
        "soft_filtered": int((surface.get("soft404") or {}).get("filtered") or 0),
        "unknown": len(routes) - real - soft,
        "forms": len(surface.get("forms") or []),
    }


def route_index(surface: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """url -> route，供 chain 校验证据是否可追溯。"""
    out: Dict[str, Dict[str, Any]] = {}
    for r in (surface.get("routes") or []):
        if isinstance(r, dict) and r.get("url"):
            out.setdefault(_norm_url(str(r["url"])), r)
    return out


def find_route(surface: Dict[str, Any], url: str) -> Optional[Dict[str, Any]]:
    return route_index(surface).get(_norm_url(url))


def surface_known(surface: Dict[str, Any]) -> bool:
    """只有真实/未知路由才算"测绘到了东西"；纯软404 噪声不算（2026-11-29）。"""
    routes = [r for r in ((surface or {}).get("routes") or [])
              if isinstance(r, dict) and str(r.get("existence")) != "soft"]
    return bool(surface) and len(routes) > 0


def render_prompt(surface: Dict[str, Any], max_chars: int = 2800) -> str:
    """把事实渲染成 Planner 提示词片段（结构化、可引用）。"""
    if not surface or not surface_known(surface):
        return ""
    st = stats(surface)
    lines: List[str] = ["", "━━━ 攻击面事实（服务端归一：只列看到什么，不做场景判断；"
                             "场景标签与利用链由你总结，entries 必须可追溯到这里的路由）━━━"]
    head = "目标: " + str(surface.get("target") or "")
    for label, key in (("标题", "title"), ("Server", "server"),
                       ("X-Powered-By", "powered_by"), ("generator", "generator")):
        if surface.get(key):
            head += f" | {label}: {str(surface[key])[:80]}"
    if surface.get("tech"):
        head += " | 指纹: " + ", ".join(surface["tech"][:8])
    lines.append(head)
    sf = surface.get("soft404") or {}
    if sf.get("known"):
        _filt = int(sf.get("filtered") or 0)
        lines.append(f"软404: 是（基线 len≈{int(sf.get('baseline') or 0)}）→ 200 不代表存在；"
                     "判存在只看 existence=real 的路由，或长度/哈希与基线不同"
                     + (f"；已过滤 {_filt} 条同长噪声（未计入路由）" if _filt else ""))
    else:
        lines.append("软404: 未探测（200 也无法证明存在，existence=unknown 的路由需回抓确认）")
    if surface.get("grammar"):
        lines.append("路由语法族: " + str(surface["grammar"])[:60])
    routes = [r for r in (surface.get("routes") or [])
              if isinstance(r, dict) and str(r.get("existence")) != "soft"]
    routes.sort(key=lambda r: (_EXISTENCE_RANK.get(str(r.get("existence")), 9),
                               _norm_url(str(r.get("url") or ""))))
    _noise = int(st.get("soft_filtered") or 0)
    lines.append(f"路由 {st['routes']} 条（real={st['real']} / unknown={st['unknown']}"
                 + (f"；另有 {_noise} 条同长软404噪声已折叠，不展开" if _noise else "")
                 + "；列前若干条，完整结构在 planner.surface 状态里）:")
    used = sum(len(x) + 1 for x in lines)
    shown = 0
    for r in routes:
        tail = f" [{r.get('source')}]" if r.get("source") else ""
        if r.get("note"):
            tail += f" {str(r['note'])[:60]}"
        line = (f"  · {r.get('existence')} {r.get('method')} {r.get('url')}"
                f" {r.get('status') or '?'}/{r.get('size') if r.get('size', -1) >= 0 else '?'}{tail}")
        if used + len(line) + 1 > max_chars - 300:
            break
        lines.append(line)
        used += len(line) + 1
        shown += 1
    if shown < len(routes):
        lines.append(f"  · …另有 {len(routes) - shown} 条路由未展开（未丢弃，完整清单在 planner.surface）")
    for fm in (surface.get("forms") or [])[:8]:
        if isinstance(fm, dict):
            ps = ",".join(str(p) for p in (fm.get("params") or [])[:8])
            lines.append(f"表单: {fm.get('method')} {fm.get('action')}"
                         + (f" 参数: {ps}" if ps else ""))
    if surface.get("modules"):
        lines.append("路由模块名: " + ", ".join(surface["modules"][:16]))
    if surface.get("params"):
        lines.append("已见参数名: " + ", ".join(surface["params"][:20]))
    for note in (surface.get("notes") or [])[:6]:
        lines.append("· " + str(note)[:140])
    text = "\n".join(lines) + "\n"
    return text[:max_chars]
