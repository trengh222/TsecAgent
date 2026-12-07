"""知识绑定：把「已知链」绑到「本轮该做什么」上。

现状（2026-11-29 复盘）：`known_chain` 工具把链的骨架（prereq/entry/evidence）交给模型，
但模型经常读完就忘——`noask2` 那轮知识库里明明写着
「`/admin.php?m=ui&f=downloadtheme` 的 theme 传 safe64 编码的 /flag」，模型还是去试明文
`theme=../../../../flag`，然后在报告里写"theme 为软404"。

这里做两件小事，不改流程：

* `capture(planner, result)`：把 `known_chain` 返回的条目存进 `planner.known_chains`（去重，最多 12 条）；
* `binding_view(planner)`：把条目的 entry 与测绘到的真实路由对齐，抽出参数名，渲染成
  「本轮可直接执行」的提示（含 `probe_param` 建议），让"知识"变成"动作"。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

_MAX_CHAINS = 12
_PARAM_HINTS = re.compile(r"([A-Za-z_][A-Za-z0-9_]{1,24})\s*(?:参数|字段|param)", re.I)
_QUOTED = re.compile(r"`([A-Za-z_][A-Za-z0-9_]{1,24})`")


def _norm_path(url: str) -> str:
    """把 URL 归一成 "path?param,param"，用于和 surface 路由对齐。"""
    from urllib.parse import urlsplit, parse_qsl
    try:
        sp = urlsplit(str(url or ""))
    except Exception:  # noqa: BLE001
        return ""
    names = sorted({k for k, _ in parse_qsl(sp.query, keep_blank_values=True)})
    path = "/" + "/".join(x for x in sp.path.split("/") if x)
    return path.lower() + (("?" + ",".join(names)) if names else "")


def _route_paths(planner) -> List[tuple]:
    """返回 [(归一 path?params, 原始 URL), ...]，只取 real/unknown 路由。"""
    surface = getattr(planner, "surface", None) or {}
    out: List[tuple] = []
    for r in (surface.get("routes") or []):
        if isinstance(r, dict) and r.get("existence") in ("real", "unknown"):
            url = str(r.get("url") or "")
            key = _norm_path(url)
            if key:
                out.append((key, url))
    return out


def _entry_params(entry: str, evidence: str = "") -> List[str]:
    """从 entry/evidence 文本里抽参数名。"""
    text = f"{entry} {evidence}"
    names: List[str] = []
    for m in _PARAM_HINTS.finditer(text):
        names.append(m.group(1))
    for m in _QUOTED.finditer(text):
        names.append(m.group(1))
    # URL 里的 ?a=1&b=2 形式
    for chunk in re.findall(r"[?&]([A-Za-z_][A-Za-z0-9_]{1,24})=", text):
        names.append(chunk)
    seen, out = set(), []
    for n in names:
        low = n.lower()
        if low in seen or low in ("http", "https", "url", "get", "post"):
            continue
        seen.add(low)
        out.append(n)
    return out[:4]


def capture(planner, result: Any) -> int:
    """把 known_chain 工具结果里的链存进 planner.known_chains。返回新增条数。"""
    out = result
    if isinstance(out, str):
        try:
            import json
            out = json.loads(out)
        except Exception:  # noqa: BLE001
            return 0
    if not isinstance(out, dict):
        return 0
    chains = out.get("chains") or []
    if not isinstance(chains, list):
        return 0
    cur = list(getattr(planner, "known_chains", None) or [])
    seen = {str(c.get("name") or "") for c in cur if isinstance(c, dict)}
    added = 0
    for c in chains:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "")[:120]
        if not name or name in seen:
            continue
        seen.add(name)
        cur.append({
            "product": str(c.get("product") or "")[:60],
            "name": name,
            "prereq": str(c.get("prereq") or "")[:160],
            "entry": str(c.get("entry") or "")[:160],
            "sink": str(c.get("sink") or "")[:160],
            "evidence": str(c.get("evidence") or "")[:200],
        })
        added += 1
    planner.known_chains = cur[-_MAX_CHAINS:]
    return added


def bound_chains(planner) -> List[Dict[str, Any]]:
    """挑出与测绘路由对得上的链，附带对齐到的路由与参数名。"""
    routes = _route_paths(planner)
    if not routes:
        return []
    out: List[Dict[str, Any]] = []
    for c in (getattr(planner, "known_chains", None) or []):
        if not isinstance(c, dict):
            continue
        entry_key = _norm_path(str(c.get("entry") or "").split("（")[0].strip())
        hit = ""
        if entry_key:
            base = entry_key.split("?")[0]
            for key, url in routes:
                if base and key.split("?")[0] == base:
                    hit = url
                    break
        if not hit:
            continue
        params = _entry_params(str(c.get("entry") or ""), str(c.get("evidence") or ""))
        out.append({**c, "route": hit, "params": params,
                    "satisfied": bool(getattr(planner, "auth_session", "")
                                      or getattr(planner, "credentials", None))})
    return out[:3]


def binding_view(planner) -> str:
    """渲染成"本轮可直接执行"的提示；没有对得上的链时返回空串。"""
    goods = bound_chains(planner)
    if not goods:
        return ""
    lines = ["━━━ 知识绑定（已知链 → 本轮动作，优先于你自己发明的路径）━━━"]
    for c in goods:
        lines.append(f"· 链：{c['name']}")
        if c.get("entry"):
            lines.append(f"  入口：{c['entry']}")
        if c.get("prereq"):
            lines.append(f"  前提：{c['prereq']}（{'已满足' if c.get('satisfied') else '未满足，先补前提'}）")
        if c.get("evidence"):
            lines.append(f"  证据长什么样：{c['evidence']}")
        if c.get("route"):
            lines.append(f"  对齐到测绘路由：{c['route']}")
        if c.get("params"):
            _p = c["params"][0]
            lines.append(
                f"  下一步（可直接执行）：probe_param(url={c.get('route') or ''}, param={_p}, "
                f"value=/flag) —— 编码变体一次跑完；命中即用同 session 复现并登记证据。")
    lines.append("先把上面这条链走完，再考虑开新方向。\n")
    return "\n".join(lines)
