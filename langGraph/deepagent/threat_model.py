# -*- coding: utf-8 -*-
"""威胁建模补全（P1 / Layer 2b）。

现状：首轮由 LLM 产出威胁模型（assets / trust_boundaries / entry_points /
counterexamples），后续轮按 EP 切片注入。缺的是规范 §3 的四件事：

  1) **确定性种子**：入口点不该由模型“想起来”，而应由预扫结果直接给出；
  2) **威胁清单**：每个入口要有 precondition / impact / 绑定 test_case；
  3) **覆盖门禁**：EP 没被任何请求打过，报告不能说“测过了”；
  4) **持久化/呈现**：报告要有“测试范围/威胁模型”一节。

本模块只做确定性部分（不调 LLM）：
  · seed_entry_points(surface)：从预扫攻击面推出入口点；
  · merge(llm_model, seeded)：LLM 产出 + 确定性种子合并（种子不可被删）；
  · coverage(model, history)：按执行历史算 EP 覆盖；
  · render_coverage/…：给提示词和报告用的文本。
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlparse

_AUTH_HINTS = ("admin", "manage", "console", "dashboard", "backend", "system", "user/")
_IGNORE_PATH = ("/static/", "/assets/", "/images/", "/css/", "/js/", "/favicon")


def _origin(url: str) -> str:
    p = urlparse(str(url or ""))
    if not p.scheme or not p.netloc:
        return ""
    port = p.port or (443 if p.scheme == "https" else 80)
    return "%s://%s:%s" % (p.scheme, p.hostname, port)


def _path_of(url: str) -> str:
    p = urlparse(str(url or ""))
    return p.path or "/"


def _looks_private(url_or_path: str) -> bool:
    low = (url_or_path or "").lower()
    return any(h in low for h in _AUTH_HINTS)


def _endpoint_key(url: str, method: str = "GET") -> str:
    return "%s %s" % (str(method or "GET").upper(), _path_of(url))


def _abs(url: str, base: str = "") -> str:
    """把 surface 里的相对路径补成绝对 URL。

    `surface_facts` 归一后的 routes/forms 存的是 `/admin.php` 这类相对路径，
    而 EP 需要绝对 URL 才能判 origin、才能直接派给工具；不补的话
    种子会静默变成空列表（P1 验证时踩过）。
    """
    u = str(url or "").strip()
    if not u:
        return ""
    if u.startswith(("http://", "https://")):
        return u
    b = str(base or "").strip().rstrip("/")
    if not b.startswith(("http://", "https://")):
        return ""
    if not u.startswith("/"):
        u = "/" + u
    return b + u


def gate_stop_reason(model, failures: int = 0, material=None) -> str:
    """威胁模型硬门禁：连续两轮拿不到有效模型 → 拒绝开测。

    规范要求"没有威胁模型就没有测试范围，不能声称覆盖"。这里只做最小判定：
    模型为空/无入口点且失败计数 ≥2 → ``no_threat_model``；有模型则放行。

    ``material``：目标已有可测材料（测试计划/已知链/技术栈/端点事实）。
    API-only 靶场经常"零 route/form"，但仍可测——此时只记录软提示，不掐断本轮测试。
    """
    if isinstance(model, dict) and model.get("entry_points"):
        return ""
    if material:
        return ""
    return "no_threat_model" if int(failures or 0) >= 2 else ""


def seed_entry_points(surface: Optional[Dict[str, Any]], limit: int = 24) -> List[Dict[str, Any]]:
    """从攻击面确定性推导入口点（EP）。"""
    surface = surface or {}
    routes = surface.get("routes") or []
    forms = surface.get("forms") or []
    base = str(surface.get("target") or "")
    entries: List[Dict[str, Any]] = []
    seen = set()

    def _add(url: str, method: str, source: str, fields: Optional[List[str]] = None) -> None:
        url = _abs(url, base)
        origin = _origin(url)
        if not origin:
            return
        path = _path_of(url)
        if any(x in path.lower() for x in _IGNORE_PATH):
            return
        key = _endpoint_key(url, method)
        if key in seen:
            return
        seen.add(key)
        entries.append({
            "id": "EP%d" % (len(entries) + 1),
            "url": url,
            "method": str(method or "GET").upper(),
            "path": path,
            "auth_required": _looks_private(url),
            "reachable": True,
            "source": source,
            "fields": list(fields or [])[:12],
        })

    for r in routes:
        if not isinstance(r, dict):
            continue
        _add(str(r.get("url") or ""), str(r.get("method") or "GET"), "surface.routes")
    for f in forms:
        if not isinstance(f, dict):
            continue
        action = str(f.get("action") or "")
        if not action:
            continue
        fields = [str(x) for x in (f.get("fields") or []) if str(x).strip()]
        meth = str(f.get("method") or "POST").upper()
        _add(action, meth, "surface.forms", fields)
        if fields:
            entries[-1]["fields"] = fields[:12]
    return entries[:limit]


def merge(llm_model: Optional[Dict[str, Any]],
          seeded: Sequence[Dict[str, Any]],
          limit: int = 24) -> Dict[str, Any]:
    """合并 LLM 产出的威胁模型与确定性种子；种子入口不允许被删掉。"""
    model: Dict[str, Any] = dict(llm_model or {})
    llm_eps = [e for e in (model.get("entry_points") or []) if isinstance(e, dict)]
    by_key = {_endpoint_key(str(e.get("url") or ""), str(e.get("method") or "GET")): e
              for e in seeded}
    merged: List[Dict[str, Any]] = []
    used = set()
    for e in seeded:
        key = _endpoint_key(str(e.get("url") or ""), str(e.get("method") or "GET"))
        cand = next((x for x in llm_eps
                     if _endpoint_key(str(x.get("url") or ""), str(x.get("method") or "GET")) == key
                     and id(x) not in used), None)
        if cand is not None:
            used.add(id(cand))
            merged.append({**cand, "source": cand.get("source") or e.get("source"),
                           "id": cand.get("id") or e.get("id"),
                           "auth_required": cand.get("auth_required",
                                                     e.get("auth_required")),
                           "reachable": cand.get("reachable", e.get("reachable", True))})
        else:
            merged.append(dict(e))
    # LLM 额外补充的入口（种子之外）保留，但限制总量
    for x in llm_eps:
        if id(x) in used:
            continue
        if _origin(str(x.get("url") or "")) == "":
            continue
        merged.append({**x, "source": x.get("source") or "llm"})
    for i, e in enumerate(merged[:limit], 1):
        e.setdefault("id", "EP%d" % i)
    model["entry_points"] = merged[:limit]
    return model


def coverage(model: Optional[Dict[str, Any]],
             history: Iterable[Any]) -> Dict[str, Any]:
    """按执行历史算 EP 覆盖；只认 http_*/confirm_*/response_diff 类请求。"""
    eps = [e for e in ((model or {}).get("entry_points") or []) if isinstance(e, dict)]
    if not eps:
        return {"total": 0, "covered": 0, "uncovered": [], "rate": 0.0}
    paths = {}
    for h in history or []:
        if not isinstance(h, dict):
            continue
        task = h.get("task") if isinstance(h.get("task"), dict) else {}
        tool = str(task.get("tool") or "")
        if not (tool.startswith(("http_", "confirm_")) or tool in
                ("response_diff", "probe_param", "verify_session")):
            continue
        args = task.get("arguments") if isinstance(task.get("arguments"), dict) else {}
        url = str(args.get("url") or "")
        p = _path_of(url)
        if p:
            paths[p] = paths.get(p, 0) + 1
    uncovered = []
    covered = 0
    for e in eps:
        p = str(e.get("path") or _path_of(str(e.get("url") or "")) or "/")
        if paths.get(p):
            covered += 1
        else:
            uncovered.append(e.get("id") or p)
    total = len(eps)
    return {"total": total, "covered": covered, "uncovered": uncovered,
            "rate": round(covered / total, 3) if total else 0.0}


def render_coverage(model: Optional[Dict[str, Any]],
                    history: Iterable[Any],
                    max_items: int = 6) -> str:
    cov = coverage(model, history)
    if not cov["total"]:
        return ""
    if not cov["uncovered"]:
        return "入口点覆盖：%d/%d（全部覆盖）" % (cov["covered"], cov["total"])
    return "入口点覆盖：%d/%d；未覆盖 %s%s" % (
        cov["covered"], cov["total"],
        ", ".join(str(x) for x in cov["uncovered"][:max_items]),
        "…" if len(cov["uncovered"]) > max_items else "")


def bind_cases(model: Optional[Dict[str, Any]], plan: Optional[Dict[str, Any]]) -> int:
    """给 test_plan 的用例补 entry_id（先按 URL 精确，再按路径前缀）。"""
    if not isinstance(plan, dict):
        return 0
    eps = [e for e in ((model or {}).get("entry_points") or []) if isinstance(e, dict)]
    if not eps:
        return 0
    by_url = {str(e.get("url") or ""): e.get("id") for e in eps}
    by_path = {str(e.get("path") or _path_of(str(e.get("url") or "")) or "/"): e.get("id")
               for e in eps}
    n = 0
    for d in plan.get("directions") or []:
        if not isinstance(d, dict):
            continue
        for c in d.get("cases") or []:
            if not isinstance(c, dict) or c.get("entry_id"):
                continue
            hint = str(c.get("target") or c.get("url") or c.get("endpoint") or "")
            if hint in by_url:
                c["entry_id"] = by_url[hint]
                n += 1
            elif hint:
                pid = by_path.get(_path_of(hint))
                if pid:
                    c["entry_id"] = pid
                    n += 1
    return n


def render_report_section(model: Optional[Dict[str, Any]],
                          history: Iterable[Any],
                          limit: int = 10) -> str:
    """报告「测试范围/威胁模型」一节。"""
    model = model or {}
    eps = [e for e in (model.get("entry_points") or []) if isinstance(e, dict)]
    if not eps:
        return ""
    cov = coverage(model, history)
    lines = ["## 测试范围（威胁模型）"]
    lines.append("- 入口点：%d 个，已覆盖 %d 个（%s）" % (
        cov["total"], cov["covered"], cov["rate"]))
    if model.get("assets"):
        lines.append("- 资产：%s" % "、".join(str(a) for a in (model.get("assets") or [])[:8]))
    if model.get("trust_boundaries"):
        lines.append("- 信任边界：%s" % "；".join(
            str(b)[:60] for b in (model.get("trust_boundaries") or [])[:5]))
    if cov["uncovered"]:
        lines.append("- 未覆盖入口：%s" % "、".join(str(x) for x in cov["uncovered"][:limit]))
    lines.append("")
    return "\n".join(lines)
