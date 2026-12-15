"""已知攻击链情报（离线 YAML 查询）。

用途：把"识别出产品+版本"接上"这条链需要什么前提、从哪进、打到哪、要什么证据"，
让 Planner 能写出带前提的链路假设，而不是背 OWASP 清单。

刻意不存 exploit：这里只有骨架，落地必须现场验证。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

_CHAIN_DB = Path(__file__).resolve().parent / "reference" / "known-chains.yaml"
_cache: Dict[str, Any] = {}


def _load() -> Dict[str, Any]:
    if "db" in _cache:
        return _cache["db"]
    db: Dict[str, Any] = {}
    try:
        import yaml  # 项目已依赖 pyyaml

        db = yaml.safe_load(_CHAIN_DB.read_text(encoding="utf-8")) or {}
    except Exception:
        db = {}
    _cache["db"] = db
    return db


def _version_tuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:3])


def _version_match(rule: str, version: str) -> bool:
    rule = str(rule or "any").strip().lower()
    if not version or rule in ("any", "*"):
        return True
    cur = _version_tuple(version)
    if not cur:
        return True
    m = re.match(r"^(<=|>=|<|>|=)?\s*([\d.]+)", rule)
    if not m:
        return True
    op, target = m.group(1) or "=", _version_tuple(m.group(2))
    width = max(len(cur), len(target))
    cur = cur + (0,) * (width - len(cur))
    target = target + (0,) * (width - len(target))
    return {"<=": cur <= target, ">=": cur >= target, "<": cur < target,
            ">": cur > target, "=": cur == target}[op]


def lookup(product: str, version: str = "", limit: int = 5) -> Dict[str, Any]:
    """按产品名/别名+版本查已知链；查不到时退回通用链。"""
    try:
        from .. import seed_policy as _sp
        if not _sp.known_chains_enabled():
            return {"products": [], "chains": [], "generic": [], "disabled": True}
    except Exception:  # noqa: BLE001
        pass
    db = _load()
    products = (db.get("products") or {}) if isinstance(db, dict) else {}
    key = str(product or "").strip().lower()
    hit_key, hit = "", {}
    for pname, pdata in products.items():
        if not isinstance(pdata, dict):
            continue
        names = [str(pname).lower()] + [str(a).lower() for a in (pdata.get("aliases") or [])]
        if any(n and (n in key or key in n) for n in names):
            hit_key, hit = pname, pdata
            break

    chains: List[Dict[str, Any]] = []
    if hit:
        for vrule in (hit.get("versions") or ["any"]):
            if _version_match(str(vrule), version):
                chains.extend(hit.get("chains") or [])
                break
    if not chains:
        chains = list(((db.get("generic") or {}).get("chains")) or [])

    out = []
    for c in chains[: max(1, int(limit or 5))]:
        if not isinstance(c, dict):
            continue
        out.append({
            "product": hit_key or "generic",
            "name": str(c.get("name", ""))[:120],
            "prereq": str(c.get("prereq", ""))[:160],
            "entry": str(c.get("entry", ""))[:160],
            "sink": str(c.get("sink", ""))[:160],
            "evidence": str(c.get("evidence", ""))[:200],
            "confidence": str(c.get("confidence", "low")),
        })
    return {
        "product": hit_key or "generic",
        "version": str(version or ""),
        "matched": bool(hit),
        "count": len(out),
        "chains": out,
        "note": ("命中产品链；请把每条当假设，用现场请求补前提/验证证据"
                 if hit else "未命中产品，返回通用链；请先用 http_surface 确认产品与版本"),
    }
