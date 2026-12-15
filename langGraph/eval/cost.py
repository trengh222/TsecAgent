# -*- coding: utf-8 -*-
"""评测成本估算：把 token 用量换算成钱，便于比较「能力/成本」。

价格放在 eval/pricing.yaml，按项目实际账单改；缺省价格为 0 时只显示 token。
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import yaml

DEFAULT_PRICING = {
    "currency": "CNY",
    "input_per_million": 0.0,
    "output_per_million": 0.0,
    "cache_per_million": 0.0,
}


def load_pricing(path: Optional[Path] = None) -> Dict[str, Any]:
    path = path or Path(__file__).resolve().parent / "pricing.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        data = {}
    pricing = dict(DEFAULT_PRICING)
    for key, value in (data or {}).items():
        if key in pricing:
            pricing[key] = value
    for key in ("input_per_million", "output_per_million", "cache_per_million"):
        try:
            pricing[key] = float(pricing[key] or 0.0)
        except (TypeError, ValueError):
            pricing[key] = 0.0
    return pricing


def estimate(tokens: Dict[str, Any], pricing: Dict[str, Any]) -> float:
    """tokens 形如 {"in": n, "out": m, "cache": k}；返回金额（保留 4 位）。"""
    def _n(key: str) -> float:
        try:
            return float((tokens or {}).get(key) or 0)
        except (TypeError, ValueError):
            return 0.0

    total = (
        _n("in") * float(pricing.get("input_per_million") or 0.0)
        + _n("out") * float(pricing.get("output_per_million") or 0.0)
        + _n("cache") * float(pricing.get("cache_per_million") or 0.0)
    ) / 1_000_000.0
    return round(total, 4)
