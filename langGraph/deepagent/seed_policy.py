# -*- coding: utf-8 -*-
"""评测模式开关：场景目录/场景手册/known_chain 种子在靶场评测时关闭，
避免"题型提示"污染 agent 自主推理；默认关闭，只有显式设置才启用。

环境变量：
  AGENT_SCENARIO_HINTS=1  开启 scenario_catalog / scenario_recognition / scenario_payload
  AGENT_KNOWN_CHAIN=1     开启 known-chains.yaml 种子查询
"""
from __future__ import annotations

import os


def _on(name: str) -> bool:
    raw = str(os.environ.get(name) or "").strip().lower()
    return raw in ("1", "on", "true", "yes", "assist")


def scenarios_enabled() -> bool:
    return _on("AGENT_SCENARIO_HINTS")


def known_chains_enabled() -> bool:
    return _on("AGENT_KNOWN_CHAIN")


def describe() -> dict:
    return {
        "scenarios": "on" if scenarios_enabled() else "off",
        "known_chains": "on" if known_chains_enabled() else "off",
    }
