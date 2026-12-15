# -*- coding: utf-8 -*-
"""检索指令段测试：证据键 → 查询建议；payload 注入默认关闭。"""
from types import SimpleNamespace

from deepagent.nodes import planner as P


def _state(**pl):
    base = dict(threat_model={}, facts=["GET /x error=SQL syntax"],
                surface={"tech": ["ThinkPHP 6.0.3"],
                         "routes": [{"url": "/admin.php"}]}, known_chains=[])
    base.update(pl)
    return SimpleNamespace(planner=SimpleNamespace(**base))


def test_retrieval_directive_contains_keys_and_queries():
    txt = P._retrieval_directive(_state())
    assert "【检索指令】" in txt
    assert "tech=ThinkPHP 6.0.3" in txt
    assert "knowledge_search" in txt and "web_search" in txt
    assert "ThinkPHP 6.0.3 已知漏洞" in txt


def test_retrieval_directive_empty_when_no_evidence():
    st = SimpleNamespace(planner=SimpleNamespace(threat_model={}, facts=[], surface={}, known_chains=[]))
    assert P._retrieval_directive(st) == ""


def test_inject_payloads_default_off(monkeypatch):
    monkeypatch.delenv("PLANNER_INJECT_PAYLOADS", raising=False)
    assert P._inject_payloads() is False


def test_inject_payloads_can_be_enabled(monkeypatch):
    monkeypatch.setenv("PLANNER_INJECT_PAYLOADS", "1")
    assert P._inject_payloads() is True
