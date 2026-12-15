# -*- coding: utf-8 -*-
"""威胁模型硬门禁：连续两轮拿不到有效模型即拒绝开测。"""
from deepagent import threat_model as T


def test_gate_passes_with_entry_points():
    assert T.gate_stop_reason({"entry_points": [{"id": "EP1", "url": "/"}]}, 9) == ""


def test_gate_waits_first_failure():
    assert T.gate_stop_reason({}, 1) == ""


def test_gate_blocks_after_two_failures():
    assert T.gate_stop_reason({}, 2) == "no_threat_model"


def test_gate_blocks_empty_entry_points():
    assert T.gate_stop_reason({"entry_points": []}, 3) == "no_threat_model"


def test_gate_missing_model_counts_as_failure_only_after_two():
    assert T.gate_stop_reason(None, 0) == ""
    assert T.gate_stop_reason(None, 2) == "no_threat_model"


def test_gate_soft_when_target_has_material():
    # API-only 靶场：零 route/form，但有测试计划/已知链 → 只软提示，不掐断。
    assert T.gate_stop_reason({}, 5, material=True) == ""
    assert T.gate_stop_reason(None, 3, material=True) == ""


def test_gate_still_blocks_without_material():
    assert T.gate_stop_reason({}, 2, material=False) == "no_threat_model"
