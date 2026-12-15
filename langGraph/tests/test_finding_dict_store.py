# -*- coding: utf-8 -*-
"""回归：planner.findings 为 dict（子代理入账形态）时 _record_finding 不能炸。"""
from __future__ import annotations

from deepagent.nodes.executor import ExecutorMixin


class _Planner:
    def __init__(self):
        self.findings = {}


class _State:
    def __init__(self):
        self.planner = _Planner()


class _FP:
    def __init__(self, fid, status, confidence="L1"):
        self.id = fid
        self.status = status
        self.confidence = confidence
        self.vuln_type = "反序列化"

    def to_dict(self):
        return {"id": self.id, "status": self.status,
                "confidence": self.confidence, "vuln_type": self.vuln_type}


def test_record_finding_accepts_dict_store():
    st = _State()
    ExecutorMixin._record_finding(None, st, _FP("F-1", "CONFIRMED"))
    assert st.planner.findings["F-1"]["status"] == "CONFIRMED"


def test_dict_store_does_not_downgrade_confirmed():
    st = _State()
    ExecutorMixin._record_finding(None, st, _FP("F-1", "CONFIRMED"))
    ExecutorMixin._record_finding(None, st, _FP("F-1", "REFUTED", "L4"))
    assert st.planner.findings["F-1"]["status"] == "CONFIRMED"
