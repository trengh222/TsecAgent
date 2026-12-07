# -*- coding: utf-8 -*-
"""Layer 5 评测用例的 pytest 包装（慢用例不进单测，见 eval/run_cases.py）。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval import cases  # noqa: E402


def test_facts_isolation_case():
    r = cases.case_facts_isolation()
    assert r["ok"], r["detail"]


def test_knowledge_provenance_case():
    r = cases.case_knowledge_provenance()
    assert r["ok"], r["detail"]


def test_report_gate_case():
    r = cases.case_report_gate()
    assert r["ok"], r["detail"]
