# -*- coding: utf-8 -*-
"""from_confirm 必须吃大小写两种 verdict：DVM/红蓝改写后是 INCONCLUSIVE/CONFIRMED。

flow-n29314b 实测：confirm_deser 返回 confirmed，DVM 复核把 verdict 改成大写
INCONCLUSIVE，from_confirm 按默认落成 REFUTED L4 —— 真实确认被记成“已排除”。
"""

from deepagent import finding as F


def _result(verdict, evidence="写入载荷中的标记 `deser8226a0dc64` 出现在读取响应里（200/359B）"):
    return {"ok": True, "verdict": verdict, "vuln_type": "反序列化",
            "url": "http://h/api/list", "param": "", "evidence": evidence,
            "rows": [{"stage": "read", "url": "http://h/api/list", "status": 200, "len": 359}]}


def test_uppercase_inconclusive_is_candidate_not_refuted():
    f = F.from_confirm(_result("INCONCLUSIVE"))
    assert f is not None
    assert f.status == F.STATUS_CANDIDATE
    assert f.confidence == F.L3


def test_uppercase_confirmed_with_marker_is_confirmed():
    f = F.from_confirm(_result("CONFIRMED"))
    assert f is not None
    assert f.status == F.STATUS_CONFIRMED
    assert f.confidence == F.L1
    assert f.evidence.artifact


def test_lowercase_confirmed_with_marker_is_confirmed():
    f = F.from_confirm(_result("confirmed"))
    assert f.status == F.STATUS_CONFIRMED


def test_marker_echo_only_counts_for_deser_style_evidence():
    f = F.from_confirm(_result("confirmed", evidence="状态码 200 → 500 有差异"))
    assert f.status == F.STATUS_SURVIVED
