# -*- coding: utf-8 -*-
"""Finding 报告门禁（#1）：poc_script_code / assumptions / exchange_ids。

铁律：
  - L1/L2 必须三字段齐全才能进报告漏洞节；
  - 缺字段 → 降 L3（疑似），并留下降档记录；
  - 能由证据推导的字段自动补（curl 复现命令、前提假设、证据编号）。
"""
import pytest

from deepagent import evidence as ev
from deepagent import finding as fd


def _confirmed(**kw):
    base = {
        "ok": True, "verdict": "confirmed", "confirmed": True,
        "vuln_type": "file_read",
        "url": "http://t:8080/admin.php?m=ui&f=downloadtheme&theme=/flag",
        "param": "theme",
        "evidence": "命中目标物：NSSCTF{local-param-hunt-ok}",
        "probe": "参数 theme 接受 base64 路径并返回文件内容",
        "rows": [{"value": "L2ZsYWc=", "got": {"status": 200, "len": 45}}],
        "weak": False, "precondition": "", "next_step": "把原文写进报告",
    }
    base.update(kw)
    return base


def test_from_confirm_fills_gate_fields():
    f = fd.from_confirm(_confirmed(), round_no=2)
    assert f.reportable() is True
    assert f.poc_script_code.startswith("curl -s")
    assert f.assumptions and "前置条件" in f.assumptions[0]
    assert f.exchange_ids and f.exchange_ids[0].startswith("EV-")
    assert fd.gate_missing(f) == []


def test_from_confirm_uses_supplied_evidence_struct():
    struct = ev.build({"ok": True, "verdict": "confirmed", "url": "http://t/x",
                       "param": "p", "evidence": "flag{a}"},
                      {"arguments": {"url": "http://t/x", "param": "p"}}, 1)
    f = fd.from_confirm(_confirmed(), round_no=1, evidence_struct=struct)
    assert f.exchange_ids == [struct["exchange_id"]]


def test_gate_downgrades_when_exchange_missing():
    f = fd.from_confirm(_confirmed(), round_no=1)
    f.exchange_ids = []                       # 模拟旧数据/手工构造缺编号
    f.evidence.exchange_ids = []
    f = fd.apply_gate(fd.ensure_gate(f))
    assert f.status == fd.STATUS_CANDIDATE and f.confidence == fd.L3
    assert f.reportable() is False
    assert any(v.get("engine") == "report_gate" for v in f.verification)


def test_from_vuln_dict_legacy_gets_gate_fields():
    f = fd.from_vuln_dict({"vuln_type": "file_read", "url": "http://t/a?p=1",
                           "param": "p", "evidence": "flag{b}",
                           "proof_brief": "返回 flag", "weak": False}, round_no=3)
    assert f.reportable() is True
    assert f.poc_script_code and f.assumptions and f.exchange_ids


def test_render_md_contains_gate_fields():
    f = fd.from_confirm(_confirmed(), round_no=1)
    md = fd.render_md([f], target="http://t:8080")
    assert "复现命令" in md and "成立前提" in md and "证据编号" in md
