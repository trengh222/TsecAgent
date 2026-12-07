# -*- coding: utf-8 -*-
"""Finding schema / Synthesizer 的单元测试（Layer 3）。

重点不是“函数能跑”，而是三条规范铁律：
  1) 只有 L1/L2 才允许算漏洞；
  2) 疑似（L3）绝不进“已确认漏洞”节；
  3) 同一 (类型, 路径, 参数) 去重，且保留证据最强的一条。
"""
import json

import pytest

from deepagent import finding as fd
from deepagent import synthesizer as syn


def _confirmed(**kw):
    base = {
        "ok": True,
        "verdict": "confirmed",
        "confirmed": True,
        "vuln_type": "file_read",
        "url": "http://t:8080/admin.php?m=ui&f=downloadtheme&theme=/flag",
        "param": "theme",
        "evidence": "命中目标物：NSSCTF{local-param-hunt-ok}",
        "probe": "参数 theme 接受 base64 路径并返回文件内容",
        "rows": [{"value": "L2ZsYWc=", "got": {"status": 200, "len": 45}}],
        "weak": False,
        "precondition": "",
        "next_step": "把原文写进报告",
    }
    base.update(kw)
    return base


def test_confirmed_with_artifact_is_l1_reportable():
    f = fd.from_confirm(_confirmed(), round_no=3, target_fp="t:8080", run_id="r1")
    assert f.status == fd.STATUS_CONFIRMED and f.confidence == fd.L1
    assert f.reportable() is True
    assert "NSSCTF{" in f.evidence.artifact
    assert f.cwe == "CWE-22" and f.severity == "high"


def test_confirmed_without_artifact_is_l2_reportable():
    f = fd.from_confirm(_confirmed(evidence="响应差分：带参数返回 45 字节，基线 0 字节",
                                   vuln_type="sqli",
                                   url="http://t/item?id=1", param="id"))
    assert f.status == fd.STATUS_SURVIVED and f.confidence == fd.L2
    assert f.reportable() is True


def test_weak_upload_is_l3_not_reportable():
    f = fd.from_confirm(_confirmed(vuln_type="file_upload", weak=True,
                                   evidence="上传被接受，但没有解析证据",
                                   url="http://t/upload.php", param="file"))
    assert f.status == fd.STATUS_CANDIDATE and f.confidence == fd.L3
    assert f.reportable() is False


def test_refuted_is_l4_and_excluded():
    f = fd.from_confirm(_confirmed(verdict="refuted", confirmed=False,
                                   evidence="六个变体与基线同长同摘要",
                                   url="http://t/admin.php?m=file&f=download", param="file"))
    assert f.status == fd.STATUS_REFUTED and f.confidence == fd.L4
    assert f.reportable() is False


def test_inconclusive_is_l3():
    f = fd.from_confirm(_confirmed(verdict="inconclusive", confirmed=False,
                                   evidence="返回内容与基线不同但没有命中目标物特征"))
    assert f.status == fd.STATUS_CANDIDATE and f.confidence == fd.L3


def test_dedupe_keeps_strongest():
    l3 = fd.from_confirm(_confirmed(weak=True, evidence="上传被接受"))
    l1 = fd.from_confirm(_confirmed(**{"url": "http://t:8080/admin.php?m=ui&f=downloadtheme&theme=/flag"}))
    out = fd.dedupe([l3, l1])
    assert len(out) == 1 and out[0].confidence == fd.L1


def test_render_md_keeps_l3_out_of_vuln_section():
    l1 = fd.from_confirm(_confirmed())
    l3 = fd.from_confirm(_confirmed(vuln_type="file_upload", weak=True,
                                    url="http://t/upload.php"))
    md = fd.render_md([l1, l3])
    vuln_part, rest = md.split("## 疑似", 1)
    assert "下载" not in vuln_part or "文件读取" in vuln_part
    assert "upload.php" not in vuln_part
    assert "upload.php" in rest


def test_render_md_empty_is_explicit():
    md = fd.render_md([], target="http://t")
    assert "未拿到可复现证据" in md


def test_synthesizer_merges_findings_and_confirmed_vulns():
    class P:
        findings = [fd.from_confirm(_confirmed()).to_dict()]
        confirmed_vulns = [{"vuln_type": "file_read", "url":
                            "http://t:8080/admin.php?m=ui&f=downloadtheme&theme=/flag",
                            "evidence": "NSSCTF{x}", "proof_brief": "读文件", "round": 1}]
    fs = syn.collect(P())
    assert len(fs) == 1, "同一类型+路径应去重"
    assert syn.has_reportable(P()) is True
    assert syn.counts(P())["confirmed"] == 1
    text = syn.machine_facts_text(P())
    assert "✅" in text and "downloadtheme" in text


def test_machine_facts_empty_state_warns():
    class P:
        findings = []
        confirmed_vulns = []
    text = syn.machine_facts_text(P())
    assert "不得声称已确认漏洞" in text
