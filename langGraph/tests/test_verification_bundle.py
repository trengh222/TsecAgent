# -*- coding: utf-8 -*-
"""P3.1：LLM 证伪票 + 请求级重放票的合并裁决。"""
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import asyncio

from deepagent import finding as F
from deepagent import redblue


def _finding(status=F.STATUS_CONFIRMED, confidence=F.L1) -> F.Finding:
    return F.Finding(
        id="F-test0001", vuln_type="file_read", title="任意文件读取",
        severity="high", cwe="CWE-22", status=status, confidence=confidence,
        evidence=F.EvidenceCard(
            entry={"url": "http://t/admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc=",
                   "method": "GET", "auth": "session"},
            primitive="confirm_file_read 确认 theme 参数读取 /flag",
            requests=[{"url": "http://t/admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc=",
                       "param": "theme"}],
            baselines=[], artifact="NSSCTF{demo-flag}",
            reachability={"default_on": False, "auth_required": True, "precondition": "admin"},
            refute={"verdict": "SURVIVED", "votes": [], "rebuttal": ""},
        ),
        verification=[], poc="theme=L2ZsYWc=", fix="",
        provenance={"finder": "executor"}, round=1,
    )


def _llm(f, verdict):
    F.add_llm_verdict(f, verdict, rebuttal="r")
    return f


def _replay(f, verdict):
    f.verification.append({"kind": F.KIND_REPLAY, "engine": "redblue.red",
                           "verdict": verdict, "ok": verdict == F.STATUS_SURVIVED})
    return f


def test_llm_refuted_downgrades_even_if_replay_survived():
    f = _llm(_replay(_finding(), F.STATUS_SURVIVED), F.STATUS_REFUTED)
    F.apply_bundle(f)
    assert f.combined_verdict() == "REFUTED"
    assert f.status == F.STATUS_REFUTED and f.confidence == F.L4
    assert f.reportable() is False


def test_replay_refuted_downgrades_even_if_llm_survived():
    f = _llm(_replay(_finding(), F.STATUS_REFUTED), F.STATUS_SURVIVED)
    F.apply_bundle(f)
    assert f.combined_verdict() == "REFUTED"
    assert f.status == F.STATUS_REFUTED and f.reportable() is False


def test_all_survived_keeps_l1():
    f = _llm(_replay(_finding(), F.STATUS_SURVIVED), F.STATUS_SURVIVED)
    F.apply_bundle(f)
    assert f.combined_verdict() == "SURVIVED"
    assert f.status == F.STATUS_CONFIRMED and f.confidence == F.L1
    assert f.reportable() is True


def test_missing_llm_vote_caps_l2():
    f = _replay(_finding(), F.STATUS_SURVIVED)
    F.apply_bundle(f)
    assert f.combined_verdict() == "WEAK"
    assert f.confidence == F.L2 and f.status == F.STATUS_SURVIVED
    assert f.reportable() is True


def test_inconclusive_llm_caps_l2():
    f = _llm(_replay(_finding(), F.STATUS_SURVIVED), "INCONCLUSIVE")
    F.apply_bundle(f)
    assert f.combined_verdict() == "WEAK"
    assert f.confidence == F.L2


def test_redblue_votes_are_replay_kind_and_cap():
    async def run(tool, args):
        return {"ok": True, "verdict": "confirmed", "evidence": "flag{x}"}

    f = _finding()
    out = asyncio.run(redblue.adjudicate(
        f, tool="confirm_file_read", arguments={"value": "/flag"},
        run_tool=run))
    kinds = {v.get("kind") for v in out.verification}
    assert kinds == {F.KIND_REPLAY}
    F.apply_bundle(out)
    assert out.confidence == F.L2          # 只有重放票，没有 LLM 票
    assert out.reportable() is True


def test_render_verification_mentions_both_sources():
    f = _llm(_replay(_finding(), F.STATUS_SURVIVED), F.STATUS_SURVIVED)
    text = F.render_verification(f)
    assert "LLM 证伪" in text and "重放" in text and "SURVIVED" in text


def test_to_verifier_vuln_prefers_raw_result():
    f = _replay(_finding(), F.STATUS_SURVIVED)
    raw = {"ok": True, "verdict": "confirmed",
           "probe": "参数 theme 接受 base64 路径并返回文件内容",
           "evidence": "NSSCTF{raw-flag}"}
    vuln = F.to_verifier_vuln(f, {"arguments": {"theme": "L2ZsYWc="}}, result=raw)
    assert "NSSCTF{raw-flag}" in vuln["proof_detail"]
    assert "redblue" not in vuln["proof_detail"]
    assert vuln["payload"].startswith("{")

