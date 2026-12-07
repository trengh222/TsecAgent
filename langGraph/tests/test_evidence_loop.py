"""证据闭环（P0）回归：原文落盘回读 / 证伪第三态 / 方向禁用集 / 证据缺口账本。

对应 m03708「改吧」三项：
① 工具输出原文落盘（raw_ref），判定与证据回读不再依赖被截断的预览；
② 证伪新增 INCONCLUSIVE（缺失什么补什么），不再非黑即白；
③ force_pivot 真排除（banned_directions），同一方向连续失败后不再原地打转。
"""

import asyncio

import pytest

from deepagent import agents as ag
from deepagent import graph as g
from deepagent.agents import RefuteResult, RefuteVote, VerifierAgent
from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph
from deepagent.mcp.executors import meta_executor as me


def _graph(max_iterations: int = 6) -> DeepAgentGraph:
    gr = object.__new__(DeepAgentGraph)
    gr.max_iterations = max_iterations
    gr._evidence_seen = set()
    gr._evidence_id = 0
    return gr


def _state(**planner) -> DeepAgentState:
    st = DeepAgentState(current_goal="对 http://t.local 做渗透测试")
    for k, v in planner.items():
        setattr(st.planner, k, v)
    return st


# ── ① 原文落盘与回读 ────────────────────────────────────────────────────

def test_raw_output_saved_and_read_back(tmp_path, monkeypatch):
    monkeypatch.setattr(me, "_RAW_DIR", tmp_path / "raw")
    big = {"stdout": "A" * 7000, "status_code": 500}
    ref = me._save_raw_output("execute_python", big)

    assert ref and ref.endswith(".json")
    text = ag._read_raw_text(ref)
    assert len(text) > 6000, "回读必须是完整原文，不是 _smart_trim 过的预览"
    assert "500" in text


def test_read_raw_text_tolerates_missing_file(tmp_path):
    assert ag._read_raw_text(str(tmp_path / "nope.json")) == ""
    assert ag._read_raw_text("") == ""


def test_evidence_entries_carry_text_and_raw_ref():
    gr = _graph()
    evs = gr._extract_evidence(
        [{"output": "SQL syntax error near '1' OR '1'='1 " * 4, "raw_ref": "data/raw/x.json"}],
        1,
    )
    assert evs, "含漏洞关键词的输出必须进证据库"
    assert evs[0]["text"], "verify_evidence 读的是 text，缺了就必然误杀引用"
    assert evs[0]["raw_ref"] == "data/raw/x.json"


def test_verify_evidence_reads_text_field():
    v = VerifierAgent(meta_executor=None, llm=None)
    vuln = {"payload": "1' OR '1'='1", "vuln_type": "A03-SQL注入",
            "proof_brief": "SQL注入已确认: 单引号触发语法报错",
            "proof_detail": "payload 触发 sql syntax 报错回显"}
    ok, reason = v.verify_evidence(
        dict(vuln, evidence_refs=["E1"]),
        [{"id": 1, "text": "You have an error in your SQL syntax near '1' OR '1'='1'"}],
    )
    assert ok is True, reason


# ── ② 证伪第三态 ────────────────────────────────────────────────────────

def test_refute_vote_accepts_inconclusive_with_missing():
    vote = RefuteVote(verdict="INCONCLUSIVE", rebuttal="缺无 Cookie 基线",
                      missing=["无 Cookie 时的原始响应"])
    assert vote.verdict == "INCONCLUSIVE"
    assert vote.missing


def _fake_candidate(verdicts):
    seq = list(verdicts)

    async def _stub(self, vuln, results, temperature=0.1):
        v = seq.pop(0)
        return RefuteVote(verdict=v, rebuttal=f"{v}-reason",
                          missing=["缺少基线响应"] if v == "INCONCLUSIVE" else [])

    return _stub


def test_refute_majority_three_way_tally(monkeypatch):
    v = VerifierAgent(meta_executor=None, llm=None)
    monkeypatch.setattr(VerifierAgent, "refute_candidate", _fake_candidate(
        ["REFUTED", "INCONCLUSIVE", "INCONCLUSIVE"]))

    res = asyncio.run(v.refute_majority({"vuln_type": "A07-身份认证失败"}, [], paths=3))
    assert isinstance(res, RefuteResult)
    assert res.verdict == "INCONCLUSIVE"
    assert res.votes["inconclusive"] == 2
    assert res.votes["survived"] == 0
    assert res.missing, "INCONCLUSIVE 必须带上要补什么"


def test_refute_majority_survived_still_wins(monkeypatch):
    v = VerifierAgent(meta_executor=None, llm=None)
    monkeypatch.setattr(VerifierAgent, "refute_candidate", _fake_candidate(
        ["SURVIVED", "SURVIVED", "INCONCLUSIVE"]))
    res = asyncio.run(v.refute_majority({"vuln_type": "A03-SQL注入"}, [], paths=3))
    assert res.verdict == "SURVIVED"


def test_refute_majority_refuted_beats_inconclusive(monkeypatch):
    v = VerifierAgent(meta_executor=None, llm=None)
    monkeypatch.setattr(VerifierAgent, "refute_candidate", _fake_candidate(
        ["REFUTED", "REFUTED", "INCONCLUSIVE"]))
    res = asyncio.run(v.refute_majority({"vuln_type": "A03-SQL注入"}, [], paths=3))
    assert res.verdict == "REFUTED"


def test_evaluate_short_circuits_on_inconclusive(monkeypatch):
    v = VerifierAgent(meta_executor=None, llm=None)

    async def _majority(vuln, results, paths=None):
        return RefuteResult(verdict="INCONCLUSIVE", votes={"survived": 0, "refuted": 1,
                                                           "inconclusive": 2, "paths": 3},
                            rebuttal="缺基线", missing=["无 Cookie 基线"])

    monkeypatch.setattr(VerifierAgent, "refute_majority", _majority)
    out = asyncio.run(v.evaluate({"vuln_type": "A07-身份认证失败", "payload": "x"}, []))
    assert out.verdict == "INCONCLUSIVE"
    assert out.machine_check is None, "未定论时不得跑机器校验"


# ── ③ 方向禁用集 ────────────────────────────────────────────────────────

def test_banned_direction_cannot_be_chosen():
    st = _state(current_vuln_focus="A03-SQL注入",
                banned_directions=["A01-访问控制"],
                applicable_directions=["A01-访问控制", "A03-SQL注入"])
    new = _graph()._apply_focus_decision(st, {"vuln_focus": "A01-访问控制"})
    assert new != "A01-访问控制"
    assert st.planner.current_vuln_focus == "A03-SQL注入"


def test_force_pivot_bans_previous_direction():
    st = _state(current_vuln_focus="A01-访问控制", force_pivot=True,
                applicable_directions=["A01-访问控制", "A03-SQL注入", "A05-安全配置错误"])
    new = _graph()._apply_focus_decision(st, {"vuln_focus": "A01-访问控制"})
    assert new == "A03-SQL注入"
    assert "A01-访问控制" in st.planner.banned_directions


def test_pick_pivot_skips_banned():
    st = _state(current_vuln_focus="A01-访问控制",
                banned_directions=["A01-访问控制", "A03-SQL注入"],
                applicable_directions=["A01-访问控制", "A03-SQL注入", "A05-安全配置错误"])
    assert _graph()._pick_pivot_direction(st, exclude="A01-访问控制") == "A05-安全配置错误"


# ── 证据缺口账本 ────────────────────────────────────────────────────────

def test_evidence_gaps_merge_dedupe_and_drop():
    gaps = g._merge_evidence_gaps([], ["缺基线", "缺基线"], "A07-身份认证失败", 1)
    assert len(gaps) == 1 and gaps[0]["tries"] == 0

    gaps = g._advance_evidence_gaps(gaps)
    assert gaps[0]["tries"] == 1
    assert g._evidence_gap_hint(gaps).count("缺基线") == 1

    gaps = g._advance_evidence_gaps(gaps)
    assert gaps == [], "两轮没补上就丢弃，避免永久挂着一个补不到的缺口"


def test_evidence_gap_hint_mentions_direction_and_rule():
    hints = g._evidence_gap_hint([{"note": "缺无 Cookie 基线", "focus": "A07-身份认证失败",
                                   "round": 2, "tries": 0}])
    assert "A07-身份认证失败" in hints
    assert "suspected" in hints
