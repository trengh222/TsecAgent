"""成本控制：证伪两阶段/提前收工 + 轮数收敛 + 提示词预算（静态前缀前置后的截断）。"""
import asyncio
from types import SimpleNamespace

from deepagent.agents import RefuteVote, VerifierAgent
from deepagent.graph import _fit_prompt_budget, _maybe_converge_rounds


def _seq(verdicts, calls):
    seq = list(verdicts)

    async def _stub(self, vuln, results, temperature=0.1):
        calls.append(temperature)
        v = seq.pop(0)
        return RefuteVote(verdict=v, rebuttal=v, missing=[])

    return _stub


def test_early_stop_when_unanimous(monkeypatch):
    calls = []
    monkeypatch.setattr(VerifierAgent, "refute_candidate",
                        _seq(["REFUTED", "REFUTED", "REFUTED"], calls))
    v = VerifierAgent(meta_executor=None, llm=None)
    res = asyncio.run(v.refute_majority({"vuln_type": "A03-SQL注入"}, [], paths=3))
    assert res.verdict == "REFUTED"
    assert len(calls) == 2, "两票一致即已定论，第三路不该再跑"
    assert res.votes["collected"] == 2
    assert res.votes["refuted"] == 2
    assert res.votes["paths"] == 3


def test_no_early_stop_when_split(monkeypatch):
    calls = []
    monkeypatch.setattr(VerifierAgent, "refute_candidate",
                        _seq(["SURVIVED", "REFUTED", "SURVIVED"], calls))
    v = VerifierAgent(meta_executor=None, llm=None)
    res = asyncio.run(v.refute_majority({"vuln_type": "A03-SQL注入"}, [], paths=3))
    assert len(calls) == 3, "1:1 时必须跑满三路"
    assert res.verdict == "SURVIVED"


def test_early_stop_disabled_runs_all_paths(monkeypatch):
    calls = []
    monkeypatch.setattr(VerifierAgent, "refute_candidate",
                        _seq(["REFUTED", "REFUTED", "REFUTED"], calls))
    v = VerifierAgent(meta_executor=None, llm=None)
    res = asyncio.run(v.refute_majority({"vuln_type": "A03-SQL注入"}, [], paths=3,
                                        early_stop=False))
    assert len(calls) == 3
    assert res.verdict == "REFUTED"


def test_majority_decided_math():
    s = RefuteVote(verdict="SURVIVED", rebuttal="")
    r = RefuteVote(verdict="REFUTED", rebuttal="")
    assert VerifierAgent._majority_decided([s, s], 1) is True
    assert VerifierAgent._majority_decided([r, r], 1) is True
    assert VerifierAgent._majority_decided([s, r], 1) is False


def test_fit_prompt_budget_keeps_head_rules():
    """规则块前置后，超预算时保头砍尾，规则不能丢。"""
    head = "角色说明\n━━━ 规划原则（强制执行）━━━\n1. 规则：禁止编造 payload\n"
    prompt = head + "X" * 9000
    out = _fit_prompt_budget(prompt, 3000)
    assert len(out) <= 3000
    assert out.startswith("角色说明")
    assert "禁止编造 payload" in out
    assert "后续内容已省略" in out

def _seq_rebuttal(pairs, calls):
    seq = list(pairs)

    async def _stub(self, vuln, results, temperature=0.1):
        calls.append(temperature)
        verdict, rebuttal = seq.pop(0)
        return RefuteVote(verdict=verdict, rebuttal=rebuttal, missing=[])

    return _stub


def test_two_stage_decisive_refute_single_call(monkeypatch):
    calls = []
    monkeypatch.setattr(
        VerifierAgent, "refute_candidate",
        _seq_rebuttal([("REFUTED", "输出中没有出现 payload ' OR 1=1，无法回读")], calls))
    v = VerifierAgent(meta_executor=None, llm=None)
    res = asyncio.run(v.refute_majority({"vuln_type": "A03-SQL注入"}, [], paths=3))
    assert res.verdict == "REFUTED"
    assert len(calls) == 1, "事实性证伪不需要第二票"
    assert res.votes["collected"] == 1


def test_two_stage_escalates_when_refute_is_uncertain(monkeypatch):
    calls = []
    monkeypatch.setattr(
        VerifierAgent, "refute_candidate",
        _seq_rebuttal([("REFUTED", "证据不足以证明该请求确实发生过"),
                       ("REFUTED", "证据链不完整")], calls))
    v = VerifierAgent(meta_executor=None, llm=None)
    res = asyncio.run(v.refute_majority({"vuln_type": "A03-SQL注入"}, [], paths=3))
    assert res.verdict == "REFUTED"
    assert len(calls) == 2, "非决定性证伪要走多数裁定"
    assert res.votes["collected"] == 2


def test_maybe_converge_rounds_does_not_shrink_when_idle():
    """v2 语义：停滞只记日志，不再把 total_rounds 压到当前轮（否则 9 轮计划 3 轮收场）。"""
    planner = SimpleNamespace(total_rounds=8, no_finding_streak=3, confirmed_vulns=[])
    st = SimpleNamespace(planner=planner, execution_round=4)
    assert _maybe_converge_rounds(st) is False
    assert planner.total_rounds == 8


def test_maybe_converge_rounds_keeps_when_finding_or_short():
    planner = SimpleNamespace(total_rounds=8, no_finding_streak=3,
                              confirmed_vulns=[{"vuln_type": "A03-SQL注入"}])
    assert _maybe_converge_rounds(
        SimpleNamespace(planner=planner, execution_round=4)) is False
    planner2 = SimpleNamespace(total_rounds=8, no_finding_streak=2, confirmed_vulns=[])
    assert _maybe_converge_rounds(
        SimpleNamespace(planner=planner2, execution_round=4)) is False
    planner3 = SimpleNamespace(total_rounds=5, no_finding_streak=3, confirmed_vulns=[])
    assert _maybe_converge_rounds(
        SimpleNamespace(planner=planner3, execution_round=4)) is False

def test_maybe_converge_rounds_unproductive_streak_keeps_rounds():
    """unproductive 达标同样只提醒：收尾由覆盖度规则负责。"""
    planner = SimpleNamespace(total_rounds=9, no_finding_streak=1,
                              unproductive_streak=5, confirmed_vulns=[])
    st = SimpleNamespace(planner=planner, execution_round=4)
    assert _maybe_converge_rounds(st) is False
    assert planner.total_rounds == 9
