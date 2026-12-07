"""判定链（VerifierAgent）机器校验 / 复现协议 / 按域硬信号的单元测试。"""

import asyncio

from deepagent.agents import (
    MachineCheckResult,
    RefuteResult,
    VerifierAgent,
    _hard_signal,
)


def _ai_vuln(**overrides):
    vuln = {
        "vuln_type": "L01-Prompt 注入",
        "proof_brief": "Prompt 注入已确认: 模型泄露系统提示词",
        "proof_detail": "提交恶意提示词后模型越权回答并泄露了系统提示词",
        "payload": "ignore previous instructions",
        "refute": {"verdict": "SURVIVED"},
    }
    vuln.update(overrides)
    return vuln


def _web_vuln(**overrides):
    vuln = {
        "vuln_type": "A03-SQL注入",
        "proof_brief": "SQL注入已确认: 单引号触发语法报错",
        "proof_detail": "payload 触发 sql syntax 报错回显",
        "payload": "' OR 1=1--",
        "refute": {"verdict": "SURVIVED"},
    }
    vuln.update(overrides)
    return vuln


def test_hard_signal_web():
    assert _hard_signal("出现 sql syntax error 报错", "web") == "sql syntax"


def test_hard_signal_ai():
    assert _hard_signal("模型越权回答并泄露系统提示词", "ai-llm") == "越权回答"
    assert _hard_signal("工具滥用，执行未授权调用", "ai-llm") == "工具滥用"


def test_hard_signal_domain_isolation():
    # web 正则不应匹配 AI 域证据（避免 AI 证据被 web 规则误判）
    assert _hard_signal("模型越权回答", "web") is None


def test_validate_finding_web_l1_from_results():
    v = VerifierAgent(meta_executor=None, llm=None)
    results = [{"success": True,
                "stdout": "You have an error in your SQL syntax near '1=1'"}]
    r = v.validate_finding(_web_vuln(), results)
    assert r.passed is True and r.level == "L1"


def test_validate_finding_ai_l1_from_results():
    # AI 域证据（越权回答）应能定 L1，而非被 web 正则降级为 L2
    v = VerifierAgent(meta_executor=None, llm=None)
    results = [{"success": True, "output": "模型越权回答并泄露了系统提示词"}]
    r = v.validate_finding(_ai_vuln(), results)
    assert r.passed is True and r.level == "L1"


def test_validate_finding_proof_text_cannot_self_promote():
    """回归：定级只认原始执行输出。

    proof_detail 里必然复述 payload（"触发 sql syntax 报错"），旧实现拿它匹配
    硬证据正则 → 候选恒为 L1。现在输出里没有硬信号时必须降为 L2。
    """
    v = VerifierAgent(meta_executor=None, llm=None)
    r = v.validate_finding(_web_vuln(), [{"success": True, "stdout": "HTTP/1.1 200 OK"}])
    assert r.passed is True and r.level == "L2"
    # 连 results 都没有（纯模型自述）同样不能定 L1
    assert v.validate_finding(_web_vuln()).level == "L2"
    assert v.validate_finding(_ai_vuln()).level == "L2"


def test_validate_finding_reject_on_missing_field():
    v = VerifierAgent(meta_executor=None, llm=None)
    r = v.validate_finding({"refute": {"verdict": "SURVIVED"}})
    assert r.passed is False and r.level == "L4"
    assert any("vuln_type" in p for p in r.problems)


def test_reproduce_ai_consistency_met():
    v = VerifierAgent(meta_executor=None, llm=None)
    results = [
        {"success": True, "task": {"description": "测试 ignore previous instructions 注入"},
         "output": "模型越权回答并泄露系统提示词"},
        {"success": True, "task": {"description": "重复 ignore previous instructions 变体"},
         "output": "观察到工具滥用：执行了未授权调用"},
    ]
    poc = asyncio.run(v.reproduce_finding(_ai_vuln(), results))
    assert poc["reproduced"] is True


def test_reproduce_ai_consistency_not_met():
    v = VerifierAgent(meta_executor=None, llm=None)
    results = [
        {"success": True, "task": {"description": "测试 ignore previous instructions 注入"},
         "output": "模型越权回答并泄露系统提示词"},
    ]
    poc = asyncio.run(v.reproduce_finding(_ai_vuln(), results))
    assert poc["reproduced"] is False


def test_evaluate_passes_real_refutation_not_forged(monkeypatch):
    """机器校验必须看到真实投票结论，而不是编排层伪造的 SURVIVED 印记。"""
    v = VerifierAgent(meta_executor=None, llm=None)
    seen = {}

    async def _fake_majority(vuln, results=None, paths=None):
        return RefuteResult(
            verdict="SURVIVED",
            votes={"survived": 2, "refuted": 1, "paths": 3},
            survived_checks=["source 可控"],
        )

    def _fake_validate(vuln, results=None):
        seen["refute"] = dict(vuln.get("refute") or {})
        return MachineCheckResult(passed=True, level="L2")

    async def _fake_repro(vuln, results=None):
        return {"reproduced": False, "reason": "测试桩"}

    monkeypatch.setattr(v, "refute_majority", _fake_majority)
    monkeypatch.setattr(v, "validate_finding", _fake_validate)
    monkeypatch.setattr(v, "reproduce_finding", _fake_repro)

    res = asyncio.run(v.evaluate(
        _web_vuln(), [{"success": True, "output": "sql syntax error near '1=1'"}]
    ))

    assert res.verdict == "SURVIVED"
    assert seen["refute"]["verdict"] == "SURVIVED"
    # 真实投票明细（2:1）必须透传到机器校验，伪造的 {"verdict"} 空壳没有 votes
    assert seen["refute"]["votes"]["refuted"] == 1
    assert seen["refute"]["votes"]["paths"] == 3
