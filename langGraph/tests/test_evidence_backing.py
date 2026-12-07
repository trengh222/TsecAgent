"""L5-3 证据回读：确认前必须能对上 Planner 引用的 E{id}。

背景：提示词要求引用证据时写"基于证据 E7"，但旧链路里没有任何环节检查
E7 是否存在、内容是否支持结论。模型可以引用不存在的编号，或者引用一条
与该漏洞无关的 404 报错，确认照样通过。
"""

from deepagent.agents import VerifierAgent

PAYLOAD = "' OR 1=1--"
VULN = {
    "vuln_type": "A03-SQL注入",
    "proof_brief": "SQL注入已确认: 单引号触发语法报错",
    "proof_detail": "基于证据 E7 复现：payload 触发 sql syntax error",
    "payload": PAYLOAD,
}
VAULT = [
    {"id": 7, "text": "HTTP 500 sql syntax error near \"' OR 1=1--\"", "desc": "登录接口报错"},
    {"id": 8, "text": "404 Not Found", "desc": "无关请求"},
]


def _verifier() -> VerifierAgent:
    return VerifierAgent(meta_executor=None, llm=None)


def test_cited_evidence_with_payload_is_accepted():
    ok, reason = _verifier().verify_evidence(VULN, VAULT)
    assert ok is True and reason == ""


def test_missing_evidence_id_is_rejected():
    vuln = dict(VULN, proof_detail="基于证据 E9 复现：payload 触发 sql syntax error")
    ok, reason = _verifier().verify_evidence(vuln, VAULT)
    assert ok is False
    assert "E9" in reason


def test_cited_but_irrelevant_evidence_is_rejected():
    vuln = dict(VULN, proof_detail="基于证据 E8 复现：payload 触发 sql syntax error")
    ok, reason = _verifier().verify_evidence(vuln, VAULT)
    assert ok is False
    assert "payload" in reason or "硬信号" in reason


def test_hard_signal_alone_counts_as_backing():
    vuln = {
        "vuln_type": "A03-SQL注入",
        "proof_brief": "SQL注入已确认",
        "proof_detail": "基于证据 E7 的回显",
        "payload": "' AND SLEEP(5)--",   # 原文里没有这条 payload，但有硬信号
    }
    ok, _ = _verifier().verify_evidence(vuln, VAULT)
    assert ok is True


def test_no_citation_or_empty_vault_is_not_blocked():
    plain = dict(VULN, proof_detail="payload 触发 sql syntax error，回显在响应体里")
    assert _verifier().verify_evidence(plain, VAULT) == (True, "")
    assert _verifier().verify_evidence(VULN, []) == (True, "")
