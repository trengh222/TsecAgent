# -*- coding: utf-8 -*-
"""P0-1/2：意图编译与 DVM 证据验算的单元测试。"""
from deepagent import intent
from deepagent import verifier


def test_compile_task_fills_weak_hypothesis():
    task = {"tool": "source_audit", "arguments": {"url": "http://t/www.zip"}}
    out = intent.compile_task(task)
    it = out["intent"]
    assert it["hypothesis"] and "sink" in it["hypothesis"]
    assert it["expected"] and "入口" in it["expected"]
    assert out["hypothesis"] == it["hypothesis"]


def test_compile_task_keeps_strong_hypothesis():
    task = {"tool": "http_request", "hypothesis": "后台 downloadtheme 的 theme 参数可读 /flag",
            "arguments": {"url": "http://t/admin.php"}}
    out = intent.compile_task(task)
    assert out["hypothesis"].startswith("后台 downloadtheme")


def test_compile_tasks_skips_non_dict():
    out = intent.compile_tasks([{"tool": "http_surface"}, "x", None])
    assert len(out) == 1 and out[0]["intent"]["purpose"]


def test_render_hint_lists_hypotheses():
    compiled = intent.compile_tasks([{"tool": "cred_spray"}, {"tool": "verify_session"}])
    text = intent.render_hint(compiled)
    assert "cred_spray" in text and "假设=" in text


def test_verify_file_read_accepts_flag():
    out = verifier.verify_file_read(200, "xx NSSCTF{abc12345} yy")
    assert out["verdict"] == "accept" and "目标物" in out["reasons"][0]


def test_verify_file_read_accepts_passwd():
    out = verifier.verify_file_read(200, "root:x:0:0:root:/root:/bin/bash\n")
    assert out["verdict"] == "accept"


def test_verify_file_read_refutes_login_page():
    body = '<html><form action="/login"><input name="password"></form></html>'
    out = verifier.verify_file_read(200, body)
    assert out["verdict"] == "refute"


def test_verify_file_read_refutes_404_and_empty():
    assert verifier.verify_file_read(404, "not found")["verdict"] == "refute"
    assert verifier.verify_file_read(200, "")["verdict"] == "refute"


def test_verify_sqli_accepts_length_diff():
    base = {"status": 200, "text": "a" * 100}
    probe = {"status": 200, "text": "a" * 300}
    assert verifier.verify_sqli(base, probe)["verdict"] == "accept"


def test_verify_sqli_refutes_identical():
    base = {"status": 200, "text": "same"}
    probe = {"status": 200, "text": "same"}
    assert verifier.verify_sqli(base, probe)["verdict"] == "refute"


def test_verify_claim_dispatch_and_evidence():
    claim = verifier.verify_claim("任意文件读取", {"url": "http://t/f"},
                                  {"status": 200, "text": "NSSCTF{abc12345}"})
    assert claim["verdict"] == "accept"
    ev = verifier.evidence_of({"method": "GET", "url": "http://t/f"},
                              {"status": 200, "text": "abc"})
    assert ev["request"]["method"] == "GET"
    assert ev["response"]["status"] == 200 and ev["response"]["excerpt"] == "abc"


def test_dvm_probe_accepts_flag_and_refutes_login():
    import asyncio
    from deepagent.nodes.executor import ExecutorMixin

    class FakeMeta:
        def __init__(self, text):
            self.text = text

        async def execute(self, payload):
            return {"success": True, "output": {"status": 200, "text": self.text}}

    ex = ExecutorMixin.__new__(ExecutorMixin)
    task = {"tool": "confirm_file_read", "arguments": {"url": "http://t/f"}}
    out = {"vuln_type": "任意文件读取"}

    ex.meta_executor = FakeMeta("NSSCTF{abc12345}")
    claim = asyncio.run(ex._dvm_probe(task, out))
    assert claim["verdict"] == "accept" and claim["evidence"]["request"]["url"] == "http://t/f"

    ex.meta_executor = FakeMeta('<form><input name="password"></form>')
    claim = asyncio.run(ex._dvm_probe(task, out))
    assert claim["verdict"] == "refute"


def test_dvm_probe_500_is_unknown_not_refute():
    """目标被写坏后重放 500，不能当作“证伪”抹掉先前在 200 基线上取到的确认。"""
    import asyncio
    from deepagent.nodes.executor import ExecutorMixin

    class FakeMeta500:
        async def execute(self, payload):
            return {"success": True, "output": {"status": 500, "text": "system error"}}

    ex = ExecutorMixin.__new__(ExecutorMixin)
    ex.meta_executor = FakeMeta500()
    claim = asyncio.run(ex._dvm_probe(
        {"tool": "confirm_deser", "arguments": {"url": "http://t/api/list"}},
        {"vuln_type": "反序列化"}))
    assert claim["verdict"] == "unknown"
    assert any("基线已变化" in r for r in claim["reasons"])


def test_gate_keeps_confirm_deser_without_param():
    from deepagent.intent import gate_tasks

    # 独立模式下反序列化确证必须由 deser 子代理发起（root 自行排的会被证据门拒绝）
    kept, stats = gate_tasks([{
        "tool": "confirm_deser",
        "source": "subagent",
        "arguments": {"url": "http://t/api/list", "write_url": "http://t/api/update",
                      "write_param": "data"},
    }])
    assert len(kept) == 1
    assert not stats.get("rejected")


def test_gate_rejects_confirm_cmdi_without_param():
    from deepagent.intent import gate_tasks

    kept, stats = gate_tasks([{
        "tool": "confirm_cmdi",
        "arguments": {"url": "http://t/x"},
    }])
    assert kept == []
    assert stats.get("rejected")
