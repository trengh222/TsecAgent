"""probe_param 单测：编码变体、分类、探测结论。"""
from __future__ import annotations

from deepagent import param_probe


class FakeClient:
    """按 params 里的值返回不同长度，模拟"某种编码才命中"。"""

    def __init__(self, hits=None, sizes=None):
        self.hits = hits or {}
        self.sizes = sizes or {}
        self.calls = []

    def request(self, method, url, **kwargs):
        value = (kwargs.get("params") or kwargs.get("data") or {}).get("p", "")
        self.calls.append((method, url, value))
        size = self.sizes.get(value, 70)
        text = self.hits.get(value, "x" * size)
        return {"status": 200, "len": len(text), "text": text}


def test_variants_cover_common_encodings_and_dedupe():
    names = [name for name, _ in param_probe.variants("/flag")]
    assert names[0] == "raw"
    for expected in ("urlencode", "base64", "base64_nopad", "hex", "double_urlencode"):
        assert expected in names
    values = [value for _, value in param_probe.variants("/flag")]
    assert len(values) == len(set(values)), "变体不应重复"
    assert param_probe.variants("") == []


def test_variants_base64_matches_safe64_of_flag():
    mapping = dict(param_probe.variants("/flag"))
    assert mapping["base64"] == "L2ZsYWc="
    assert mapping["base64_nopad"] == "L2ZsYWc"


def test_probe_finds_encoded_hit():
    client = FakeClient(hits={"L2ZsYWc=": "NSSCTF{local-param-hunt-ok}"})
    out = param_probe.probe(client, "http://t/admin.php", "p", "/flag", baseline_len=70)
    assert out["ok"] is True
    assert out["best"]["encoding"] == "base64"
    assert out["best"]["kind"] == "hit"
    assert "base64" in out["probe"]


def test_probe_reports_same_length_as_not_encoding_problem():
    client = FakeClient(sizes={})
    out = param_probe.probe(client, "http://t/a", "p", "/flag", baseline_len=70)
    kinds = {row["kind"] for row in out["tried"]}
    assert kinds == {"same"}
    assert "不是简单的编码" in out["probe"]


def test_probe_tolerates_request_errors():
    class Boom:
        def request(self, *a, **k):
            raise RuntimeError("connection refused")

    out = param_probe.probe(Boom(), "http://t/a", "p", "1", baseline_len=0)
    assert out["tried"] and all(row["kind"] == "error" for row in out["tried"])
    assert "编码" in out["probe"]


def test_classify_handles_soft_404_tolerance():
    assert param_probe.classify(200, 118, 115) == "same"      # 同长兜底页
    assert param_probe.classify(200, 400, 115) == "different"  # 长度差明显
    assert param_probe.classify(0, 0) == "error"
    assert param_probe.classify(500, 10) == "error"


def test_probe_raw_replaces_literal_values_and_flags_hit(monkeypatch):
    """有原文时按原文重放：只换字面值，命中 base64 变体即判 hit。"""
    sent = []

    def _fake_send(raw, **kw):
        sent.append(raw)
        body = "flag{NSSCTF_demo_ok}" if "L2ZsYWc" in raw else "ok"
        return {"ok": True, "status": 200, "len": len(body), "text": body,
                "headers": {}, "via": "test"}

    monkeypatch.setattr("deepagent.caido_replay.send_raw", _fake_send)
    raw = "GET /admin.php?m=ui&f=downloadtheme&theme=/flag HTTP/1.1\r\nHost: t\r\n\r\n"
    out = param_probe.probe_raw(raw, "theme", "/flag", max_variants=8)
    assert out["via"] == "caido_raw" and out["ok"] is True
    encodings = [row["encoding"] for row in out["tried"]]
    assert "base64" in encodings or "base64_nopad" in encodings
    assert any(row["kind"] == "hit" for row in out["tried"])
    assert out["best"] and out["best"]["kind"] == "hit"
    # 原文的其它字节保持不变（方法/路径/参数名）
    assert all(r.startswith("GET /admin.php?m=ui&f=downloadtheme&theme=") for r in sent)


def test_probe_raw_uses_baseline_raw_for_same_length(monkeypatch):
    monkeypatch.setattr("deepagent.caido_replay.send_raw", lambda raw, **kw: {
        "ok": True, "status": 200, "len": 115, "text": "same", "headers": {}})
    raw = "GET /a?p=%2Fflag HTTP/1.1\r\nHost: t\r\n\r\n"
    out = param_probe.probe_raw(raw, "p", "/flag", max_variants=2, baseline_raw=raw)
    assert out["baseline_len"] == 115
