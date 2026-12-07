"""响应差分单测：变体替换、判据、渲染。"""

from __future__ import annotations

from deepagent import response_diff as rd


class FakeClient:
    def __init__(self, responses):
        self.responses = responses  # url 子串 -> (status, len, text)
        self.calls = []

    def request(self, *, method="GET", url="", session=None, follow=False, timeout=0):
        self.calls.append(url)
        for needle, (status, length, text) in self.responses.items():
            if needle in url:
                return {"ok": True, "status": status, "len": length, "text": text}
        return {"ok": True, "status": 200, "len": 70, "text": "请选择要下载的主题"}


def test_set_query_replaces_and_appends():
    assert "theme=b" in rd.set_query("http://h/a?theme=a&x=1", "theme", "b")
    assert "x=1" in rd.set_query("http://h/a?theme=a&x=1", "theme", "b")
    assert "p=2" in rd.set_query("http://h/a", "p", "2")


def test_default_variants_prefer_safe64_before_std_base64():
    variants = rd.default_variants("/flag")
    safe64 = "L2ZsYWc"
    std = "L2ZsYWc="
    assert safe64 in variants and std in variants
    assert variants.index(safe64) < variants.index(std)


def test_run_detects_hit_on_length_and_content():
    client = FakeClient({"theme=L2ZsYWc": (200, 27, "NSSCTF{local-param-hunt-ok}")})
    out = rd.run(client, "http://h/admin.php?m=ui&f=downloadtheme&theme=x", param="theme")
    assert out["ok"] and out["verdict"] == "hit"
    assert out["best"]["len"] == 27
    assert "命中" in out["probe"]


def test_run_reports_different_when_length_changes():
    client = FakeClient({"theme=b": (200, 120, "文件不存在")})
    out = rd.run(client, "http://h/d?theme=x", param="theme",
                 variants=["a", "b"])
    assert out["verdict"] == "different"
    assert any(r["verdict"] == "different" for r in out["tried"])
    assert "有差异" in out["probe"]


def test_run_all_same_says_parameter_may_be_ignored():
    client = FakeClient({})
    out = rd.run(client, "http://h/d?theme=x", param="theme", variants=["/flag", "L2ZsYWc"])
    assert out["verdict"] == "same"
    assert "同长" in out["probe"] and "不存在」" not in out["probe"]


def test_run_requires_url_and_survives_client_error():
    assert rd.run(FakeClient({}), "")["ok"] is False

    class Boom:
        def request(self, **kw):
            raise RuntimeError("proxy down")

    out = rd.run(Boom(), "http://h/d?theme=x", param="theme", variants=["a"])
    assert out["ok"] is False or out["verdict"] == "error"


def test_render_contains_table_and_conclusion():
    client = FakeClient({"theme=L2ZsYWc": (200, 27, "NSSCTF{x}")})
    out = rd.run(client, "http://h/d?theme=x", param="theme")
    text = rd.render(out)
    assert "响应差分" in text and "→ hit" in text
    assert "NSSCTF{" in text or "命中" in text


def test_hit_carries_body_excerpt_and_artifact():
    """命中的那一次必须把正文片段带出来。

    2026-12-03 skills1 实测：verdict=hit 但结果里只有长度，模型与 goal_artifact
    扫描都看不到 flag，最后整轮被判"没读到目标物"。
    """
    flag = "NSSCTF{local-param-hunt-ok}"
    client = FakeClient({"theme=L2ZsYWc": (200, 27, flag)})
    out = rd.run(client, "http://h/d?theme=x", param="theme")
    assert out["verdict"] == "hit"
    assert out["artifacts"] == [flag]
    assert flag in out["best_text"]
    assert flag in (out["best"] or {}).get("excerpt", "")
    assert flag in rd.render(out)
