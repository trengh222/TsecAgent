"""前端情报抽取（js_intel）的单元测试。"""
from __future__ import annotations

import pytest

from deepagent import js_intel as ji


JS_SAMPLE = """
<script src="/static/js/jquery-1.12.4.min.js"></script>
<script>
  // 接口 /admin.php?m=ui&f=downloadtheme 需要 theme 参数
  fetch('/api/user/list?page=1&keyword=x');
  axios.post("/index.php?m=message&f=send", {content: 'hi'});
  var params = {theme: 'default', file: 'header.html'};
  var api_key = "a1b2c3d4e5f6g7h8";
  //# sourceMappingURL=/static/js/app.js.map
</script>
"""


@pytest.fixture(autouse=True)
def _clean():
    ji.reset()
    yield
    ji.reset()


def test_extract_endpoints_params_versions_secrets():
    intel = ji.extract(JS_SAMPLE, base="http://t.local/")
    joined = " ".join(intel["endpoints"])
    assert "/api/user/list" in joined
    assert "m=message&f=send" in joined
    assert "keyword" in intel["params"]
    assert "page" not in intel["params"]           # 分页噪声被忽略
    assert "theme" in intel["params"] and "file" in intel["params"]
    assert any("jquery 1.12.4" in v for v in intel["versions"])
    assert any("a1b2c3d4e5f6g7h8" in s["value"] for s in intel["secrets"])
    assert any("app.js.map" in m for m in intel["maps"])
    assert any("downloadtheme" in n for n in intel["notes"])


def test_extract_keeps_same_origin_absolute_urls_only():
    intel = ji.extract(
        'fetch("http://t.local/api/a"); fetch("https://other.example/api/b");',
        base="http://t.local/",
    )
    assert "http://t.local/api/a" in intel["endpoints"]
    assert not any("other.example" in e for e in intel["endpoints"])


def test_extract_empty_text_returns_empty_struct():
    intel = ji.extract("", base="http://t.local/")
    assert intel["endpoints"] == [] and intel["params"] == []
    assert ji.render(intel) == ""


def test_merge_dedupes_and_keeps_order():
    a = ji.extract("fetch('/api/a?x=1');", base="http://t.local/")
    b = ji.extract("fetch('/api/a?x=1'); fetch('/api/b?y=2');", base="http://t.local/")
    merged = ji.merge(a, b)
    joined = " ".join(merged["endpoints"])
    assert merged["endpoints"].count(next(e for e in merged["endpoints"] if "/api/a" in e)) == 1
    assert "/api/b" in joined
    assert merged["params"].count("x") == 1 and "y" in merged["params"]


def test_render_contains_sections_and_is_capped():
    intel = ji.extract(JS_SAMPLE, base="http://t.local/")
    text = ji.render(intel, max_chars=600)
    assert "前端情报" in text
    assert "接口/路径" in text and "参数名" in text and "组件版本" in text
    assert len(text) <= 600


def test_record_and_latest_by_origin():
    intel = ji.extract("fetch('/api/a');", base="http://t.local/")
    ji.record("http://t.local/index.php", intel)
    assert ji.latest("http://t.local/foo")["endpoints"]
    assert ji.latest("http://other.local/") == {}
    ji.record("http://t.local/", ji.extract("fetch('/api/b');", base="http://t.local/"))
    merged = ji.latest("http://t.local/")
    joined = " ".join(merged["endpoints"])
    assert "/api/a" in joined and "/api/b" in joined
