"""Prescan lanes: dirsearch report parsing + JS endpoint extraction."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deepagent.chat_server import (  # noqa: E402
    _dirsearch_cmd_prefix,
    _extract_js_endpoints,
    _extract_js_info,
    _js_script_urls,
    _parse_dirsearch_report,
)


HTML = """
<html><head>
<script src="/static/app.js"></script>
<script src="./theme/x.js?v=1"></script>
<script src="https://cdn.example.org/lib.js"></script>
<script>var a = 1;</script>
</head></html>
"""

JS = """
fetch('/api/user/login', {method: 'POST'});
axios.get("/api/v1/list?page=1");
var img = '/static/logo.png';
var p = '/admin/index.php?m=user';
var abs = 'http://target.local:8080/api/abs';
// api_key = "abcdef1234567890"
"""


def test_js_script_urls_same_origin_only():
    urls = _js_script_urls(HTML, "http://target.local:8080/page/index.html")
    assert "http://target.local:8080/static/app.js" in urls
    assert "http://target.local:8080/page/theme/x.js?v=1" in urls
    assert all("cdn.example.org" not in u for u in urls)


def test_extract_js_endpoints_keeps_api_paths():
    eps = _extract_js_endpoints(JS, "http://target.local:8080/")
    assert "/api/user/login" in eps
    assert "/api/v1/list?page=1" in eps
    assert "/admin/index.php?m=user" in eps
    assert "/api/abs" in eps  # same host absolute URL → path only


def test_extract_js_endpoints_drops_static_assets():
    eps = _extract_js_endpoints(JS, "http://target.local:8080/")
    assert all(not e.endswith(".png") for e in eps)


def test_extract_js_endpoints_dedupes():
    text = "fetch('/api/a');fetch('/api/a');fetch('/api/b');"
    eps = _extract_js_endpoints(text, "http://t.local/")
    assert eps.count("/api/a") == 1 and eps.count("/api/b") == 1


def test_dirsearch_report_parsing_dict_and_list(tmp_path):
    p1 = tmp_path / "r1.json"
    p1.write_text(json.dumps({"results": [
        {"url": "http://t.local/admin", "status": 200, "content-length": 123},
        {"url": "http://t.local/.git/config", "status": 403, "size": 0},
        {"status": 200},
    ]}), encoding="utf-8")
    rows = _parse_dirsearch_report(str(p1))
    assert rows == [("http://t.local/admin", 200, 123), ("http://t.local/.git/config", 403, 0)]

    p2 = tmp_path / "r2.json"
    p2.write_text(json.dumps([{"url": "http://t.local/a", "status": "301"}]), encoding="utf-8")
    assert _parse_dirsearch_report(str(p2)) == [("http://t.local/a", 301, 0)]


def test_dirsearch_report_missing_file_is_empty(tmp_path):
    assert _parse_dirsearch_report(str(tmp_path / "nope.json")) == []


def test_dirsearch_prefix_available():
    # vendored dirsearch 已随仓库安装，入口必须能定位到
    assert _dirsearch_cmd_prefix()


INFO = """
<!-- TODO: remove debug endpoint /api/debug -->
//# sourceMappingURL=app.js.map
var cfg = {"api_key": "AKIA1234567890XYZ"};
"""


def test_extract_js_info_sourcemap_comment_secret():
    found = dict(_extract_js_info(INFO))
    assert "app.js.map" in found.get("sourcemap", "")
    assert "debug endpoint" in found.get("comment", "")
    sec = found.get("secret", "")
    assert sec.startswith("AKIA") and sec.endswith("*")  # 只露前 4 位


def test_extract_js_info_empty_text():
    assert _extract_js_info("") == []


def test_js_info_kept_even_after_endpoint_quota():
    """端点配额满只停端点：sourceMap/密钥这类 JS 线索必须继续抽出来。"""
    from deepagent.chat_server import _js_seeds_from_texts

    js = "\n".join(f"fetch('/api/x{i}');" for i in range(180))
    js += "\n//# sourceMappingURL=app.js.map\n// api_key = \"AKIA1234567890XYZ\"\n"
    seeds = _js_seeds_from_texts([("app.js", js)], "http://t.local/")
    kinds = [s["kind"] for s in seeds]
    assert kinds.count("endpoint") == 150
    info = [s["desc"] for s in seeds if s["kind"] == "js-info"]
    assert any("app.js.map" in d for d in info)
    assert any("AKIA" in d for d in info)


def test_dirsearch_hits_are_kept_even_if_soft404(monkeypatch):
    """软 404 命中只标注、不丢弃；也不能再有 15 条上限。

    用户口径：dirsearch 路径属于确定性枚举事实，是否可信由 Planner 裁决，
    预扫层不许用相似度启发式静默吞掉。
    """
    import asyncio

    from deepagent import chat_server

    rows = [(f"http://t.local/p{i}", 200, 100) for i in range(40)]
    monkeypatch.setattr(chat_server, "_dirsearch_cmd_prefix", lambda: ["dirsearch"])
    monkeypatch.setattr(chat_server, "_build_ffuf_wordlist", lambda _p: True)
    monkeypatch.setattr(chat_server, "_soft_404_profile", lambda _b: (200, "same", 100))
    monkeypatch.setattr(chat_server, "_run_cmd_sync", lambda *_a, **_k: 0)
    monkeypatch.setattr(chat_server, "_parse_dirsearch_report", lambda _p: rows)
    monkeypatch.setattr(chat_server, "_annotate_dirsearch_hits",
                        lambda _b, _prof, rs: [(u, s, n, True) for (u, s, n) in rs])

    seeds = asyncio.run(chat_server._run_dirsearch_seeds("http://t.local/"))
    assert len(seeds) == 40
    assert all(s["soft404"] for s in seeds)
    assert all("疑似软404" in s["evidence"] for s in seeds)
