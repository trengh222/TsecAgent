"""框架识别 + 专属目录探测（framework_paths）单元测试：不发真实请求，用假 client 打桩。"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deepagent import framework_paths as fp  # noqa: E402


class FakeClient:
    """按 URL 回放预设响应的 http client 替身（未命中的 URL 走 default）。"""

    def __init__(self, table=None, default=None):
        self.table = dict(table or {})
        self.default = default or {"ok": True, "status": 404, "len": 40, "text": "not found", "headers": {}}
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, **kw})
        for key, val in self.table.items():
            if url.endswith(key):
                return val
        return self.default


def _resp(status=200, length=100, text="", headers=None):
    return {"ok": True, "status": status, "len": length, "text": text, "headers": headers or {}}


# ── 清单本身 ────────────────────────────────────────────────────────────────

def test_catalog_loads_known_products_only():
    catalog = fp.load_catalog()
    ids = {p["id"] for p in catalog}
    assert len(catalog) >= 20
    for pid in ("wordpress", "springboot", "tomcat", "jenkins", "phpmyadmin", "django", "nginx"):
        assert pid in ids
    # 不为靶场加条目：不应出现蝉知这类小众产品
    assert "chanzhi" not in ids and "蝉知" not in ids


def test_catalog_paths_are_bounded_and_harmless():
    for prod in fp.load_catalog():
        assert 3 <= len(prod["paths"]) <= 12, prod["id"]
        for item in prod["paths"]:
            assert item["path"].startswith("/"), (prod["id"], item)
            assert item["note"], (prod["id"], item)
            low = item["path"].lower()
            assert not any(k in low for k in ("install", "uninstall", "logout", "delete")), (prod["id"], item)


def test_product_by_id_and_reset_cache():
    assert fp.product_by_id("wordpress")["name"] == "WordPress"
    assert fp.product_by_id("nope") is None
    fp.reset_cache()
    assert fp.load_catalog(), "reset 后仍能重新加载"


# ── 识别 ────────────────────────────────────────────────────────────────────

def test_match_by_title_and_body():
    hits = fp.match_products(text="<title>My Blog - WordPress</title><link href='/wp-content/x.css'>")
    assert hits and hits[0]["id"] == "wordpress"
    assert hits[0]["score"] >= fp._W_TITLE


def test_match_by_header_and_cookie():
    hits = fp.match_products(text="", headers={"X-Application-Context": "application:8080"})
    assert hits and hits[0]["id"] == "springboot"
    hits2 = fp.match_products(text="", cookies="laravel_session=abc; XSRF-TOKEN=def")
    assert hits2 and hits2[0]["id"] == "laravel"


def test_match_by_server_and_path():
    hits = fp.match_products(text="", server="Apache-Coyote/1.1", paths=["http://t/manager/html"])
    assert hits and hits[0]["id"] == "tomcat"


def test_match_returns_empty_without_signal():
    assert fp.match_products(text="hello world", headers={"Server": "unknown"}, paths=["http://t/x"]) == []


def test_match_respects_max_hits():
    text = "WordPress Joomla Drupal Dedecms Discuz PHPCMS"
    assert len(fp.match_products(text=text, max_hits=2)) <= 2


# ── 探测 ────────────────────────────────────────────────────────────────────

def test_probe_classifies_hit_missing_and_forbidden():
    base = "http://t"
    client = FakeClient({
        "/wp-login.php": _resp(200, 300, "<form>password</form>"),
        "/wp-admin/": _resp(302, 0, "", {"Location": "/wp-login.php"}),
        "/xmlrpc.php": _resp(401, 20, "denied"),
    })
    r = fp.probe(client, base, "wordpress", delay=0)
    hits = {h["path"] for h in r["hits"]}
    forb = {h["path"] for h in r["forbidden"]}
    assert "/wp-login.php" in hits and "/wp-admin/" in hits
    assert "/xmlrpc.php" in forb
    assert r["stats"]["hits"] >= 2


def test_probe_filters_soft404_same_length():
    # 服务端对不存在的路径也返回 200 + 与软 404 同长的正文 → 不能算命中
    client = FakeClient(default=_resp(200, 137, "<html>page not found</html>" + " " * 80))
    r = fp.probe(client, "http://t", "drupal", soft404_baseline=137, delay=0)
    assert r["hits"] == []
    assert r["stats"]["missing"] >= 5
    assert "均未命中" in r["probe"]


def test_probe_skips_seen_and_dangerous_paths():
    seen = ["http://t/wp-login.php"]
    client = FakeClient()
    r = fp.probe(client, "http://t", "wordpress", seen_paths=seen, delay=0)
    urls = [c["url"] for c in client.calls]
    assert "http://t/wp-login.php" not in urls, "已见路径不再重复请求"
    assert all("install" not in u for u in urls)


def test_probe_caps_paths_and_reports_product_name():
    client = FakeClient()
    r = fp.probe(client, "http://t", "wordpress", max_paths=3, delay=0)
    assert len(client.calls) <= 3
    assert "WordPress" in r["probe"] or r["product"] == "wordpress"


def test_probe_without_base_url_or_product_is_safe():
    client = FakeClient()
    r1 = fp.probe(client, "", "wordpress")
    r2 = fp.probe(client, "http://t", "no-such-product")
    assert r1["ok"] is False and r2["ok"] is False
    assert client.calls == []


# ── 识别 + 探测 ─────────────────────────────────────────────────────────────

def test_detect_and_probe_skips_when_no_fingerprint():
    client = FakeClient()
    r = fp.detect_and_probe(client, "http://t", text="hello", headers={"Server": "x"},
                            surface={"target": "http://t", "soft404": {"known": True, "baseline": 137}})
    assert r["ok"] is False
    assert r["stats"].get("paths_tried") in (0, None)
    assert client.calls == []


def test_detect_and_probe_returns_hits_with_product():
    client = FakeClient({
        "/wp-login.php": _resp(200, 300, "<form>password</form>"),
    })
    surface = {"target": "http://t", "routes": [], "soft404": {"known": True, "baseline": 0}}
    r = fp.detect_and_probe(client, "http://t", text="<title>WordPress</title>", surface=surface, delay=0)
    assert r["ok"] is True
    assert r["hits"] and r["hits"][0]["product"] == "wordpress"
    assert r["hits"][0]["product_name"] == "WordPress"


def test_seeds_from_hits_and_summary():
    hits = [{"path": "/manager/html", "url": "http://t/manager/html", "note": "Manager", "product": "tomcat"}]
    seeds = fp.seeds_from_hits(hits)
    assert seeds and seeds[0]["kind"] == "directory"
    assert seeds[0]["url"] == "http://t/manager/html"

    surface = {"framework": {"products": [{"id": "tomcat", "name": "Apache Tomcat", "score": 5}],
                             "hits": [{"path": "/manager/html"}]}}
    text = fp.framework_summary(surface)
    assert "Apache Tomcat" in text and "/manager/html" in text
    assert fp.framework_summary({}) == ""
