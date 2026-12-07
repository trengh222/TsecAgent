"""HTTP Client SDK 单测：探活 / 请求 / 证据落盘 / 会话 / diff / fuzz。"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

import pytest

from deepagent.mcp.executors.http_client import HttpClient, probe_proxy


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # 静音
        pass

    def do_GET(self):
        if self.path.startswith("/login"):
            body = b'<input name="code" value="gxngxngxn">'
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=abc123; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/whoami"):
            cookie = self.headers.get("Cookie") or ""
            body = ("cookie=" + cookie).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/err"):
            body = b"You have an error in your SQL syntax; near 'x'"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/search"):
            q = unquote(self.path.split("q=", 1)[1]) if "q=" in self.path else ""
            if "'" in q:
                body = b"SQLSTATE[42000]: syntax error, unexpected quote"
            else:
                body = b"results: 0 items"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"hello world"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        body = ("posted:" + raw).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _client(tmp_path, **cfg):
    return HttpClient({"raw_dir": str(tmp_path), "timeout": 5, **cfg})


def test_probe_proxy_detects_closed_and_open(server):
    port = int(server.rsplit(":", 1)[1])
    assert probe_proxy(f"http://127.0.0.1:{port}") is True
    assert probe_proxy("http://127.0.0.1:1", timeout=0.3) is False


def test_request_returns_evidence_and_raw_file(tmp_path, server):
    cli = _client(tmp_path)
    r = cli.get(f"{server}/", label="banner")
    assert r["ok"] is True and r["status"] == 200
    assert r["text"].startswith("hello world")
    assert r["evidence"] == "H1"
    raw = json.loads(open(r["raw_ref"], encoding="utf-8").read())
    assert raw["method"] == "GET" and raw["response"]["status"] == 200

    r2 = cli.get(f"{server}/")
    assert r2["evidence"] == "H2"


def test_session_shares_cookies(tmp_path, server):
    cli = _client(tmp_path)
    cli.get(f"{server}/login", session="auth")
    r = cli.get(f"{server}/whoami", session="auth")
    assert "sid=abc123" in r["text"]
    # 无 session 的请求不应带 cookie
    r2 = cli.get(f"{server}/whoami")
    assert "sid=abc123" not in r2["text"]


def test_post_form_body(tmp_path, server):
    cli = _client(tmp_path)
    r = cli.post(f"{server}/submit", data={"username": "admin", "code": "gxngxngxn"})
    assert r["ok"] and "username=admin" in r["text"]


def test_diff_flags_length_and_status(tmp_path, server):
    cli = _client(tmp_path)
    a = cli.get(f"{server}/")
    b = cli.get(f"{server}/err")
    d = cli.diff(a, b)
    assert d["changed"] is True and d["len_delta"] > 0


def test_fuzz_error_oracle_finds_hit(tmp_path, server):
    cli = _client(tmp_path)
    res = cli.fuzz(f"{server}/search", "q", ["1", "'"], oracle="error", baseline="tsecagent_baseline")
    assert res["baseline"]["status"] == 200
    assert [h["payload"] for h in res["hits"]] == ["'"]


def test_fuzz_no_hit_for_benign_payload(tmp_path, server):
    cli = _client(tmp_path)
    res = cli.fuzz(f"{server}/search", "q", ["1"], oracle="error")
    assert res["hits"] == []


def test_fuzz_diff_oracle_detects_length_change(tmp_path, server):
    cli = _client(tmp_path)
    res = cli.fuzz(f"{server}/search", "q", ["'"], oracle="diff", baseline="1")
    assert res["hits"], res
    hit = res["hits"][0]
    assert hit["payload"] == "'" and hit["evidence"].startswith("H")


def test_proxy_unreachable_falls_back_to_direct(tmp_path):
    cli = _client(tmp_path, proxy="http://127.0.0.1:1")
    assert cli.proxy is None


def test_is_loopback_and_direct_client_bypass_proxy():
    """loopback 目标必须走直连客户端，否则 Caido 会回自己的 502 页面。"""
    from deepagent.mcp.executors.http_client import _is_loopback, HttpClient

    assert _is_loopback("http://127.0.0.1:8099/") is True
    assert _is_loopback("http://localhost:8080/x") is True
    assert _is_loopback("http://[::1]:80/") is True
    assert _is_loopback("http://node4.example.cn:22409/") is False

    c = HttpClient({"proxy": "http://127.0.0.1:8080"})
    c.proxy = "http://127.0.0.1:8080"  # 探活结果可能为 None，这里强制设定
    direct = c._build_client("", None)
    proxied = c._build_client("", "http://127.0.0.1:8080")
    assert direct is not proxied
    assert c._build_client("", None) is direct  # 直连客户端复用
    c.close()
