"""Caido 原文重放（caido_replay）的单元测试：本地起一个小服务，验证“原文原样发出”。"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from deepagent import caido_replay as cr

RAW_LOGIN = (
    "POST /login HTTP/1.1\r\n"
    "Host: 127.0.0.1:{port}\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "X-Trace: keep-me\r\n"
    "Referer: http://127.0.0.1:{port}/admin.php\r\n"
    "\r\n"
    "account=admin&password=bad&submit=1"
)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _record(self, method: str, body: str = "") -> None:
        self.server.seen.append({  # type: ignore[attr-defined]
            "method": method, "path": self.path,
            "headers": dict(self.headers), "body": body,
        })

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        self._record("POST", body)
        pwd = ""
        for chunk in body.split("&"):
            if chunk.startswith("password="):
                pwd = chunk.split("=", 1)[1]
        if pwd == "12345":
            payload = b"ok"
            self.send_response(302)
            self.send_header("Location", "/admin/index.php")
        else:
            payload = "登录失败".encode()
            self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802
        self._record("GET")
        payload = b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # noqa: D401, ARG002
        return


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.seen = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _port(server) -> int:
    return int(server.server_address[1])


def test_parse_raw_handles_absolute_form_and_headers():
    raw = "GET http://t.local/a.php?x=1 HTTP/1.1\r\nHost: t.local\r\nCookie: a=b\r\n\r\n"
    parsed = cr.parse_raw(raw)
    assert parsed["method"] == "GET"
    assert parsed["target"].endswith("/a.php?x=1")
    assert cr._header(parsed["headers"], "cookie") == "a=b"


def test_send_raw_keeps_body_and_custom_headers(server):
    raw = RAW_LOGIN.format(port=_port(server))
    # 超时放宽到 15s：本机同时在跑评测/LLM 流时，5s 会偶发读超时（非功能失败）。
    out = cr.send_raw(raw, direct=True, timeout=15)
    assert out["ok"] and out["status"] == 200 and out["len"] > 0
    seen = server.seen[-1]
    assert seen["path"] == "/login"
    assert seen["headers"].get("X-Trace") == "keep-me"
    assert seen["headers"].get("Referer", "").endswith("/admin.php")
    assert seen["body"] == "account=admin&password=bad&submit=1"
    assert int(seen["headers"].get("Content-Length")) == len(seen["body"].encode())


def test_rewrite_is_literal_only():
    raw = "a=1&b=1"
    assert cr.rewrite(raw, [("a=1", "a=9")]) == "a=9&b=1"
    assert cr.rewrite(raw, [("", "x")]) == raw


def test_replay_with_raw_and_replace(server):
    raw = RAW_LOGIN.format(port=_port(server))
    out = cr.replay("http://127.0.0.1:%d/login" % _port(server), raw=raw,
                    replace=[("password=bad", "password=12345")], direct=True, timeout=15)
    assert out["changed"] is True and out["status"] == 302
    assert out["headers"].get("location") == "/admin/index.php"


def test_credential_fields_detects_names():
    raw = "POST /login HTTP/1.1\r\nHost: t\r\n\r\naccount=admin&password=x&submit=1"
    fields = cr.credential_fields(raw)
    assert fields["account"] == "account" and fields["password"] == "password"
    assert fields["account_value"] == "admin"


def test_spray_creds_finds_password_by_replay(server):
    raw = RAW_LOGIN.format(port=_port(server))
    out = cr.spray_creds("http://127.0.0.1:%d/login" % _port(server),
                         [("admin", "123456"), ("admin", "12345")],
                         raw=raw, direct=True, timeout=5, max_attempts=5)
    assert out["found"] is True
    assert out["hit"]["pass"] == "12345" and out["hit"]["via"] == "caido_replay"
    assert out["stop"] == "found" and out["attempts"] == 2


def test_spray_creds_reports_miss_by_replay(server):
    raw = RAW_LOGIN.format(port=_port(server))
    out = cr.spray_creds("http://127.0.0.1:%d/login" % _port(server),
                         [("admin", "aaa"), ("admin", "bbb")],
                         raw=raw, direct=True, timeout=5, max_attempts=5)
    assert out["found"] is False and out["attempts"] == 2
    assert "重放爆破" in out["probe"]


def test_spray_creds_without_raw_and_no_history(monkeypatch):
    monkeypatch.setattr(cr, "raw_from_history", lambda *a, **k: None)
    out = cr.spray_creds("http://127.0.0.1:1/login", [("a", "b")], raw="")
    assert out["ok"] is False and "原文" in out["error"]


def test_spray_creds_stops_when_target_unreachable(monkeypatch):
    """连续拿不到响应时不要打空字典（502/0），要报 unreachable。"""
    monkeypatch.setattr(cr, "send_raw", lambda *a, **k: {"ok": False, "status": 502,
                                                         "len": 0, "text": ""})
    raw = "POST /login HTTP/1.1\r\nHost: t\r\n\r\naccount=a&password=b"
    out = cr.spray_creds("http://t/login", [(f"u{i}", "p") for i in range(10)],
                         raw=raw, direct=True, max_attempts=10)
    assert out["stop"] == "unreachable" and out["attempts"] == 3
    assert "不能据此判为" in out["probe"]


def test_proxy_address_parses_and_falls_back_to_config(monkeypatch):
    # 先设置 config（import 时会 load_dotenv），再删环境变量，否则 dotenv 把值写回来
    monkeypatch.setattr("deepagent.mcp.config.load_config",
                        lambda: {"http": {"proxy": "http://127.0.0.1:9999"}})
    monkeypatch.delenv("HTTP_PROXY_URL", raising=False)
    monkeypatch.delenv("PROXY_CAIDO_URL", raising=False)
    assert cr.proxy_address("http://10.0.0.9:7777") == ("10.0.0.9", 7777)
    assert cr.proxy_address("") == ("127.0.0.1", 9999)
    monkeypatch.setattr("deepagent.mcp.config.load_config", lambda: {"http": {}})
    assert cr.proxy_address("") == ("", 0)
    assert cr.available("") is False


def test_set_cookie_pairs_parses_single_and_multi():
    assert cr._set_cookie_pairs({"set-cookie": "adminsid=abc123; Path=/; HttpOnly"}) == {
        "adminsid": "abc123"}
    assert cr._set_cookie_pairs({"set-cookie": "a=1; Path=/, b=2; Path=/"}) == {
        "a": "1", "b": "2"}
    assert cr._set_cookie_pairs({}) == {}
    assert cr._set_cookie_pairs({"set-cookie": ""}) == {}
