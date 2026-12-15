"""会话 Cookie 跨 HttpClient 实例存活（续跑后 confirm 还能用 adminsid）。"""
import json

from deepagent.mcp.executors.http_client import HttpClient


def test_domainless_cookies_are_not_loaded(tmp_path, monkeypatch):
    """无域 Cookie 会发给所有目标，必须被丢弃：否则与登录新建的域级同名 Cookie
    同时出现，PHP 取到旧值（25421：登录 200 但 /api/list 恒 302）。"""
    import deepagent.mcp.executors.http_client as hc

    monkeypatch.setattr(hc, "_COOKIE_DIR", tmp_path)
    (tmp_path / "auth.cookies.json").write_text(json.dumps([
        {"name": "PHPSESSID", "value": "global-stale", "domain": "", "path": "/"},
        {"name": "PHPSESSID", "value": "scoped-ok", "domain": "127.0.0.1", "path": "/"},
    ]), encoding="utf-8")
    c = HttpClient()
    got = c.cookies("auth")
    assert got == {"PHPSESSID": "scoped-ok"}


def _server():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: D401
            return

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n:
                self.rfile.read(n)  # 必须读完请求体，否则客户端写连接会被重置（WinError 10053）
            self.send_response(301)
            self.send_header("Set-Cookie", "adminsid=OK; Path=/")
            self.send_header("Location", "/admin")
            self.end_headers()

        def do_GET(self):
            ok = "adminsid=OK" in (self.headers.get("Cookie") or "")
            self.send_response(200 if ok else 302)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_cookie_survives_new_client_instance(tmp_path, monkeypatch):
    import uuid

    sid = "auth-" + uuid.uuid4().hex[:8]  # 每次用独立会话名，避免与其它测试的 cookie 文件串扰
    import deepagent.mcp.executors.http_client as hc

    monkeypatch.setattr(hc, "_COOKIE_DIR", tmp_path)
    srv = _server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        c1 = HttpClient()
        r = c1.request("POST", base + "/login", data={"a": "1"}, session=sid, follow=False)
        assert r["status"] == 301
        c2 = HttpClient()  # 模拟续跑时新建的实例
        r2 = c2.request("GET", base + "/admin", session=sid, follow=False)
        assert r2["status"] == 200
        saved = list(tmp_path.glob("*.cookies.json"))
        assert saved and "adminsid" in saved[0].read_text(encoding="utf-8")
    finally:
        srv.shutdown()
