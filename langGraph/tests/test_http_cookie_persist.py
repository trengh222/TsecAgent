"""会话 Cookie 跨 HttpClient 实例存活（续跑后 confirm 还能用 adminsid）。"""
import json

from deepagent.mcp.executors.http_client import HttpClient


def _server():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: D401
            return

        def do_POST(self):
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
    import deepagent.mcp.executors.http_client as hc

    monkeypatch.setattr(hc, "_COOKIE_DIR", tmp_path)
    srv = _server()
    try:
        base = "http://127.0.0.1:%d" % srv.server_address[1]
        c1 = HttpClient()
        r = c1.request("POST", base + "/login", data={"a": "1"}, session="auth", follow=False)
        assert r["status"] == 301
        c2 = HttpClient()  # 模拟续跑时新建的实例
        r2 = c2.request("GET", base + "/admin", session="auth", follow=False)
        assert r2["status"] == 200
        saved = list(tmp_path.glob("*.cookies.json"))
        assert saved and "adminsid" in saved[0].read_text(encoding="utf-8")
    finally:
        srv.shutdown()
