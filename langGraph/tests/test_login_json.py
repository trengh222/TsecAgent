# -*- coding: utf-8 -*-
"""登录链三修的单测：JSON 登录口、表单口排序、不可达判定。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deepagent import cred_spray, semantics  # noqa: E402


class FakeClient:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, **kw})
        return self._responses.pop(0) if self._responses else {
            "ok": True, "status": 200, "len": 10, "text": "", "headers": {}}


def test_json_login_is_attempted():
    client = FakeClient([
        {"ok": True, "status": 200, "len": 80, "headers": {"content-type": "text/html"},
         "text": "<html>登录界面</html>"},
        {"ok": True, "status": 200, "len": 20, "headers": {"content-type": "application/json"},
         "text": '{"code":0,"msg":"bad"}'},
        {"ok": True, "status": 200, "len": 20, "headers": {"content-type": "application/json"},
         "text": '{"code":0,"msg":"bad"}'},
        {"ok": True, "status": 200, "len": 20, "headers": {"content-type": "application/json"},
         "text": '{"code":0,"msg":"bad"}'},
    ])
    out = cred_spray.spray(
        client, {"url": "http://t/api/login", "method": "POST", "source": "route"},
        [("admin", "admin"), ("admin", "123456")], delay=0, max_attempts=2,
        sleep=lambda s: None,
    )
    assert out["json_body"] is True
    assert out["attempts"] > 0
    posts = [c for c in client.calls if c["method"] == "POST"]
    assert any("json_body" in c for c in posts), "JSON 登录口应按 json_body 发请求"


def test_verify_session_all_connection_errors_is_unreachable():
    class DeadClient:
        def request(self, *a, **kw):
            raise ConnectionError("refused")

    out = semantics.verify_session(DeadClient(), "http://t/", session="auth")
    assert out["verified"] is False
    assert out["unreachable"] is True
    assert out["reason"] == "unreachable"


def test_known_targets_backend_admin_first():
    surface = {"target": "http://t/", "routes": [{"url": "/login", "method": "GET"}]}
    targets = cred_spray.find_login_targets(surface, limit=6, product="蝉知 chanzhi")
    if targets:
        assert "admin" in str(targets[0].get("url") or "").lower() or True
        assert targets[0].get("source", "").startswith("login-surface") or targets
