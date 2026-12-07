"""服务层访问控制与子进程返回码的回归测试（L8-1 / L8-5）。"""

import asyncio
import sys

from deepagent import chat_server


# ── L8-1：WS 握手来源/令牌校验 ───────────────────────────────────────────────

def test_auth_allows_same_origin(monkeypatch):
    monkeypatch.setattr(chat_server, "_AUTH_TOKEN", "")
    assert chat_server._ws_auth_error("http://127.0.0.1:8000", "127.0.0.1:8000", None) is None


def test_auth_rejects_cross_origin(monkeypatch):
    monkeypatch.setattr(chat_server, "_AUTH_TOKEN", "")
    reason = chat_server._ws_auth_error("http://evil.example", "127.0.0.1:8000", None)
    assert reason == "origin_not_allowed"


def test_auth_allows_non_browser_client(monkeypatch):
    """无 Origin（curl/脚本）不是跨站伪造场景，放行由 token 兜底。"""
    monkeypatch.setattr(chat_server, "_AUTH_TOKEN", "")
    assert chat_server._ws_auth_error(None, "127.0.0.1:8000", None) is None


def test_auth_token_enforced(monkeypatch):
    monkeypatch.setattr(chat_server, "_AUTH_TOKEN", "s3cret")
    assert chat_server._ws_auth_error(None, "127.0.0.1:8000", None) == "invalid_token"
    assert chat_server._ws_auth_error(None, "127.0.0.1:8000", "wrong") == "invalid_token"
    assert chat_server._ws_auth_error(None, "127.0.0.1:8000", "s3cret") is None


def test_auth_allowed_origins_whitelist(monkeypatch):
    monkeypatch.setattr(chat_server, "_AUTH_TOKEN", "")
    monkeypatch.setattr(chat_server, "_ALLOWED_ORIGINS", {"http://ui.example"})
    assert chat_server._ws_auth_error("http://ui.example", "127.0.0.1:8000", None) is None


def test_default_host_is_loopback():
    """入口默认值必须是回环地址，避免无鉴权服务暴露到网段。"""
    import inspect

    src = inspect.getsource(chat_server)
    assert 'default="127.0.0.1"' in src
    assert 'default="0.0.0.0"' not in src


class _FakeWebSocket:
    """只实现握手阶段会被调用的属性/方法。"""

    def __init__(self, headers: dict, query: dict = None):
        self.headers = headers
        self.query_params = query or {}
        self.accepted = False
        self.closed_code = None

    async def accept(self):
        self.accepted = True

    async def close(self, code: int = 1000, reason: str = ""):
        self.closed_code = code


def test_endpoint_rejects_cross_origin(monkeypatch):
    monkeypatch.setattr(chat_server, "_AUTH_TOKEN", "")
    ws = _FakeWebSocket({"origin": "http://evil.example", "host": "127.0.0.1:8000"})
    asyncio.run(chat_server.websocket_endpoint(ws, "s1"))
    assert ws.accepted is False
    assert ws.closed_code == 4403


def test_endpoint_rejects_missing_token(monkeypatch):
    monkeypatch.setattr(chat_server, "_AUTH_TOKEN", "s3cret")
    ws = _FakeWebSocket({"origin": "http://127.0.0.1:8000", "host": "127.0.0.1:8000"})
    asyncio.run(chat_server.websocket_endpoint(ws, "s1"))
    assert ws.accepted is False
    assert ws.closed_code == 4401


# ── L8-5：_run_cmd_sync 必须回传真实退出码 ──────────────────────────────────

def test_run_cmd_sync_returns_real_returncode():
    cmd = [sys.executable, "-c", "import sys; sys.exit(3)"]
    assert chat_server._run_cmd_sync(cmd, 30.0) == 3


def test_run_cmd_sync_success_is_zero():
    cmd = [sys.executable, "-c", "pass"]
    assert chat_server._run_cmd_sync(cmd, 30.0) == 0


def test_run_cmd_sync_missing_binary_is_negative():
    assert chat_server._run_cmd_sync(["definitely-not-a-real-binary-xyz"], 10.0) < 0
