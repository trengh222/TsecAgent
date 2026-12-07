"""CookieConflict：同名 Cookie 在两个域名下时，cookies() 不能抛异常。"""
import httpx

from deepagent.mcp.executors.http_client import HttpClient


def _client_with_dup():
    cli = HttpClient({})
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="ok")))
    c.cookies.set("adminsid", "a", domain="127.0.0.1", path="/")
    c.cookies.set("adminsid", "b", domain="node4.anna.nssnode.cn", path="/")
    cli._build_client = lambda session=None, proxy=None: c  # type: ignore[assignment]
    return cli, c


def test_cookies_snapshot_does_not_raise_on_duplicate_names():
    cli, _ = _client_with_dup()
    snap = cli.cookies("auth")
    assert snap["adminsid"] in ("a", "b")


def test_session_snapshot_does_not_raise():
    cli, _ = _client_with_dup()
    out = cli.session("auth")
    assert out["ok"] is True and "adminsid" in out["cookies"]
