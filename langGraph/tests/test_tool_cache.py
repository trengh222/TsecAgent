# -*- coding: utf-8 -*-
"""只读工具缓存的行为测试。"""
import time

from deepagent import tool_cache as tc


def _task(tool, **args):
    return {"tool": tool, "arguments": dict(args)}


def setup_function():
    tc.invalidate()
    tc.reset_stats()


def test_get_request_is_cacheable():
    assert tc.cacheable("http_request", _task("http_request", url="http://a/", method="GET"))
    assert tc.cacheable("verify_session", _task("verify_session", url="http://a/"))
    assert tc.cacheable("known_chain", _task("known_chain", product="chanzhi"))


def test_write_and_payload_are_not_cacheable():
    assert not tc.cacheable("http_request", _task("http_request", url="http://a/", method="POST"))
    assert not tc.cacheable("http_request", _task("http_request", url="http://a/", method="GET", payload="x=1"))
    assert not tc.cacheable("cred_spray", _task("cred_spray", url="http://a/login"))
    assert not tc.cacheable("execute_shell", _task("execute_shell", command="ls"))


def test_put_and_get_roundtrip():
    t = _task("http_request", url="http://a/x", method="GET")
    k = tc.key("http_request", t)
    assert tc.get(k) is None
    tc.put(k, {"success": True, "output": {"status": 200}})
    got = tc.get(k)
    assert got["output"]["status"] == 200
    assert tc.stats()["hit"] == 1


def test_failures_not_cached_and_ttl_expires(monkeypatch):
    t = _task("http_request", url="http://a/y", method="GET")
    k = tc.key("http_request", t)
    tc.put(k, {"success": False, "error": "boom"})
    assert tc.get(k) is None
    tc.put(k, {"success": True, "output": {}})
    assert tc.get(k) is not None
    monkeypatch.setattr(tc, "TTL_SECONDS", 0.01)
    time.sleep(0.02)
    assert tc.get(k) is None
    assert tc.stats()["evicted"] >= 1


def test_invalidate_clears_store():
    t = _task("http_surface", url="http://a/")
    k = tc.key("http_surface", t)
    tc.put(k, {"success": True, "output": {"entries": ["/"]}})
    assert tc.get(k) is not None
    tc.invalidate()
    assert tc.get(k) is None
