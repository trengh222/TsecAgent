# -*- coding: utf-8 -*-
"""eval/health.py 的单元测试：用假 session 覆盖 干净/脏/登录失败/重定向/异常。"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval import health  # noqa: E402


class _Resp:
    def __init__(self, status: int, text: str = "") -> None:
        self.status_code = status
        self.text = text


class _Session:
    def __init__(self, responses) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, url: str, **kwargs) -> _Resp:
        self.calls.append((method, url))
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _target(**health_spec) -> dict:
    spec = {"url": "/api/list", "expect_status": 200}
    spec.update(health_spec)
    return {"id": "t", "url": "http://lab.test/", "health": spec}


def test_no_health_returns_none():
    got = health.check({"id": "t", "url": "http://lab.test/"})
    assert got["ok"] is None and got["reason"] == "no_health"


def test_clean_baseline():
    got = health.check(_target(expect_text="id"),
                       session=_Session([_Resp(200, '[{"id":1}]')]))
    assert got["ok"] is True and got["dirty"] is False and got["status"] == 200


def test_dirty_baseline_is_flagged():
    got = health.check(_target(dirty_status=[500], expect_status=200),
                       session=_Session([_Resp(500, "Fatal error")]))
    assert got["ok"] is False and got["dirty"] is True
    assert got["reason"] == "baseline_dirty"


def test_login_failure_stops_before_probe():
    target = _target(login={"url": "/api/login", "method": "POST",
                            "json": {"u": "a", "p": "b"},
                            "expect_text": "登陆成功"})
    sess = _Session([_Resp(200, '{"msg":"账号或密码错误"}')])
    got = health.check(target, session=sess)
    assert got["ok"] is False and got["reason"] == "login_failed"
    # 登录失败后不应再打探测接口
    assert len(sess.calls) == 1


def test_login_ok_then_probe():
    target = _target(login={"url": "/api/login", "method": "POST",
                            "json": {"u": "a", "p": "b"},
                            "expect_text": "登陆成功"},
                     expect_text="id")
    sess = _Session([_Resp(200, '{"msg":"登陆成功"}'), _Resp(200, '[{"id":7}]')])
    got = health.check(target, session=sess)
    assert got["ok"] is True and got["status"] == 200
    assert len(sess.calls) == 2


def test_redirect_means_session_missing():
    got = health.check(_target(), session=_Session([_Resp(302, "")]))
    assert got["ok"] is False and got["reason"] == "login_redirect"


def test_bad_status():
    got = health.check(_target(), session=_Session([_Resp(404, "nope")]))
    assert got["ok"] is False and got["reason"] == "bad_status"


def test_expect_text_missing():
    got = health.check(_target(expect_text="id"), session=_Session([_Resp(200, "{}")]))
    assert got["ok"] is False and got["reason"] == "expect_text_missing"


def test_unreachable():
    got = health.check(_target(), session=_Session([ConnectionError("refused")]))
    assert got["ok"] is False and got["reason"] == "unreachable"


def test_relative_url_is_joined():
    sess = _Session([_Resp(200, "ok")])
    health.check(_target(url=""), session=sess)
    assert sess.calls[0][1] == "http://lab.test/"
