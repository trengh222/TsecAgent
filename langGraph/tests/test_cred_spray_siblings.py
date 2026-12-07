# -*- coding: utf-8 -*-
"""前台/后台兄弟登录口：只打中前台会白烧字典（2026-12-05 线上 24868 实测）。"""
from __future__ import annotations

import pytest

from deepagent import cred_spray


def test_siblings_forward_chanzhi():
    got = cred_spray._login_siblings([
        {"url": "http://h:24868/index.php?m=admin&f=login", "source": "route"},
    ])
    assert len(got) == 1
    assert got[0]["url"] == "http://h:24868/admin.php?m=user&f=login"
    assert got[0]["source"] == "sibling"


def test_siblings_backward_chanzhi():
    got = cred_spray._login_siblings([
        {"url": "http://h:24868/admin.php?m=user&f=login", "source": "form"},
    ])
    assert [g["url"] for g in got] == ["http://h:24868/index.php?m=admin&f=login"]


def test_siblings_dedup_and_plain_site():
    targets = [
        {"url": "http://h/index.php?m=admin&f=login"},
        {"url": "http://h/admin.php?m=user&f=login"},
    ]
    assert cred_spray._login_siblings(targets) == []
    # 普通站点（wp-login.php 之类）不该凭空生成兄弟口
    assert cred_spray._login_siblings([{"url": "http://h/wp-login.php"}]) == []


def test_spray_surface_tries_backend_when_front_is_chosen(monkeypatch):
    surface = {
        "target": "http://h:24868/",
        "forms": [],
        "routes": [
            {"url": "/index.php?m=admin&f=login", "status": 200},
            {"url": "/admin.php?m=user&f=login", "status": 200},
        ],
    }
    monkeypatch.setattr(cred_spray, "find_login_targets",
                        lambda surface, limit=4: [{"url": "http://h:24868/index.php?m=admin&f=login",
                                                   "method": "POST", "user_field": "account",
                                                   "pass_field": "password", "source": "route"}])
    monkeypatch.setattr(cred_spray, "load_creds", lambda **kw: [("admin", "12345")])
    calls = []

    def fake_spray(client, target, creds, **kw):
        calls.append(target["url"])
        if "admin.php" in target["url"]:
            return {"ok": True, "url": target["url"], "found": True,
                    "hit": {"user": "admin", "pass": "12345", "status": 301},
                    "probe": "命中后台会话"}
        return {"ok": True, "url": target["url"], "found": False, "attempts": 1,
                "stop": "", "probe": "未命中"}

    monkeypatch.setattr(cred_spray, "spray", fake_spray)
    out = cred_spray.spray_surface(None, surface, mode="small", replay="off",
                                   max_attempts=4, max_targets=1)
    assert out["found"] is True
    assert calls[0].endswith("/index.php?m=admin&f=login")
    assert any("admin.php?m=user&f=login" in c for c in calls)
    assert out["hit"]["session"] == "cred_spray"
