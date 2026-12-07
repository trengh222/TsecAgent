"""Caido 观测路径（caido_intel）的单元测试（不依赖真实 Caido）。"""
from __future__ import annotations

import pytest

from deepagent import caido_intel as ci

ROWS = [
    {"id": 3, "method": "GET", "url": "http://t:8080/admin.php?m=ui&f=downloadtheme",
     "status": 200, "length": 547, "time": "2026-12-01 12:00:03"},
    {"id": 2, "method": "GET", "url": "http://t:8080/admin.php?m=user&f=login",
     "status": 200, "length": 9513, "time": "2026-12-01 12:00:02"},
    {"id": 1, "method": "GET", "url": "http://t:8080/admin.php?m=ui&f=downloadtheme",
     "status": 200, "length": 547, "time": "2026-12-01 12:00:01"},
    {"id": 0, "method": "POST", "url": "http://t:8080/admin.php?m=user&f=login",
     "status": 301, "length": 0, "time": "2026-12-01 12:00:00"},
    {"id": 9, "method": "GET", "url": "http://t:8080/api/x", "status": 502,
     "length": 900, "time": "2026-12-01 12:00:04"},
]


@pytest.fixture(autouse=True)
def _clean():
    ci.reset()
    yield
    ci.reset()


def test_intel_aggregates_routes_and_stats(monkeypatch):
    monkeypatch.setattr(ci, "_rows", lambda host, since, netloc=None: ROWS)
    data = ci.intel("http://t:8080/")
    assert data["ok"] is True
    st = data["stats"]
    assert st["routes"] == 4                      # GET/POST 登录各一条 + downloadtheme + /api/x
    assert st["ok200"] == 2                       # downloadtheme + 登录页(200)
    assert st["redirect"] == 1
    assert st["server_error"] == 1
    assert st["total_flows"] == len(ROWS)
    dt = next(r for r in data["routes"] if "downloadtheme" in r["path"])
    assert dt["count"] == 2                       # 同一路径合并计数


def test_render_lists_200_redirect_and_5xx(monkeypatch):
    monkeypatch.setattr(ci, "_rows", lambda host, since, netloc=None: ROWS)
    text = ci.render(ci.intel("http://t:8080/"), max_chars=1200)
    assert "Caido 实测路径" in text
    assert "200 且有正文" in text and "downloadtheme" in text
    assert "跳转" in text
    assert "5xx" in text and "/api/x" in text
    assert "别重复探" in text


def test_render_empty_when_no_data():
    assert ci.render({}) == ""
    assert ci.render({"ok": False, "routes": []}) == ""


def test_seeds_only_include_200_with_body_or_redirect(monkeypatch):
    monkeypatch.setattr(ci, "_rows", lambda host, since, netloc=None: ROWS)
    seeds = ci.seeds(ci.intel("http://t:8080/"))
    descs = " ".join(s["desc"] for s in seeds)
    assert "downloadtheme" in descs
    assert "/api/x" not in descs                  # 5xx 不进种子
    assert all(s["kind"] == "endpoint" for s in seeds)


def test_record_and_latest_by_origin(monkeypatch):
    monkeypatch.setattr(ci, "_rows", lambda host, since, netloc=None: ROWS)
    data = ci.intel("http://t:8080/")
    ci.record("http://t:8080/index.php", data)
    assert ci.latest("http://t:8080/admin.php")["ok"] is True
    assert ci.latest("http://other:8080/") == {}


def test_intel_without_host_is_safe():
    data = ci.intel("不是 URL")
    assert data["ok"] is False
    assert data["routes"] == []
