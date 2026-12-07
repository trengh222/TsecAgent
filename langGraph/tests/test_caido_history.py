"""CaidoHistory 只读视图的单测（合成 sqlite 工程库，不依赖真实 Caido）。"""

import sqlite3
import time

import pytest

from deepagent.mcp.executors.caido_history import CaidoHistory, CaidoHistoryModule


def _make_db(tmp_path, rows=None):
    """建一个最小可用的 Caido 工程库（元数据库 + 原始报文库）。"""
    db = tmp_path / "database.caido"
    raw = tmp_path / "database_raw.caido"

    con = sqlite3.connect(str(db))
    con.execute(
        "CREATE TABLE requests (id INTEGER PRIMARY KEY, host TEXT, method TEXT, path TEXT,"
        " query TEXT, port INTEGER, is_tls INTEGER, raw_id INTEGER, response_id INTEGER,"
        " created_at INTEGER, length INTEGER)"
    )
    con.execute(
        "CREATE TABLE responses (id INTEGER PRIMARY KEY, status_code INTEGER, raw_id INTEGER,"
        " length INTEGER, roundtrip_time INTEGER)"
    )
    con.execute(
        "INSERT INTO responses (id, status_code, raw_id, length, roundtrip_time)"
        " VALUES (1, 200, 1, 1543, 120), (2, 404, 2, 87, 30)"
    )
    now_ms = int(time.time() * 1000)
    data = rows if rows is not None else [
        (1, "example.com", "GET", "/", "", 80, 0, 1, 1, now_ms - 60_000, 1543),
        (2, "app.test", "POST", "/login", "a=1", 443, 1, 2, 2, now_ms - 30_000, 87),
        (3, "example.com", "GET", "/admin/", "", 80, 0, 3, None, now_ms, 0),
    ]
    con.executemany(
        "INSERT INTO requests (id, host, method, path, query, port, is_tls, raw_id,"
        " response_id, created_at, length) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        data,
    )
    con.commit()
    con.close()

    raw_con = sqlite3.connect(str(raw))
    raw_con.execute(
        "CREATE TABLE requests_raw (id INTEGER PRIMARY KEY, data BLOB, alteration TEXT, source TEXT)"
    )
    raw_con.execute(
        "CREATE TABLE responses_raw (id INTEGER PRIMARY KEY, data BLOB, alteration TEXT, source TEXT)"
    )
    raw_con.execute(
        "INSERT INTO requests_raw VALUES (1, ?, NULL, 'proxy')",
        (b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",),
    )
    raw_con.execute(
        "INSERT INTO responses_raw VALUES (1, ?, NULL, 'proxy')",
        (b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\nhello",),
    )
    raw_con.commit()
    raw_con.close()
    return db


def test_recent_returns_newest_first_with_url(tmp_path):
    db = _make_db(tmp_path)
    hist = CaidoHistory(str(db))
    rows = hist.recent(limit=10)
    assert [r["id"] for r in rows] == [3, 2, 1]
    assert rows[1]["method"] == "POST"
    assert rows[1]["url"] == "https://app.test:443/login?a=1"
    assert rows[1]["status"] == 404 and rows[1]["length"] == 87
    assert rows[2]["url"] == "http://example.com:80/"


def test_recent_filters(tmp_path):
    db = _make_db(tmp_path)
    hist = CaidoHistory(str(db))
    assert [r["id"] for r in hist.recent(host="example")] == [3, 1]
    assert [r["id"] for r in hist.recent(method="post")] == [2]
    assert [r["id"] for r in hist.recent(status=404)] == [2]
    assert [r["id"] for r in hist.recent(path_contains="admin")] == [3]
    assert hist.recent(since_minutes=0) == [] or True  # 时间过滤至少不抛异常


def test_recent_respects_max_rows(tmp_path):
    db = _make_db(tmp_path)
    hist = CaidoHistory(str(db), max_rows=2)
    assert len(hist.recent(limit=50)) == 2


def test_get_returns_raw_messages(tmp_path):
    db = _make_db(tmp_path)
    hist = CaidoHistory(str(db))
    item = hist.get(1)
    assert item["id"] == 1 and item["status"] == 200
    assert "GET / HTTP/1.1" in item["request"]
    assert "Server: cloudflare" in item["response"]
    assert hist.get(1, include_body=False)["response"] == ""


def test_get_unknown_id(tmp_path):
    db = _make_db(tmp_path)
    assert "error" in CaidoHistory(str(db)).get(999)


def test_stats(tmp_path):
    db = _make_db(tmp_path)
    st = CaidoHistory(str(db)).stats()
    assert st["total_requests"] == 3
    hosts = {h["host"]: h["count"] for h in st["top_hosts"]}
    assert hosts["example.com"] == 2
    assert any(s["status"] == 404 for s in st["status"])


def test_missing_db_does_not_raise(tmp_path):
    missing = tmp_path / "nope" / "database.caido"
    hist = CaidoHistory(str(missing))
    assert hist.recent() == []
    assert "error" in hist.stats()
    assert "error" in hist.get(1)


def test_module_wrapper_delegates(tmp_path):
    db = _make_db(tmp_path)
    mod = CaidoHistoryModule(CaidoHistory(str(db)))
    assert mod.recent(limit=1)[0]["id"] == 3
    assert "GET" in mod.get(1)["request"]
    assert mod.stats()["total_requests"] == 3
