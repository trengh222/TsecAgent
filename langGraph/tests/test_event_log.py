# -*- coding: utf-8 -*-
"""事件流落盘（deepagent/event_log.py）与对话事实落盘（dialogue_store.py）。"""

import json

from deepagent import dialogue_store, event_log


# ── event_log ───────────────────────────────────────────────────────────────
def test_append_and_read_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(event_log, "_dir", lambda: tmp_path)
    event_log._SEQ.clear()
    assert event_log.append("s1", {"type": "start", "goal": "x"}) == 1
    assert event_log.append("s1", {"type": "progress", "round": 0}) == 2
    events = event_log.read("s1")
    assert [e["type"] for e in events] == ["start", "progress"]
    assert events[0]["_seq"] == 1 and events[1]["_seq"] == 2


def test_skips_delta_and_pong(tmp_path, monkeypatch):
    monkeypatch.setattr(event_log, "_dir", lambda: tmp_path)
    event_log._SEQ.clear()
    assert event_log.append("s2", {"type": "delta", "text": "…"}) is None
    assert event_log.append("s2", {"type": "pong"}) is None
    assert event_log.read("s2") == []


def test_since_and_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(event_log, "_dir", lambda: tmp_path)
    event_log._SEQ.clear()
    for i in range(5):
        event_log.append("s3", {"type": "t", "i": i})
    assert [e["i"] for e in event_log.read("s3", since=2)] == [2, 3, 4]
    assert len(event_log.read("s3", limit=2)) == 2


def test_last_seq_survives_reset(tmp_path, monkeypatch):
    monkeypatch.setattr(event_log, "_dir", lambda: tmp_path)
    event_log._SEQ.clear()
    for i in range(3):
        event_log.append("s4", {"type": "t", "i": i})
    event_log._SEQ.clear()  # 模拟进程重启
    assert event_log.last_seq("s4") == 3
    assert event_log.append("s4", {"type": "after"}) == 4


def test_bad_lines_are_tolerated(tmp_path, monkeypatch):
    monkeypatch.setattr(event_log, "_dir", lambda: tmp_path)
    event_log._SEQ.clear()
    event_log.append("s5", {"type": "ok"})
    p = event_log.path_for("s5")
    with open(p, "a", encoding="utf-8") as fh:
        fh.write("{not json}\n")
    events = event_log.read("s5")
    assert [e["type"] for e in events] == ["ok"]


def test_clear_removes_file(tmp_path, monkeypatch):
    monkeypatch.setattr(event_log, "_dir", lambda: tmp_path)
    event_log._SEQ.clear()
    event_log.append("s6", {"type": "x"})
    assert event_log.stats("s6")["exists"] is True
    event_log.clear("s6")
    assert event_log.stats("s6")["exists"] is False


# ── dialogue_store ──────────────────────────────────────────────────────────
def test_answers_append_and_load(tmp_path, monkeypatch):
    monkeypatch.setattr(dialogue_store, "_dir", lambda: tmp_path)
    dialogue_store.add_answer("a1", {"id": "Q1", "question": "q", "answer": "允许"})
    dialogue_store.add_answer("a1", {"id": "Q2", "question": "q2", "answer": "跳过"})
    got = dialogue_store.load_answers("a1")
    assert [r["id"] for r in got] == ["Q1", "Q2"]
    assert dialogue_store.load_answers("a1", limit=1)[0]["id"] == "Q2"


def test_consents_merge_and_load(tmp_path, monkeypatch):
    monkeypatch.setattr(dialogue_store, "_dir", lambda: tmp_path)
    dialogue_store.add_consent("a2", "brute", {"status": "approved", "cap": 900})
    dialogue_store.add_consent("a2", "sqli", {"status": "denied"})
    got = dialogue_store.load_consents("a2")
    assert got["brute"]["cap"] == 900
    assert got["sqli"]["status"] == "denied"


def test_missing_files_return_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(dialogue_store, "_dir", lambda: tmp_path)
    assert dialogue_store.load_answers("nope") == []
    assert dialogue_store.load_consents("nope") == {}


def test_broken_json_degrades_to_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(dialogue_store, "_dir", lambda: tmp_path)
    dialogue_store.consents_path("a3").write_text("{{{", encoding="utf-8")
    assert dialogue_store.load_consents("a3") == {}
