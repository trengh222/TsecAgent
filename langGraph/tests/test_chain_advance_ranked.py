# -*- coding: utf-8 -*-
"""Strix 风格链推进：候选边排序 + 负证据去重。"""
from types import SimpleNamespace

from deepagent import chain


def _planner(**kw):
    base = dict(
        auth_session="auth",
        chains=[{
            "id": "c1", "name": "后台文件读取",
            "blocked_at": "后台会话", "entry": "/m/download?file=readme.txt",
            "steps": [{"node": "文件下载", "kind": "file_read", "state": "missing"}],
        }],
        surface={"target": "http://t/", "routes": [
            {"url": "/m/download?file=readme.txt", "method": "GET"},
            {"url": "/m/upload", "method": "POST"},
        ], "forms": [{"action": "/m/upload", "method": "POST",
                      "fields": [{"name": "file"}]}]},
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_render_advance_hint_orders_read_before_upload():
    hint = chain.render_advance_hint(_planner(), goal="http://t/ 读 /flag")
    assert hint
    low = hint.lower()
    assert "confirm_file_read" in low
    assert low.index("read") < low.index("upload")
    assert "value=/flag" in low


def test_note_trial_refuted_skips_same_task():
    p = _planner()
    tasks1 = chain.next_tasks(p, goal="http://t/ 读 /flag")
    assert tasks1
    a = tasks1[0]["arguments"]
    chain.note_trial(p, url=a["url"], param=a["param"], value=a["value"], verdict="refuted")
    tasks2 = chain.next_tasks(p, goal="http://t/ 读 /flag")
    assert tasks2 == []


def test_note_trial_ignores_hit():
    p = _planner()
    a = chain.next_tasks(p, goal="http://t/ 读 /flag")[0]["arguments"]
    chain.note_trial(p, url=a["url"], param=a["param"], value=a["value"], verdict="hit")
    assert chain.next_tasks(p, goal="http://t/ 读 /flag")


def test_note_trial_caps_size():
    p = _planner()
    for i in range(120):
        chain.note_trial(p, url=f"/x{i}", param="file", value="/flag", verdict="refuted")
    assert len(p.chain_trials) <= 80
