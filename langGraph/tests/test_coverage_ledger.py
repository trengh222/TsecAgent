# -*- coding: utf-8 -*-
"""覆盖账本（coverage_ledger）：同一 路由×参数集 的硬上限与提示。"""
from deepagent import coverage_ledger as L

_KEY = "/admin.php?f&m&theme"


def _task(tool="http_request", url="/admin.php?m=ui&f=downloadtheme&theme=default", **kw):
    args = {"url": url}
    args.update(kw)
    return {"tool": tool, "arguments": args}


def test_route_param_key_uses_path_and_param_names():
    assert L.route_param_key(_task()) == _KEY


def test_route_param_key_appends_explicit_param():
    t = _task(tool="probe_param", url="/admin.php?m=ui&f=downloadtheme", param="theme")
    assert L.route_param_key(t) == "/admin.php?f&m&theme"


def test_route_param_key_empty_without_url():
    assert L.route_param_key({"tool": "http_request", "arguments": {}}) == ""


def test_should_skip_only_retry_tools_and_after_limit():
    t = _task(tool="confirm_file_read")
    assert L.should_skip(t, {_KEY: 9}) is False
    r = _task()
    assert L.should_skip(r, {_KEY: 2}) is False
    assert L.should_skip(r, {_KEY: 3}) is True


def test_note_task_counts_and_render_hint():
    counts = {}
    for _ in range(3):
        L.note_task(_task(), counts)
    assert counts[_KEY] == 3
    hint = L.render_hint(counts, ["theme", "path"])
    assert "×3" in hint and "theme" in hint


def test_untried_from_history_empty():
    assert L.untried_from_history([]) == []
