# -*- coding: utf-8 -*-
"""Coverage-gap hint: planner should derive next tasks from the audit tree."""

from deepagent.nodes.planner import _coverage_gap_text


def test_gap_lists_unverified_entries():
    tree = {
        "entries": [
            {"id": "E1", "method": "GET", "path": "/api/users"},
            {"id": "E2", "method": "POST", "path": "/api/login"},
        ],
        "coverage": {"E1": "unverified", "E2": "refuted"},
    }
    text = _coverage_gap_text(tree)
    assert "未验证入口 1 个" in text
    assert "GET /api/users" in text
    assert "已验证否决入口 1 个" in text


def test_gap_lists_untested_sinks():
    tree = {
        "entries": [],
        "sinks": [{"id": "S1", "path": "/api/list", "line": 61}],
        "coverage": {"S1": "untested"},
    }
    text = _coverage_gap_text(tree)
    assert "未验证 sink 1 个" in text
    assert "/api/list:61" in text


def test_gap_empty_when_all_verified():
    tree = {
        "entries": [{"id": "E1", "method": "GET", "path": "/a"}],
        "coverage": {"E1": "covered"},
    }
    assert _coverage_gap_text(tree) == ""


def test_gap_handles_missing_tree():
    assert _coverage_gap_text(None) == ""
    assert _coverage_gap_text({}) == ""
