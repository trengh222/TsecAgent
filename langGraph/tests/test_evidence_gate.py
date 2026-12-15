# -*- coding: utf-8 -*-
"""Plan-time evidence gate: no confirm task without a target, no task without a criterion."""

from deepagent.intent import gate_tasks


def _kept(tasks):
    kept, stats = gate_tasks(tasks)
    return kept, stats


def test_confirm_without_url_is_rejected():
    kept, stats = _kept([{"tool": "confirm_file_read", "arguments": {"param": "file"}}])
    assert kept == []
    assert stats["rejected"][0]["reason"].startswith("确证任务缺目标")


def test_injection_confirm_without_param_is_rejected():
    kept, stats = _kept([{"tool": "confirm_cmdi",
                          "arguments": {"url": "http://h/ping?host=1"}}])
    assert kept == []
    assert "参数" in stats["rejected"][0]["reason"]


def test_confirm_with_url_and_param_is_kept():
    kept, stats = _kept([{"tool": "confirm_cmdi",
                          "arguments": {"url": "http://h/ping?host=1", "param": "host"}}])
    assert len(kept) == 1
    assert stats["rejected"] == []
    assert kept[0]["intent"]["expected"]


def test_idor_param_defaults_to_id():
    kept, _ = _kept([{"tool": "confirm_idor",
                      "arguments": {"url": "http://h/user?uid=1"}}])
    assert kept and kept[0]["arguments"]["param"] == "id"


def test_generic_task_gets_default_criterion():
    kept, _ = _kept([{"tool": "http_request",
                      "arguments": {"url": "http://h/", "method": "GET"}}])
    assert kept and kept[0]["intent"]["expected"]


def test_non_dict_entries_are_ignored():
    kept, stats = _kept([None, "x", {"tool": "http_surface", "arguments": {"url": "http://h/"}}])
    assert len(kept) == 1
    assert stats["total"] == 3


def test_root_confirm_deser_is_rejected_in_independent_mode(monkeypatch):
    """独立模式下反序列化确证只能由 deser 子代理发起（写入字段须取审计树）。"""
    monkeypatch.setenv("AGENT_INDEPENDENT", "1")
    kept, stats = _kept([{"tool": "confirm_deser",
                          "arguments": {"url": "http://h/api/list",
                                        "write_url": "http://h/api/update",
                                        "write_param": "serialize"}}])
    assert kept == []
    assert "deser 子代理" in stats["rejected"][0]["reason"]


def test_subagent_confirm_deser_is_kept(monkeypatch):
    monkeypatch.setenv("AGENT_INDEPENDENT", "1")
    kept, _ = _kept([{"tool": "confirm_deser", "source": "subagent",
                      "arguments": {"url": "http://h/api/list",
                                    "write_url": "http://h/api/update",
                                    "write_param": "data"}}])
    assert len(kept) == 1
    assert kept[0]["intent"]["expected"]
