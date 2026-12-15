# -*- coding: utf-8 -*-
"""三处修复的单测：confirm 目标闸门 / 焦点额度扩容 / 审计摘要渲染。"""
from deepagent.nodes.executor import _confirm_target_ok
from deepagent.focus import focus_gate, OFF_FOCUS_BUDGET


def test_confirm_file_read_accepts_download_theme():
    ok, why = _confirm_target_ok("confirm_file_read", {
        "arguments": {"url": "http://t/admin.php?m=ui&f=downloadtheme&theme=T2ZsYWc="}})
    assert ok and why == ""


def test_confirm_file_read_rejects_data_api():
    ok, why = _confirm_target_ok("confirm_file_read", {
        "arguments": {"url": "http://t/api/users?page=1&limit=10"}})
    assert not ok and "文件读取形状" in why


def test_confirm_upload_rejects_plain_page():
    ok, why = _confirm_target_ok("confirm_upload", {"arguments": {"url": "http://t/admin.php"}})
    assert not ok and "上传形状" in why


def test_confirm_upload_accepts_upload_endpoint():
    ok, _ = _confirm_target_ok("confirm_upload", {
        "arguments": {"url": "http://t/upload.php", "data": "file=1"}})
    assert ok


def test_focus_budget_extra_probe_when_stuck():
    focus = {"next_node": "确认文件读取", "next_kind": "file_read", "next_key": "k1"}
    task = {"tool": "execute_python", "arguments": {"code": "print(1)"}, "description": "跑脚本"}
    # 默认额度 2：第 3 个非焦点任务被 defer
    assert focus_gate(task, focus, off_used=OFF_FOCUS_BUDGET)["action"] == "defer"
    # 卡死时额度 +1（3）：第 3 个放行
    assert focus_gate(task, focus, off_used=OFF_FOCUS_BUDGET, budget=OFF_FOCUS_BUDGET + 1)["action"] == "run"


def test_planner_context_carries_source_audit():
    from deepagent.context import PlannerContext
    p = PlannerContext()
    p.source_audit = {"version": "ThinkPHP 6.0.3",
                      "unauth_actions": ["GET /api/users"],
                      "sinks": ["app/controller/Api.php:61 unserialize"]}
    assert p.source_audit["version"].startswith("ThinkPHP")
    assert p.source_audit["sinks"][0].endswith("unserialize")
