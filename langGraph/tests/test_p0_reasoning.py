# -*- coding: utf-8 -*-
"""P0 推理地基：假设账本 / 状态卡 / 观测层 的确定性测试。"""
import io
import os

from deepagent import hypothesis as hyp
from deepagent import observation as obs
from deepagent import state_brief as sb

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_merge_assigns_ids_and_skips_duplicates():
    led = hyp.merge([], [
        {"claim": "admin.php 存在 SQLi", "test": "时间盲注", "expected_signal": "延迟"},
        {"claim": "admin.php 存在 SQLi", "test": "重复", "expected_signal": "延迟"},
        {"claim": "theme 参数可任意读文件", "status": "open"},
    ])
    assert [h["id"] for h in led] == ["H1", "H2"]
    assert led[1]["claim"].startswith("theme")


def test_merge_updates_status_and_keeps_evidence():
    led = hyp.merge([], [{"claim": "弱口令 admin/123456", "status": "open"}])
    led = hyp.merge(led, [{"id": "H1", "status": "refuted", "note": "302 但回访仍是登录页"}])
    assert led[0]["status"] == "refuted"
    assert "登录页" in led[0]["note"]
    assert hyp.counts(led)["refuted"] == 1
    # 未知 id 视为新假设
    led = hyp.merge(led, [{"id": "H9", "claim": "上传点可写 webshell"}])
    assert hyp.open_items(led)[-1]["id"] == "H2"


def test_render_caps_and_lists_refuted():
    led = hyp.merge([], [
        {"claim": f"假设{i}", "test": "t", "expected_signal": "s"} for i in range(9)
    ])
    text = hyp.render(led, limit_open=5, limit_refuted=3)
    assert text.count("- H") <= 8
    assert "统计" in text
    assert len(text) < 1200


def test_validate_tasks_flags_unbound():
    led = hyp.merge([], [{"claim": "后台 theme 参数可读文件"}])
    bad = hyp.validate_tasks([{"tool": "http_request", "description": "访问 /flag"}], led)
    assert bad and "访问 /flag" in bad[0]
    ok = hyp.validate_tasks([{"tool": "http_request", "description": "H1 验证 theme 读取"}], led)
    assert ok == []
    assert hyp.validate_tasks([{"tool": "x"}], []) == []


def test_state_brief_contains_sections_and_length():
    text = sb.build(
        round_no=2, max_rounds=5, target="http://t/", artifact="NSSCTF{abc}",
        reportable=[{"title": "任意文件读取", "status": "CONFIRMED", "confidence": "L1"}],
        hypotheses=hyp.merge([], [{"claim": "theme 可读文件", "status": "open"}]),
        blockers=[{"desc": "缺后台会话"}],
        next_steps=["verify_session 后 confirm_file_read"],
        tool_calls=7, tools_limit=60,
    )
    for kw in ("【状态卡】", "目标物", "已确认", "开放假设", "阻塞", "下一手候选"):
        assert kw in text
    assert len(text) <= sb.MAX_CHARS


def test_observation_http_and_flag():
    o = obs.observe(
        {"tool": "http_request"},
        {"success": True, "status_code": 200, "content": "len=45 NSSCTF{local-param-hunt-ok} ", "elapsed_ms": 123},
    )
    assert "http_request" in o["changed"] and "200" in o["changed"]
    assert o["signal"] == "目标物" and "停止" in o["implication"]
    assert "0.12s" in o["changed"]


def test_observation_failure_and_redirect():
    o = obs.observe({"tool": "http_request"},
                    {"success": False, "error": "timeout", "output": ""})
    assert o["signal"] == "执行失败"
    o2 = obs.observe({"tool": "http_request"},
                     {"success": True, "status_code": 302, "content": "Location: /admin"})
    assert o2["signal"] == "认证跳转"


def test_observation_render_limits():
    items = [obs.observe({"tool": "t"}, {"success": True, "status_code": 200, "content": "x"})
             for _ in range(10)]
    text = obs.render(items, limit=3)
    assert text.count("- t") == 3


def test_context_fields_exist():
    from deepagent.context import PlannerContext
    ctx = PlannerContext()
    assert ctx.hypotheses == [] and ctx.state_brief == "" and ctx.observations == []


def test_from_reflection_fallback():
    ups = hyp.from_reflection({
        "confirmed_vuln": {"vuln_type": "A01-未授权", "proof_brief": "admin.php 返回后台页"},
        "next_direction": "主题下载参数 theme 读取 /flag",
        "blocker_updates": [{"desc": "缺后台会话", "evidence": "302 到登录页"}],
    })
    assert ups[0]["status"] == "confirmed" and "A01" in ups[0]["claim"]
    assert ups[1]["status"] == "open" and "theme" in ups[1]["claim"]
    assert ups[2]["status"] == "blocked"
    merged = hyp.merge([], ups)
    assert hyp.counts(merged)["open"] == 1
    assert hyp.from_reflection({}) == []


def test_wiring_markers_present():
    plan = io.open(os.path.join(ROOT, "deepagent", "nodes", "planner.py"), encoding="utf-8").read()
    refl = io.open(os.path.join(ROOT, "deepagent", "nodes", "reflector.py"), encoding="utf-8").read()
    exe = io.open(os.path.join(ROOT, "deepagent", "nodes", "executor.py"), encoding="utf-8").read()
    assert '("state_brief", _brief_text' in plan
    assert "hypothesis_gate_missing" in plan
    assert "hypothesis_updates" in refl and "reflector_hypothesis_updated" in refl
    assert "_obs_mod.observe" in exe
