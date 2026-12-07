"""P1 命中率度量：Planner 主路径的端到端接线测试。

单测 `_accumulate_skill_usage` 只能证明算术对，这里用假 LLM 返回一份
"照抄了注入块签名"的计划，验证 `_planner_node` 真的把 injected/used
写进 `state.planner.skill_stats`，并且 tasks 也落到了 state 上。
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from deepagent.graph import DeepAgentGraph
from deepagent.context import DeepAgentState

PLAN = {
    "plan_mode": "init",
    "total_rounds": 3,
    "tasks": [
        {
            "tool": "execute_python",
            "arguments": {
                "code": "requests.post(u, data='username=admin&password=admin&code=gxngxngxn')"
            },
            "description": "按 web-auth-surface.md#auth-cred-confirm 提交表单",
        },
        {
            "tool": "execute_python",
            "arguments": {"code": "print(1)"},
            "description": "无关任务",
        },
    ],
    "reasoning": "先验证验证码可复用",
    "vuln_focus": "A07-身份认证失败",
}


def _planner_instance(monkeypatch) -> DeepAgentGraph:
    ex = object.__new__(DeepAgentGraph)
    ex.llm = None
    ex.max_iterations = 3
    ex._kb_cache = {}
    ex._skill_cache = {}
    ex._skill_raw_cache = {}
    ex._skill_block_cache = {}
    ex._last_skill_blocks = [
        ("web-auth-surface.md#auth-cred-confirm",
         "username=admin&password=admin&code=gxngxngxn"),
        ("web-auth-surface.md#auth-captcha-refresh", "GET /admin/index/login.html"),
    ]
    ex.steering = []
    ex._steering_consumed = 0
    ex.tools = {}

    # 把重活全部打桩：本用例只验证"计划 → 统计"这一段接线
    monkeypatch.setattr(ex, "_build_planner_summary", lambda *a, **k: "summary")
    monkeypatch.setattr(ex, "_fetch_knowledge_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_ctf_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_surface_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_skill_bootstrap_hint", lambda *a, **k: "")
    _blocks = [
        ("web-auth-surface.md#auth-cred-confirm",
         "username=admin&password=admin&code=gxngxngxn"),
        ("web-auth-surface.md#auth-captcha-refresh", "GET /admin/index/login.html"),
    ]

    def _fake_fetch(*a, **k):
        ex._last_skill_blocks = list(_blocks)
        return ""

    monkeypatch.setattr(ex, "_fetch_skill_payloads", _fake_fetch)
    async def _fake_llm(*a, **k):
        return json.dumps(PLAN, ensure_ascii=False)
    monkeypatch.setattr("deepagent.graph_support._llm_invoke_with_retry", _fake_llm)
    return ex


def _state() -> DeepAgentState:
    st = DeepAgentState(current_goal="http://127.0.0.1:8099/", messages=[])
    st.execution_round = 0
    st.planner.applicable_directions = ["A07-身份认证失败"]
    # 已经有一轮测绘事实：否则"无测绘事实不规划"的硬 gate 会把模型任务全部换成
    # 侦察任务（本用例要验证的是"计划 → 技能统计"这条接线，不是 gate）。
    st.planner.surface = {"routes": [{"url": "http://127.0.0.1:8099/login.php",
                                     "method": "GET", "status": 200,
                                     "size": 900, "existence": "real"}],
                          "forms": [], "soft404": {}}
    return st


def test_planner_records_skill_usage(monkeypatch):
    ex = _planner_instance(monkeypatch)
    st = _state()

    asyncio.run(ex._planner_node(st))

    # 第 1 轮会确定性插入 http_surface 测绘任务 / 登录面弱口令任务，
    # 这里只挑模型自己那两条（按描述区分），避免把注入项算进断言。
    _model_descs = {t["description"] for t in PLAN["tasks"]}
    _model_tasks = [t for t in st.current_tasks if t.get("description") in _model_descs]
    assert len(_model_tasks) == 2
    assert "http_surface" in [str(t.get("tool")) for t in st.current_tasks]
    # 两个注入块里只有一个的签名真的出现在任务参数中
    assert st.planner.skill_stats == {"injected": 2, "used": 1}
    assert st.planner.skill_blocks == [
        "web-auth-surface.md#auth-cred-confirm",
        "web-auth-surface.md#auth-captcha-refresh",
    ]
