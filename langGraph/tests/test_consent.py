# -*- coding: utf-8 -*-
"""敏感动作确认闸门（consent）测试。

背景：2026-12-01 真实目标运行里，agent 在用户没被询问的情况下直接跑了
900 组弱口令（Caido 上可见成片登录请求）。用户要求：弱口令/爆破、
webshell、批量 fuzz 这类敏感动作必须先告知并取得允许。

覆盖：
1. 任务分类（cred_spray/webshell_exec/大批量 fuzz）；
2. 回答解析（允许/限量/拒绝/语义不清）；
3. 未批准 → 摘出本轮 + 生成 consent 提问；批准 → 放行并按上限夹参数；
4. planner 集成：注入的 cred_spray 被拦下、本轮收尾、问答可解锁。
"""

from __future__ import annotations

import asyncio
import json

from deepagent import consent
from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph


# ── 1. 分类 ────────────────────────────────────────────────────────────
def test_classify_sensitive_tools():
    assert consent.classify_task({"tool": "cred_spray"}) == "brute"
    assert consent.classify_task({"tool": "webshell_exec"}) == "shell"
    assert consent.classify_task(
        {"tool": "http_fuzz", "arguments": {"payloads": ["x"] * 500}}) == "fuzz"
    # 少量 payload 的定向 fuzz 不算敏感（避免每次探测都弹窗）
    assert consent.classify_task(
        {"tool": "http_fuzz", "arguments": {"payloads": ["x"] * 20}}) == ""
    assert consent.classify_task({"tool": "http_request"}) == ""


# ── 2. 回答解析 ────────────────────────────────────────────────────────
def test_parse_answer_variants():
    status, cap, note = consent.parse_answer("允许", "brute")
    assert status == "approved" and cap == 900 and "允许" in note

    status, cap, note = consent.parse_answer("只试产品默认口令", "brute")
    assert status == "limited" and cap == 8 and "默认口令" in note

    status, cap, _ = consent.parse_answer("允许，最多 100 次", "brute")
    assert status == "approved" and cap == 100

    status, cap, _ = consent.parse_answer("不允许，跳过弱口令", "brute")
    assert status == "denied" and cap == 0

    # "允许 + 不要越界"是边界说明，不是拒绝（flow-n23641g 实测误判）
    status, cap, note = consent.parse_answer(
        "允许；授权范围内按你的判断执行，不要越界", "brute")
    assert status == "approved" and cap == 900

    # 含糊回答默认拒绝（默认不问就不做）
    status, cap, _ = consent.parse_answer("我再想想", "brute")
    assert status == "denied" and cap == 0


# ── 3. 闸门与上限 ──────────────────────────────────────────────────────
def _state() -> DeepAgentState:
    st = DeepAgentState(current_goal="http://127.0.0.1:28935/", messages=[])
    st.execution_round = 1
    return st


def test_unapproved_task_is_held_and_question_created():
    st = _state()
    task = {"tool": "cred_spray",
            "arguments": {"url": "http://127.0.0.1:28935/admin.php?m=user&f=login",
                          "mode": "large", "max_attempts": 900},
            "description": "登录面已识别：跑弱口令"}
    allowed, need = consent.filter_tasks(st, [task])
    assert allowed == [] and list(need) == ["brute"]

    qid = consent.ensure_question(st, "brute", need["brute"])
    assert qid and qid.startswith("Q")
    q = st.planner.user_questions[-1]
    assert q["kind"] == "consent" and q["consent_class"] == "brute"
    assert "是否允许" in q["question"] and "900" in q["question"]
    assert any("允许" in o for o in q["options"])
    # 同类只建一条，避免每轮重复弹窗
    assert consent.ensure_question(st, "brute", need["brute"]) is None


def test_approved_task_is_allowed_with_cap():
    st = _state()
    st.planner.consents = {"brute": {"status": "limited", "cap": 50, "limited_default_only": True}}
    task = {"tool": "cred_spray",
            "arguments": {"url": "http://u/", "mode": "large", "max_attempts": 900}}
    allowed, need = consent.filter_tasks(st, [task])
    assert need == {} and len(allowed) == 1
    # "只试默认口令" → 模式回退 product，次数不超过批准上限
    assert allowed[0]["arguments"]["mode"] == "product"
    assert allowed[0]["arguments"]["max_attempts"] == 50


def test_denied_task_stays_blocked():
    st = _state()
    st.planner.consents = {"brute": {"status": "denied", "cap": 0}}
    allowed, need = consent.filter_tasks(st, [{"tool": "cred_spray", "arguments": {}}])
    assert allowed == [] and list(need) == ["brute"]


def test_sync_applies_answered_question():
    st = _state()
    st.planner.user_questions = [{
        "id": "Q7", "question": "是否允许弱口令？", "kind": "consent",
        "consent_class": "brute", "status": "answered", "answer": "允许",
    }]
    grants = consent.sync(st, None)
    assert grants["brute"]["status"] == "approved"
    assert grants["brute"]["qid"] == "Q7"


def test_sync_merges_session_level_grant():
    st = _state()
    agent = type("A", (), {"consents": {"shell": {"status": "approved", "cap": 1}}})()
    grants = consent.sync(st, agent)
    assert grants["shell"]["status"] == "approved"
    # 合并只做一次，不覆盖已有记录
    agent.consents = {"shell": {"status": "denied", "cap": 0}}
    st.planner.user_questions = []
    assert consent.sync(st, agent)["shell"]["status"] == "approved"


# ── 4. planner 集成 ────────────────────────────────────────────────────
PLAN = {
    "plan_mode": "update",
    "total_rounds": 4,
    "tasks": [
        {"tool": "cred_spray",
         "arguments": {"url": "http://127.0.0.1:28935/admin.php?m=user&f=login",
                       "mode": "large", "max_attempts": 900},
         "description": "后台默认口令爆破，EP1"},
        {"tool": "http_request",
         "arguments": {"method": "GET", "url": "http://127.0.0.1:28935/index.php"},
         "description": "取首页确认可达"},
    ],
    "reasoning": "先试弱口令再取首页",
}


def _planner(monkeypatch, captured: list) -> DeepAgentGraph:
    ex = object.__new__(DeepAgentGraph)
    ex.llm = None
    ex.max_iterations = 4
    ex._kb_cache = {}
    ex._skill_cache = {}
    ex._skill_raw_cache = {}
    ex._skill_block_cache = {}
    ex._last_skill_blocks = []
    ex.steering = []
    ex._steering_consumed = 0
    ex.tools = {}

    monkeypatch.setattr(ex, "_build_planner_summary", lambda *a, **k: "summary")
    monkeypatch.setattr(ex, "_fetch_knowledge_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_ctf_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_surface_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_skill_bootstrap_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_skill_payloads", lambda *a, **k: "")

    async def _fake_llm(*a, **k):
        captured.append(a[1] if len(a) > 1 else k.get("prompt", ""))
        return json.dumps(PLAN, ensure_ascii=False)

    monkeypatch.setattr("deepagent.graph_support._llm_invoke_with_retry", _fake_llm)
    return ex


def _prepared_state() -> DeepAgentState:
    st = DeepAgentState(current_goal="http://127.0.0.1:28935/ 进行渗透测试", messages=[])
    st.execution_round = 1
    st.planner.applicable_directions = ["A07-身份认证"]
    st.planner.surface = {
        "target": "http://127.0.0.1:28935/",
        "routes": [{"url": "http://127.0.0.1:28935/admin.php?m=user&f=login",
                    "method": "GET", "existence": "real", "status": 200, "size": 9513}],
        "forms": [],
    }
    return st


def test_planner_holds_brute_until_allowed(monkeypatch):
    captured: list = []
    ex = _planner(monkeypatch, captured)
    st = _prepared_state()

    asyncio.run(ex._planner_node(st))

    # 爆破任务被摘出本轮，只剩非敏感任务
    tools = [t.get("tool") for t in (st.current_tasks or [])]
    assert "cred_spray" not in tools
    # 生成了确认提问，且本轮就地收尾（等用户回答）
    qs = [q for q in (st.planner.user_questions or [])
          if isinstance(q, dict) and q.get("kind") == "consent"]
    assert qs and qs[0]["consent_class"] == "brute"
    assert st.should_continue is False
    # 提示词里明确告知"必须先取得允许"
    assert "敏感动作策略" in captured[0]


def test_planner_runs_brute_after_approval(monkeypatch):
    captured: list = []
    ex = _planner(monkeypatch, captured)
    st = _prepared_state()
    st.planner.consents = {"brute": {"status": "approved", "cap": 50}}

    asyncio.run(ex._planner_node(st))

    tools = [t.get("tool") for t in (st.current_tasks or [])]
    assert "cred_spray" in tools
    spray = next(t for t in st.current_tasks if t.get("tool") == "cred_spray")
    # 批准上限 50 会夹住模型的 900
    assert int(spray["arguments"].get("max_attempts") or 0) <= 50
    assert st.should_continue is not False
