"""卡点隔离（P0）：一个卡点只挂住对应用例，回答只解锁这一条。

背景：旧行为是「任何 ask_user → 整轮 blocked_by_user」或「模型把整个场景标 blocked」，
一条缺凭据的链会把同轮其它能测的用例一起拖停；回答回来也没有服务端解锁，全靠模型自觉。
这里覆盖登记 / 挂起 / 解锁 / 渲染 / 停止语义五个面。
"""
from __future__ import annotations

import pytest

from deepagent.context import DeepAgentState, ExecutorContext, PlannerContext, ReflectorContext
from deepagent import graph_support as gs


def _state(*, cases=None, scenarios=None, chains=None, questions=None):
    pl = PlannerContext()
    pl.test_plan = {
        "directions": [
            {
                "name": "身份认证",
                "cases": cases if cases is not None else [
                    {"id": "C1", "desc": "后台弱口令登录", "status": "pending"},
                    {"id": "C2", "desc": "未授权读取下载主题", "status": "pending"},
                ],
            }
        ]
    }
    pl.scenarios = scenarios if scenarios is not None else []
    pl.chains = chains if chains is not None else []
    pl.user_questions = questions if questions is not None else []
    return DeepAgentState(
        current_goal="测试 http://127.0.0.1:28935/",
        planner=pl,
        executor=ExecutorContext(),
        reflector=ReflectorContext(),
    )


def test_register_blocker_binds_case_and_marks_only_it_blocked():
    st = _state()
    qid = "Q1"
    st.planner.user_questions.append({"id": qid, "question": "后台密码是多少？", "status": "pending"})

    gs._register_blocker(st.planner, qid, case_id="C1", direction="身份认证",
                         desc="缺少后台登录口令", round_no=1)
    gs._mark_case_blocked(st.planner, case_id="C1", qid=qid)

    cases = st.planner.test_plan["directions"][0]["cases"]
    assert cases[0]["status"] == "blocked"
    assert cases[0]["blocked_by"] == qid
    # 另一条用例不受影响——这就是"卡点隔离"的核心
    assert cases[1]["status"] == "pending"
    assert len(gs._pending_blockers(st.planner)) == 1


def test_register_blocker_dedupes_same_question():
    st = _state()
    a = gs._register_blocker(st.planner, "Q1", case_id="C1", desc="x", round_no=1)
    b = gs._register_blocker(st.planner, "Q1", case_id="C1", desc="x", round_no=2)
    assert a is b
    assert len(st.planner.question_blockers) == 1


def test_resolve_blockers_unlocks_case_from_steering_text():
    st = _state()
    st.planner.user_questions.append({"id": "Q1", "question": "后台密码？", "status": "pending"})
    gs._register_blocker(st.planner, "Q1", case_id="C1", desc="缺口令", round_no=1)
    gs._mark_case_blocked(st.planner, case_id="C1", qid="Q1")

    n = gs._resolve_blockers(st, "【用户已回答 Q1】问题：后台密码？\n回答：admin/12345。请据此推进。")

    assert n == 1
    case = st.planner.test_plan["directions"][0]["cases"][0]
    assert case["status"] == "pending" and "blocked_by" not in case
    assert st.planner.user_questions[0]["status"] == "answered"
    assert st.planner.user_questions[0]["answer"].startswith("admin/12345")
    assert st.planner.user_answers and st.planner.user_answers[-1]["id"] == "Q1"
    assert gs._pending_blockers(st.planner) == []


def test_resolve_blockers_ignores_unrelated_steering():
    st = _state()
    gs._register_blocker(st.planner, "Q1", case_id="C1", desc="缺口令", round_no=1)
    assert gs._resolve_blockers(st, "顺便看看 /api 目录") == 0
    assert gs._pending_blockers(st.planner)  # 没回答就不解锁


def test_unblock_case_keeps_scenario_blocked_while_other_blocker_open():
    st = _state(scenarios=[{"name": "后台登录", "status": "blocked"}])
    gs._register_blocker(st.planner, "Q1", case_id="C1", scenario="后台登录", desc="a", round_no=1)
    gs._register_blocker(st.planner, "Q2", case_id="C2", scenario="后台登录", desc="b", round_no=1)

    gs._unblock_case(st.planner, case_id="C1", scenario="后台登录")

    assert st.planner.scenarios[0]["status"] == "blocked"  # Q2 还开着

    gs._resolve_blockers(st, "【用户已回答 Q2】回答：换个思路。请据此推进。")
    assert st.planner.scenarios[0]["status"] == "blocked"  # Q1 仍开着

    gs._resolve_blockers(st, "【用户已回答 Q1】回答：先跳过这条。请据此推进。")
    assert st.planner.scenarios[0]["status"] == "testing"


def test_render_blockers_view_lists_scope_and_rules():
    st = _state()
    gs._register_blocker(st.planner, "Q1", case_id="C2", scenario="后台登录",
                         desc="缺少下载主题的参数编码前提", round_no=2)
    text = gs._render_blockers_view(st.planner)
    assert "卡点隔离" in text
    assert "Q1" in text and "C2" in text
    assert "其它 pending 用例照常推进" in text
    # 没有 open 卡点时不产生噪音
    assert gs._render_blockers_view(_state().planner) == ""


def test_coverage_stop_reason_blocked_case_is_not_coverage():
    st = _state(cases=[
        {"id": "C1", "desc": "a", "status": "done"},
        {"id": "C2", "desc": "b", "status": "blocked"},
        {"id": "C3", "desc": "c", "status": "failed"},
    ])
    assert gs._coverage_stop_reason(st) == gs._STOP_BLOCKED


def test_coverage_stop_reason_without_blocked_still_coverage():
    st = _state(cases=[
        {"id": "C1", "desc": "a", "status": "done"},
        {"id": "C2", "desc": "b", "status": "done"},
        {"id": "C3", "desc": "c", "status": "failed"},
    ])
    st.planner.confirmed_vulns = [{"title": "x"}]
    assert gs._coverage_stop_reason(st) == gs._STOP_COVERAGE


def test_fallback_questions_not_blocked_by_other_pending_question():
    """B 链已经在等回答时，A 链的兜底问题仍要能提出来（旧实现直接 return 0）。"""
    st = _state(chains=[
        {"id": "ch1", "name": "弱口令进后台", "blocked_at": "需要管理员账号", "next": "登录后枚举动作"},
        {"id": "ch2", "name": "文件下载越权", "blocked_at": "需要普通用户会话", "next": "带上会话重放"},
    ])
    st.planner.user_questions.append(
        {"id": "Q1", "question": "旧问题", "chain_id": "ch1", "status": "pending"})
    st.execution_round = 3  # 轮 0/1 不弹凭据类兜底问题（由确定性 cred_spray 注入负责）

    added = gs._fallback_questions(st)

    assert added == 1
    q2 = st.planner.user_questions[-1]
    assert q2.get("chain_id") == "ch2"
    # 兜底问题也要登记卡点，只挂住它自己的链
    assert any(str(b.get("question_id") or "") == q2["id"] for b in st.planner.question_blockers)


def test_fallback_questions_does_not_repeat_same_chain():
    st = _state(chains=[{"id": "ch1", "name": "弱口令", "blocked_at": "缺口令", "next": "登录"}])
    st.execution_round = 3  # 轮 0/1 不弹凭据类兜底问题
    assert gs._fallback_questions(st) == 1
    assert gs._fallback_questions(st) == 0


def test_apply_questions_with_scope_registers_blocker():
    st = _state()
    stats = gs._apply_llm_questions(st, [{
        "question": "后台管理员密码是什么？",
        "case_id": "C1",
        "direction": "身份认证",
        "needed_for": "登录后读取主题文件",
        "reason": "登录接口需要有效口令",
        "next_step": "带 adminsid 重放 downloadtheme",
    }])
    assert stats["added"] == 1
    case = st.planner.test_plan["directions"][0]["cases"][0]
    assert case["status"] == "blocked"
    blk = st.planner.question_blockers[0]
    assert blk["case_id"] == "C1" and blk["status"] == "open"


def test_apply_questions_without_scope_does_not_block_cases():
    st = _state()
    gs._apply_llm_questions(st, [{"question": "要不要继续？", "reason": "r", "next_step": "n"}])
    assert all(c["status"] == "pending"
               for c in st.planner.test_plan["directions"][0]["cases"])
    assert st.planner.question_blockers == []


def test_match_case_for_block_prefers_longest_overlap():
    st = _state(cases=[
        {"id": "C1", "desc": "未授权读取 /admin.php?m=ui&f=downloadtheme 的主题文件", "status": "pending"},
        {"id": "C2", "desc": "登录后台", "status": "pending"},
    ])
    cid, direction = gs._match_case_for_block(st.planner, "未授权读取主题文件需要有效 theme 编码")
    assert cid == "C1"
    assert direction == "身份认证"


def test_fallback_report_lists_blocked_cases_with_owner():
    """兜底报告要单列挂起用例：读者得知道"只差一个前提"，而不是测试失败。"""
    from deepagent.agents import ReporterAgent

    st = _state(cases=[
        {"id": "C1", "desc": "后台主题下载未授权读取", "status": "blocked",
         "blocked_by": "Q1"},
        {"id": "C2", "desc": "登录页弱口令", "status": "done"},
    ])
    st.planner.user_questions.append({
        "id": "Q1", "question": "后台口令?", "status": "pending",
        "needed_for": "读取主题", "reason": "r", "next_step": "n"})
    md = ReporterAgent(llm=None).build_fallback_report(st)
    assert "挂起中的用例" in md
    assert "C1" in md and "Q1" in md
