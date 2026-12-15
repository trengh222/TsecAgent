# -*- coding: utf-8 -*-
"""卡点提问（ask_user）：服务端校验、视图渲染、blocked_by_user 停止原因。"""
from types import SimpleNamespace

from deepagent import chat_server, graph
from deepagent.graph_support import _fallback_questions


def _state(pending_questions=None, answers=None, scenarios=None):
    planner = SimpleNamespace(
        scenarios=scenarios if scenarios is not None else [{"name": "登录/认证", "status": "tested"}],
        user_questions=pending_questions or [],
        user_answers=answers or [],
    )
    return SimpleNamespace(planner=planner, execution_round=2)


def test_apply_questions_assigns_ids_and_pending_status():
    st = _state()
    stats = graph._apply_llm_questions(st, [
        {"question": "后台模板编辑需要管理员凭据，是否可以提供？",
         "options": ["提供凭据", "跳过"], "chain_id": "chain-1", "needed_for": "后台会话"},
    ])
    assert stats == {"added": 1, "pending": 1, "dup": 0, "capped": 0, "suppressed": 0}
    q = st.planner.user_questions[0]
    assert q["id"] == "Q1"
    assert q["status"] == "pending"
    assert q["round"] == 3
    assert q["options"] == ["提供凭据", "跳过"]


def test_apply_questions_caps_per_round_and_total():
    st = _state()
    st.planner.user_questions = []
    stats = graph._apply_llm_questions(st, [
        {"question": f"问题 {i}：是否提供该前提？"} for i in range(5)
    ])
    assert stats["added"] == graph._QUESTION_MAX_PER_ROUND
    assert stats["capped"] == 1

    st.planner.user_questions = [
        {"id": f"Q{i}", "question": f"既有问题 {i}", "status": "pending"}
        for i in range(graph._QUESTION_MAX_TOTAL - graph._QUESTION_MAX_PER_ROUND)
    ]
    stats2 = graph._apply_llm_questions(st, [
        {"question": "问题 A：是否提供该前提？"},
        {"question": "问题 B：是否提供该前提？"},
    ])
    assert stats2["added"] == 2
    assert len([q for q in st.planner.user_questions if q["status"] == "pending"]) == graph._QUESTION_MAX_TOTAL - 1


def test_apply_questions_dedupes_and_skips_answered():
    st = _state(
        pending_questions=[{"id": "Q1", "question": "是否可以提供管理员凭据？", "status": "pending"}],
        answers=[{"id": "Q2", "question": "是否可以提供白名单？", "answer": "已加白"}],
    )
    stats = graph._apply_llm_questions(st, [
        {"question": "是否可以提供管理员凭据？"},      # 与待回答问题重复
        {"question": "是否可以提供白名单？"},          # 已回答过
        {"question": "短"},                            # 太短
        {"question": "能否提供一台外部 OOB 主机用于验证？"},
    ])
    assert stats["added"] == 1
    assert stats["dup"] == 2
    assert st.planner.user_questions[-1]["question"].startswith("能否提供一台")


def test_render_questions_view_marks_pending_and_answered():
    planner = SimpleNamespace(
        user_questions=[
            {"id": "Q1", "question": "是否提供管理员凭据？", "status": "pending",
             "options": ["提供", "跳过"], "needed_for": "后台会话"},
            {"id": "Q2", "question": "是否可加白名单？", "status": "answered", "answer": "已加"},
        ],
        user_answers=[{"id": "Q2", "question": "是否可加白名单？", "answer": "已加"}],
    )
    view = graph._render_questions_view(planner)
    assert "卡点提问" in view
    assert "◇ 待回答 Q1" in view
    assert "✔ 已回答 Q2" in view
    assert "已加" in view


def test_coverage_stop_blocked_when_scenario_blocked_or_question_pending():
    plan = {"directions": [{"cases": [{"status": "done"}, {"status": "done"},
                                      {"status": "failed"}]}]}
    blocked = [{"name": "登录/认证", "status": "blocked"}]
    st = _state(scenarios=blocked)
    st.planner.test_plan = plan
    assert graph._coverage_stop_reason(st) == graph._STOP_BLOCKED

    st2 = _state(scenarios=[{"name": "登录/认证", "status": "tested"}],
                 pending_questions=[{"id": "Q1", "question": "是否提供凭据？", "status": "pending"}])
    st2.planner.test_plan = plan
    assert graph._coverage_stop_reason(st2) == graph._STOP_BLOCKED

    st3 = _state(scenarios=[{"name": "登录/认证", "status": "tested"}])
    st3.planner.test_plan = plan
    assert graph._coverage_stop_reason(st3) == graph._STOP_COVERAGE


def test_fallback_questions_from_chain_blocked_at():
    st = _state()
    st.planner.chains = [{
        "id": "chanzhi-rce", "name": "后台模板编辑 → RCE",
        "blocked_at": "管理员会话", "next": "注册普通账号后测会员中心越权",
    }]
    assert graph._fallback_questions(st) == 1
    q = st.planner.user_questions[0]
    assert q["source"] == "fallback"
    assert q["chain_id"] == "chanzhi-rce"
    # 2026-11-29：兜底问题改成按类型的具体模板（凭据类问清账号/口令/Cookie/字典继续）
    assert q["kind"] == "credential"
    assert "账号" in q["question"] or "Cookie" in q["question"]
    assert any("账号" in o or "Cookie" in o for o in q["options"])
    # 兜底问题也必须自带理由与下一步：空着会让问题卡片/报告只剩一个问号
    assert q["reason"] and "后台" in q["reason"]
    assert q["next_step"] and "注册普通账号" in q["next_step"]
    # 已有待回答问题 → 不再重复生成
    assert graph._fallback_questions(st) == 0


def test_apply_questions_fills_missing_reason_and_next_step():
    st = _state()
    graph._apply_llm_questions(st, [
        {"question": "后台模板编辑需要管理员凭据，是否可以提供？",
         "needed_for": "后台会话"},
    ])
    q = st.planner.user_questions[0]
    assert "后台会话" in q["reason"]
    assert "后台会话" in q["next_step"]
    # 模型给了就原样保留，不被默认值覆盖
    st2 = _state()
    graph._apply_llm_questions(st2, [
        {"question": "能否提供外部 OOB 主机用于验证 SSRF？",
         "needed_for": "OOB 域名",
         "reason": "站内无回显，必须外带确认", "next_step": "换 OOB 域名重放该参数"},
    ])
    q2 = st2.planner.user_questions[0]
    assert q2["reason"] == "站内无回显，必须外带确认"
    assert q2["next_step"] == "换 OOB 域名重放该参数"


def test_fallback_report_lists_pending_questions():
    from deepagent.agents import ReporterAgent

    planner = SimpleNamespace(
        stop_reason="blocked_by_user",
        surface={}, scenarios=[], chains=[], confirmed_vulns=[],
        user_questions=[{"id": "Q1", "status": "pending",
                         "question": "是否提供管理员凭据？",
                         "needed_for": "后台会话",
                         "reason": "模板保存接口要求已登录管理员会话",
                         "next_step": "带会话抓包测模板保存写入"}],
        completed_directions=[], stalled_directions=[],
    )
    state = SimpleNamespace(
        current_goal="http://t:22293/", execution_round=4, planner=planner,
        executor=SimpleNamespace(execution_history=[], last_result=None),
        reflector=SimpleNamespace(reflection_log=[], persistent_insights=[]),
    )
    md = ReporterAgent(llm=None).build_fallback_report(state)
    assert "卡在用户前提" in md
    assert "需要你回答的卡点问题" in md
    assert "Q1: 是否提供管理员凭据？" in md
    # 只写问题原文不够：必须给出为什么卡、答完能干什么
    assert "原因: 模板保存接口要求已登录管理员会话" in md
    assert "回答后: 带会话抓包测模板保存写入" in md


def test_build_resume_goal_carries_blocker_context(monkeypatch):
    sid = "sess-resume"
    monkeypatch.setitem(chat_server._SESSION_GOALS, sid,
                        "http://t:22293/ 拿到后台模板编辑 RCE")
    monkeypatch.setitem(chat_server._SESSION_STOP, sid, "blocked_by_user")
    goal = chat_server._build_resume_goal(
        sid, "Q1", "管理员 admin/12345，后台已登录",
        {"id": "Q1", "question": "能否提供管理员会话？",
         "reason": "链 后台模板编辑→RCE 卡在管理员会话",
         "needed_for": "管理员 Cookie",
         "next_step": "带 Cookie 测模板保存接口"},
        "能否提供管理员会话？")
    assert "原始目标" in goal and "模板编辑 RCE" in goal
    assert "卡在用户前提" in goal
    assert "admin/12345" in goal
    assert "原因: " in goal and "管理员会话" in goal
    assert "拿到回答后应执行" in goal and "模板保存接口" in goal
    assert "不要再问同一问题" in goal


def test_build_resume_goal_without_context_returns_empty(monkeypatch):
    # 没有原目标、也没有问题原文（例如进程重启后收到陈旧回答）时不伪造续跑
    sid = "sess-noctx"
    monkeypatch.setitem(chat_server._SESSION_GOALS, sid, "")
    assert chat_server._build_resume_goal(sid, "Q9", "随便答", {}, "") == ""


def test_chat_server_question_helpers_accept_dict_and_model():
    dict_planner = {"user_questions": [{"id": "Q1", "status": "pending"},
                                       {"id": "Q2", "status": "answered"}],
                    "stop_reason": "blocked_by_user"}
    assert chat_server._pending_questions_of(dict_planner) == [dict_planner["user_questions"][0]]
    assert chat_server._stop_reason_of(dict_planner) == "blocked_by_user"

    model_planner = SimpleNamespace(user_questions=[{"id": "Q3", "status": "pending"}],
                                    stop_reason="coverage_complete")
    assert chat_server._pending_questions_of(model_planner) == model_planner.user_questions
    assert chat_server._stop_reason_of(model_planner) == "coverage_complete"
    assert chat_server._pending_questions_of(None) == []
    assert chat_server._stop_reason_of(None) == ""


def test_fallback_question_uses_param_template():
    st = _state()
    st.planner.chains = [{
        "id": "chanzhi-edit", "name": "后台模板编辑",
        "blocked_at": "模板编辑接口的参数名 file/header", "next": "带 file=header 重放",
    }]
    assert graph._fallback_questions(st) == 1
    q = st.planner.user_questions[0]
    assert q["kind"] == "param"
    assert "参数名" in q["question"]
    assert any("完整请求" in o for o in q["options"])
    assert "盲试" in q["reason"]
    assert "file=header" in q["question"] or "完整请求" in q["question"]


def test_fallback_question_uses_scope_template():
    st = _state()
    st.planner.chains = [{
        "id": "c1", "name": "授权确认", "blocked_at": "目标不在授权范围", "next": "确认后继续",
    }]
    assert graph._fallback_questions(st) == 1
    q = st.planner.user_questions[0]
    assert q["kind"] == "scope"
    assert "授权" in q["question"]
    assert any("继续" in o for o in q["options"])


def test_fallback_skips_credential_question_early_rounds():
    """轮 0/1 由确定性 cred_spray 注入负责，不该先弹"还差账号"给用户。"""
    st = _state()
    st.execution_round = 0
    st.planner.chains = [{"id": "c1", "name": "后台", "blocked_at": "管理员会话", "next": "进后台"}]
    assert graph._fallback_questions(st) == 0
    assert st.planner.user_questions == []


def test_fallback_auto_closes_credential_question_when_creds_found():
    st = _state()
    st.execution_round = 5
    st.planner.credentials = [{"user": "admin", "pass": "12345", "session": "auth",
                               "url": "http://t/admin.php?m=user&f=login"}]
    st.planner.user_questions = [{"id": "Q1", "kind": "credential", "status": "pending",
                                  "chain_id": "c1", "question": "还差账号"}]
    st.planner.chains = [{"id": "c1", "name": "后台", "blocked_at": "管理员会话", "next": "进后台"}]
    graph._fallback_questions(st)
    assert st.planner.user_questions[0]["status"] == "answered"
    assert "admin/12345" in st.planner.user_questions[0]["answer"]


# ── 「命中后不问」（2026-11-29 用户要求）────────────────────────────────────

def test_credential_question_dropped_but_noncred_kept_after_hit():
    """凭据已在手：只丢「凭据类」提问，非凭据卡点（参数/入口）仍要问得出来。

    2026-12-09 26231 实测：旧逻辑命中凭据后丢弃所有提问，链卡在
    「模板写 webshell」时用户永远收不到求助。
    """
    st = _state()
    st.planner.credentials = [{"user": "admin", "pass": "12345"}]
    stats = graph._apply_llm_questions(st, [
        {"question": "后台模板编辑需要管理员账号口令，能否提供？", "needed_for": "后台会话"},
        {"question": "模板编辑接口的参数名是否为 file/header？"},
    ])
    assert stats["suppressed"] == 1 and stats["added"] == 1
    assert len(st.planner.user_questions) == 1
    assert "file" in st.planner.user_questions[0]["question"]


def test_questions_deferred_while_cred_spray_queued():
    """本轮已排入确定性弱口令任务：先别问账号，等这一轮结果说话。"""
    st = _state()
    st.current_tasks = [{"tool": "cred_spray", "description": "弱口令爆破"}]
    stats = graph._apply_llm_questions(st, [{"question": "请提供管理员密码以便继续"}])
    assert stats == {"added": 0, "pending": 0, "dup": 0, "capped": 0, "suppressed": 1}
    assert st.planner.user_questions == []


def test_autoclose_closes_credential_questions_only():
    """凭据命中只收口凭据类问题；参数/入口类卡点仍保持 pending（仍有效）。"""
    st = _state(pending_questions=[
        {"id": "Q1", "kind": "credential", "status": "pending", "question": "还差管理员账号"},
        {"id": "Q2", "kind": "param", "status": "pending", "question": "参数名是 file 吗"},
    ])
    st.planner.credentials = [{"user": "admin", "pass": "12345", "session": "auth",
                               "url": "http://t/admin.php?m=user&f=login"}]
    assert graph._autoclose_credential_questions(st) == 1
    assert [q["status"] for q in st.planner.user_questions] == ["answered", "pending"]
    assert "admin/12345" in (st.planner.user_questions[0].get("answer") or "")


def test_credential_ask_detection_not_overbroad():
    """「后台模板缺参数名」不是凭据类问题——命中后不能把它一起吞掉。"""
    assert graph._is_credential_ask("后台模板编辑接口缺参数名 file/header") is False
    assert graph._is_credential_ask("请提供管理员账号和密码") is True
    assert graph._is_credential_ask("能否给一个已登录的 Cookie") is True


def test_fallback_creates_budget_question_after_truncated_spray():
    """弱口令撞预算后，服务端要问用户要凭据（且只问一次），不能下一轮再自动烧一遍。"""
    st = _state()
    st.execution_round = 2
    st.planner.cred_budget_hit = True
    assert _fallback_questions(st) == 1
    qs = [q for q in st.planner.user_questions if q.get("source") == "budget"]
    assert len(qs) == 1
    assert qs[0]["kind"] == "credential"
    assert "口令" in qs[0]["question"] or "账号" in qs[0]["question"]
    assert qs[0]["reason"] and qs[0]["next_step"]
    # 第二次不再重复问
    assert _fallback_questions(st) == 0
