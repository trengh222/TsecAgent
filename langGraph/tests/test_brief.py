"""小结（brief）收尾形态：什么时候出小结、小结写什么。"""
from types import SimpleNamespace

from deepagent import brief


def _planner(**kw):
    base = dict(
        stop_reason="blocked_by_user",
        user_questions=[],
        suspended=False,
        goal_artifact={},
        surface={"routes": []},
        chains=[],
        credentials=[],
        confirmed_vulns=[],
        focus={},
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _state(planner, *, round_no=3, history=None):
    return SimpleNamespace(
        planner=planner,
        executor=SimpleNamespace(execution_history=history or []),
        execution_round=round_no,
    )


def _q(qid="Q1", text="后台的账号/口令是什么？", status="pending"):
    return {"id": qid, "question": text, "status": status,
            "kind": "credential", "reason": "后台需要登录"}


# ── 该不该出小结 ────────────────────────────────────────────
def test_pending_question_means_brief():
    assert brief.should_brief(_planner(user_questions=[_q()])) is True


def test_artifact_means_full_report_even_with_pending():
    p = _planner(user_questions=[_q()], goal_artifact={"token": "NSSCTF{x}"})
    assert brief.should_brief(p) is False


def test_blocked_by_user_without_question_still_brief():
    assert brief.should_brief(_planner(user_questions=[])) is True


def test_suspended_flag_means_brief():
    p = _planner(stop_reason="rounds_exhausted", suspended=True)
    assert brief.should_brief(p) is True


def test_coverage_complete_is_full_report():
    p = _planner(stop_reason="coverage_complete")
    assert brief.should_brief(p) is False


def test_rounds_exhausted_without_question_or_artifact_is_full_report():
    """跑满轮数且没有卡点：这是"测完了"，应该出完整报告。"""
    p = _planner(stop_reason="rounds_exhausted")
    assert brief.should_brief(p) is False


# ── 小结内容 ───────────────────────────────────────────────
def test_compose_waits_and_lists_questions():
    text = brief.compose(_state(_planner(user_questions=[_q()])))
    assert "先停在这里" in text
    assert "Q1" in text
    assert "后台的账号/口令是什么" in text
    # 小结不是八节报告
    assert "## 一、" not in text and "执行摘要" not in text


def test_compose_reports_what_was_done():
    p = _planner(user_questions=[_q()], credentials=[{"user": "admin", "pass": "12345", "session": "auth"}])
    hist = [{"tool": "http_request"}, {"tool": "http_request"}, {"tool": "cred_spray"}]
    text = brief.compose(_state(p, history=hist))
    assert "做了什么" in text
    assert "http_request×2" in text
    assert "admin/12345" in text


def test_compose_artifact_line():
    p = _planner(user_questions=[], goal_artifact={"token": "NSSCTF{ok}", "round": 2})
    text = brief.compose(_state(p))
    assert "拿到目标物" in text and "NSSCTF{ok}" in text


def test_compose_blocked_chain_line():
    chains = [{"id": "chain-1", "name": "蝉知后台", "blocked_at": "后台会话",
               "steps": [{"node": "读 flag", "state": "missing"}]}]
    text = brief.compose(_state(_planner(user_questions=[], chains=chains)))
    assert "卡在" in text and "后台会话" in text
    assert "读 flag" in text


def test_compose_without_questions_or_chains_still_has_next_step():
    text = brief.compose(_state(_planner(stop_reason="blocked_partial")))
    assert text.count("\n") >= 1
    assert "下一步" in text


def test_compose_truncates_long_question_list():
    qs = [_q(f"Q{i}", "很长的前提说明" * 30) for i in range(1, 7)]
    text = brief.compose(_state(_planner(user_questions=qs)))
    assert "另外还有 2 个问题" in text
