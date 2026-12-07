"""服务端推导卡点（``deepagent/blockers.py``）的单元测试。

覆盖：轮次门槛、身份类/参数类推导、有凭据不推导、落库为问题+blocker、去重。
"""
from types import SimpleNamespace

import pytest

from deepagent import blockers
from deepagent.context import PlannerContext


def _mk_state(round_no=2, focus=None, creds=None, session="", questions=None,
              blockers_=None, surface=None, goal="对 http://127.0.0.1:28935/ 做渗透测试"):
    planner = PlannerContext()
    planner.focus = focus or {}
    planner.credentials = list(creds or [])
    planner.auth_session = session
    planner.user_questions = list(questions or [])
    planner.question_blockers = list(blockers_ or [])
    planner.surface = surface or {}
    return SimpleNamespace(planner=planner, execution_round=round_no, current_goal=goal)


_FOCUS_SESSION = {
    "chain_id": "chain-1", "chain_name": "弱口令进后台",
    "next_node": "获取管理员会话", "next_kind": "session",
    "blocked_at": "需要管理员会话 Cookie", "next_key": "chain-1::获取管理员会话",
}
_FOCUS_FILE = {
    "chain_id": "chain-2", "chain_name": "主题下载读文件",
    "next_node": "构造主题下载参数", "next_kind": "file_read",
    "blocked_at": "", "next_key": "chain-2::构造主题下载参数",
}
_SURFACE = {"routes": [
    {"url": "http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme", "existence": "real"},
    {"url": "http://127.0.0.1:28935/index.php", "existence": "real"},
]}


def test_derive_waits_until_round_two():
    assert blockers.derive(_mk_state(round_no=0, focus=_FOCUS_SESSION).planner, 0) == []
    assert blockers.derive(_mk_state(round_no=1, focus=_FOCUS_SESSION).planner, 1) == []


def test_derive_credential_when_no_evidence():
    out = blockers.derive(_mk_state(focus=_FOCUS_SESSION).planner, 2)
    assert len(out) == 1
    assert out[0]["kind"] == "credential"
    assert out[0]["chain_id"] == "chain-1"
    assert "没有凭据" in out[0]["reason"] or "credentials 为空" in out[0]["reason"]


def test_derive_skipped_when_credentials_exist():
    st = _mk_state(focus=_FOCUS_SESSION, creds=[{"user": "admin", "pass": "12345"}])
    assert blockers.derive(st.planner, 2) == []


def test_derive_skipped_when_session_exists():
    st = _mk_state(focus=_FOCUS_SESSION, session="auth")
    assert blockers.derive(st.planner, 2) == []


def test_derive_param_needs_real_entry_with_query():
    st = _mk_state(focus=_FOCUS_FILE, surface=_SURFACE)
    out = blockers.derive(st.planner, 2)
    assert len(out) == 1 and out[0]["kind"] == "param"
    # 没有带参数的真实入口时推不出来
    st2 = _mk_state(focus=_FOCUS_FILE, surface={"routes": [{"url": "http://h/index.php", "existence": "real"}]})
    assert blockers.derive(st2.planner, 2) == []


def test_ensure_questions_creates_question_and_blocker_then_dedupes():
    st = _mk_state(focus=_FOCUS_SESSION)
    assert blockers.ensure_questions(st) == 1
    qs = st.planner.user_questions
    assert len(qs) == 1
    q = qs[0]
    assert q["id"] == "Q1" and q["kind"] == "credential" and q["source"] == "derived"
    assert q["options"], "问题必须带可点选项"
    assert "admin" in q["question"].lower() or "字典" in q["question"]
    bs = st.planner.question_blockers
    assert len(bs) == 1 and bs[0]["chain_id"] == "chain-1" and bs[0]["status"] == "open"
    # 同一个链/节点不重复推导（pending 也会挡住）
    assert blockers.ensure_questions(st) == 0
    assert len(st.planner.user_questions) == 1


def test_ensure_questions_skips_when_pending_exists():
    st = _mk_state(focus=_FOCUS_SESSION,
                   questions=[{"id": "Q9", "question": "x", "status": "pending", "kind": "generic"}])
    assert blockers.ensure_questions(st) == 0


def test_ensure_questions_respects_max_open_blockers():
    bk = [{"id": "B1", "status": "open", "chain_id": "c", "node": "n"},
          {"id": "B2", "status": "open", "chain_id": "c", "node": "n2"}]
    st = _mk_state(focus=_FOCUS_SESSION, blockers_=bk)
    assert blockers.derive(st.planner, 2) == []
