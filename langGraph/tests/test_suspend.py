"""卡点未答时"挂起而不是结束会话"的回归测试。

对应 2026-12-01 用户反馈：向用户提问后还没回答，会话就结束了
（`sess_rbbj7c22`：questions_sent Q1/Q2 → stop=blocked_by_user → task_done）。
期望：链保持 ⏸ 挂起，现场落盘，回答后从该链卡点继续。
"""

import json

from deepagent import chain as chain_mod
from deepagent import suspend
from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph


def _graph(max_iterations: int = 5) -> DeepAgentGraph:
    g = object.__new__(DeepAgentGraph)
    g.max_iterations = max_iterations
    return g


def _state(**planner) -> DeepAgentState:
    st = DeepAgentState(current_goal="对 http://t.local 做渗透测试")
    for k, v in planner.items():
        setattr(st.planner, k, v)
    return st


def _chain(name="chain-1", blocked_at="后台会话", steps=None):
    return {
        "id": "c1",
        "name": name,
        "blocked_at": blocked_at,
        "next": "带会话读后台主题下载接口",
        "steps": steps or [
            {"node": "弱口令命中", "state": "have", "evidence": "admin/12345 → 301"},
            {"node": "读目标文件", "state": "missing", "evidence": ""},
        ],
    }


# ── 落盘模块 ────────────────────────────────────────────────────────────────

def test_suspend_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("SESSIONS_DIR", str(tmp_path))
    assert suspend.save("s1", {"goal": "g", "questions": [{"id": "Q1"}]}) is True
    rec = suspend.load("s1")
    assert rec and rec["goal"] == "g" and rec["questions"][0]["id"] == "Q1"
    suspend.drop("s1")
    assert suspend.load("s1") is None


def test_suspend_requires_questions(tmp_path, monkeypatch):
    monkeypatch.setenv("SESSIONS_DIR", str(tmp_path))
    assert suspend.save("s2", {"goal": "g", "questions": []}) is False
    assert suspend.load("s2") is None


def test_suspend_overwrites_same_session(tmp_path, monkeypatch):
    monkeypatch.setenv("SESSIONS_DIR", str(tmp_path))
    suspend.save("s3", {"goal": "old", "questions": [{"id": "Q1"}]})
    suspend.save("s3", {"goal": "new", "questions": [{"id": "Q2"}]})
    rec = suspend.load("s3")
    assert rec["goal"] == "new" and rec["questions"][0]["id"] == "Q2"


def test_suspend_file_is_valid_json(tmp_path, monkeypatch):
    monkeypatch.setenv("SESSIONS_DIR", str(tmp_path))
    suspend.save("s4", {"goal": "g", "questions": [{"id": "Q1"}]})
    raw = (tmp_path / "suspend.json").read_text(encoding="utf-8")
    assert json.loads(raw)["s4"]["questions"][0]["id"] == "Q1"


# ── 链标记与渲染 ────────────────────────────────────────────────────────────

def test_mark_suspended_only_touches_blocked_chains():
    ready = {"id": "c2", "name": "chain-2", "blocked_at": "",
             "steps": [{"node": "a", "state": "have"}]}
    chains = [_chain(), ready]
    assert chain_mod.mark_suspended(chains, ["Q1", "Q2"]) == 1
    assert chains[0]["suspended"] is True
    assert chains[0]["suspended_qids"] == ["Q1", "Q2"]
    assert "suspended" not in ready


def test_render_md_marks_suspended_chain_as_waiting():
    chains = [_chain()]
    chain_mod.mark_suspended(chains, ["Q1"])
    text = chain_mod.render_md(chains)
    assert "挂起" in text and "Q1" in text
    assert "受阻" not in text


# ── 停止分支 ────────────────────────────────────────────────────────────────

def test_rounds_exhausted_with_pending_question_suspends_chain():
    st = _state(user_questions=[{"id": "Q1", "status": "pending", "question": "凭据?"}],
                chains=[_chain()])
    st.execution_round = 2
    st.planner.total_rounds = 2

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "blocked_by_user"
    assert st.planner.suspended is True
    assert st.planner.chains[0]["suspended"] is True


def test_rounds_exhausted_without_question_does_not_suspend():
    st = _state(scenarios=[{"id": "S1", "name": "文件读取", "status": "blocked"}],
                chains=[_chain()])
    st.execution_round = 2
    st.planner.total_rounds = 2

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "rounds_exhausted"
    assert st.planner.suspended is False
    assert "suspended" not in st.planner.chains[0]


def test_no_evidence_goal_downgrade_with_question_suspends():
    """模型自称"不继续"但其实是卡在提问上 → 同样挂起，不写成失败收尾。"""
    st = _state(user_questions=[{"id": "Q1", "status": "pending", "question": "凭据?"}],
                chains=[_chain()])
    st.execution_round = 2
    st.planner.total_rounds = 9
    st.should_continue = False

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "blocked_by_user"
    assert st.planner.suspended is True


# ── 报告文案 ────────────────────────────────────────────────────────────────

def test_fallback_report_says_suspended_not_finished():
    from deepagent.agents import ReporterAgent
    from types import SimpleNamespace

    st = _state(user_questions=[{"id": "Q1", "status": "pending",
                                 "question": "后台凭据?", "reason": "需要登录",
                                 "next_step": "登录后读 flag"}],
                chains=[_chain()],
                suspended=True,
                stop_reason="blocked_by_user",
                test_plan={"directions": [{"direction": "A07", "cases": [
                    {"id": "C1", "desc": "后台读 flag", "status": "blocked",
                     "blocked_by": "Q1"}]}]})
    st.executor = SimpleNamespace(execution_history=[], last_result={})
    st.reflector = SimpleNamespace(reflection_log=[], persistent_insights=[])

    text = ReporterAgent(llm=None).build_fallback_report(st)
    assert "等待用户回答" in text
    assert "挂起等待你的回答" in text
    assert "不需要重新跑一遍" in text
