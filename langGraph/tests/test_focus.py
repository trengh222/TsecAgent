"""focus（本轮焦点）单测。

覆盖：链挑选（前提满足优先 / 进度高优先 / 已试降权）、提示词渲染、任务闸门
（侦察放行 / 焦点放行 / 探路额度 / 超额延后）、收敛暂停信号，以及收敛函数
本身在"焦点节点尚未尝试"时不收尾。
"""
from __future__ import annotations

from types import SimpleNamespace

from deepagent.focus import (
    OFF_FOCUS_BUDGET,
    focus_brief,
    focus_gate,
    focus_of,
    focus_pending,
    focus_view,
)
from deepagent.context import PlannerContext
from deepagent.graph_support import _maybe_converge_rounds


def _chain(**kw):
    base = {
        "id": "chain-1", "name": "后台下载点 → 任意文件读取",
        "steps": [
            {"node": "/admin.php?m=user&f=login", "kind": "surface", "state": "have"},
            {"node": "管理员会话", "kind": "credential", "state": "have"},
            {"node": "/admin.php?m=ui&f=downloadtheme", "kind": "file_read", "state": "missing"},
        ],
        "blocked_at": "管理员会话", "next": "用 admin/12345 进后台，读 downloadtheme",
    }
    base.update(kw)
    return base


def _planner(**kw):
    base = {
        "chains": [_chain()],
        "credentials": [], "auth_session": "",
        "focus": {}, "focus_tried": [],
        "no_finding_streak": 5, "unproductive_streak": 0,
        "confirmed_vulns": [], "goal_artifact": {},
        "test_plan": {"directions": [
            {"direction": "A07-身份认证失败", "cases": [
                {"id": "C1", "desc": "x", "status": "pending"},
            ]},
        ]},
        "scenarios": [], "question_blockers": [],
    }
    base.update(kw)
    return SimpleNamespace(**base)


def test_focus_picks_chain_with_satisfied_blocker():
    planner = _planner(credentials=[{"user": "admin", "pass": "12345"}],
                       auth_session="auth")
    focus = focus_of(planner, 2)
    assert focus["next_node"] == "/admin.php?m=ui&f=downloadtheme"
    assert focus["next_kind"] == "file_read"
    assert focus["blocked_satisfied"] is True
    assert "downloadtheme" in focus["keywords"]
    assert focus["suggested_tools"][0] == "http_request"


def test_focus_prefers_higher_progress_and_penalises_tried():
    low = _chain(id="chain-a", steps=[
        {"node": "/a", "kind": "surface", "state": "have"},
        {"node": "/b", "kind": "file_read", "state": "missing"},
    ])
    high = _chain(id="chain-b", steps=[
        {"node": "/x", "kind": "surface", "state": "have"},
        {"node": "/y", "kind": "rce", "state": "have"},
        {"node": "/z?cmd=", "kind": "rce", "state": "missing"},
    ])
    focus = focus_of(_planner(chains=[low, high]), 1)
    assert focus["chain_id"] == "chain-b"
    # 已试过的节点降权后（0.667-0.35 < 0.5），另一条链会胜出
    focus2 = focus_of(_planner(chains=[low, high], focus_tried=["chain-b::/z?cmd="]), 1)
    assert focus2["chain_id"] == "chain-a"
    # 只剩它自己时仍然选它，并标记"已试过"，提示换编码而不是换方向
    focus3 = focus_of(_planner(chains=[high], focus_tried=["chain-b::/z?cmd="]), 1)
    assert focus3["chain_id"] == "chain-b"
    assert focus3["tried_already"] is True
    assert "换参数" in focus3["reason"]


def test_focus_empty_when_all_steps_have():
    done = _chain(steps=[{"node": "/a", "kind": "surface", "state": "have"}])
    assert focus_of(_planner(chains=[done]), 1) == {}


def test_focus_view_mentions_node_tools_and_rule():
    focus = focus_of(_planner(credentials=[{"user": "admin"}]), 2)
    text = focus_view(focus)
    assert "本轮焦点" in text
    assert "/admin.php?m=ui&f=downloadtheme" in text
    assert "http_request" in text
    assert f"{OFF_FOCUS_BUDGET} 个探路任务" in text


def test_gate_allows_recon_focus_and_limits_probing():
    focus = focus_of(_planner(auth_session="auth"), 2)
    assert focus_gate({"tool": "http_surface", "arguments": {}}, focus)["status"] == "recon"
    on = focus_gate({"tool": "http_request",
                     "arguments": {"url": "http://t/admin.php?m=ui&f=downloadtheme"}}, focus)
    assert on["status"] == "on_focus" and on["action"] == "run"
    probe = {"tool": "http_request", "arguments": {"url": "http://t/unrelated"}}
    assert focus_gate(probe, focus, off_used=0)["status"] == "probe"
    defer = focus_gate(probe, focus, off_used=OFF_FOCUS_BUDGET)
    assert defer["action"] == "defer"
    assert "焦点" in defer["reason"]
    # 没有焦点时不制造限制
    assert focus_gate(probe, {})["action"] == "run"


def test_focus_pending_drives_convergence_guard():
    focus = focus_of(_planner(auth_session="auth"), 2)
    planner = _planner(auth_session="auth", focus=focus)
    assert focus_pending(planner) is True
    assert _maybe_converge_rounds(SimpleNamespace(planner=planner, execution_round=3)) is False
    assert getattr(planner, "converged", False) is False

    planner2 = _planner(auth_session="auth", focus=focus,
                        focus_tried=[focus["next_key"]])
    assert focus_pending(planner2) is False
    assert _maybe_converge_rounds(SimpleNamespace(planner=planner2, execution_round=3)) is True
    assert planner2.converged is True


def test_focus_brief_is_compact():
    focus = focus_of(_planner(auth_session="auth"), 2)
    brief = focus_brief(focus)
    assert set(brief) == {"chain_id", "chain_name", "next_node", "next_kind",
                          "progress", "blocked_at", "blocked_satisfied",
                          "tried_already", "score", "rounds_spent",
                          "round_budget", "over_budget",
                          "stuck_rounds", "exhausted"}

def _budget_chain(cid, states, blocked="", name="链"):
    return {"id": cid, "name": name,
            "steps": [{"node": f"n{i}", "state": st} for i, st in enumerate(states)],
            "blocked_at": blocked}


def test_chain_budget_penalizes_over_budget_chain(monkeypatch):
    from deepagent import focus as f
    monkeypatch.setenv("CHAIN_ROUND_BUDGET", "2")
    p = PlannerContext(chains=[_budget_chain("c1", ["have", "unknown"], name="a"),
                               _budget_chain("c2", ["have", "unknown"], name="b")])
    p.chain_rounds = {"c1": 2}          # c1 已用满预算，c2 没用过
    focus = f.focus_of(p, 3)
    assert focus["chain_id"] == "c2"
    assert focus["rounds_spent"] == 0 and focus["round_budget"] == 2
    assert focus["over_budget"] is False


def test_chain_budget_keeps_only_chain_running(monkeypatch):
    from deepagent import focus as f
    monkeypatch.setenv("CHAIN_ROUND_BUDGET", "1")
    p = PlannerContext(chains=[_budget_chain("c1", ["have", "unknown"])])
    p.chain_rounds = {"c1": 5}
    focus = f.focus_of(p, 4)
    assert focus["chain_id"] == "c1"      # 唯一的链仍然继续，只是降权 + 提示换打法
    assert focus["over_budget"] is True
    assert "换" in focus["reason"] or "超预算" in focus["reason"]
    text = f.focus_view(focus)
    assert "链级预算" in text and "5/1" in text


def test_connected_blocks(monkeypatch):
    """API 变更自检：focus_brief 要把预算字段带上。"""
    from deepagent import focus as f
    monkeypatch.setenv("CHAIN_ROUND_BUDGET", "3")
    p = PlannerContext(chains=[_budget_chain("c1", ["have", "unknown"])])
    brief = f.focus_brief(f.focus_of(p, 1))
    assert brief["round_budget"] == 3 and brief["rounds_spent"] == 0


def test_exhausted_chain_is_marked_and_stops_blocking_convergence():
    """同一链同一卡点连续 N 轮没推进 → exhausted，focus_pending 不再压住收敛。"""
    planner = SimpleNamespace(
        chains=[{"id": "c1", "name": "chain-1", "blocked_at": "后台会话",
                 "steps": [{"node": "后台入口", "kind": "other", "status": "have"},
                           {"node": "写模板", "kind": "file_write", "status": "missing"}]}],
        focus_tried=[],
        credentials=[],
        auth_session="",
        chain_rounds={"c1": 4},
        focus_history=["c1|后台会话", "c1|后台会话"],
    )
    focus = focus_of(planner, 4)
    assert focus["exhausted"] is True
    assert focus["stuck_rounds"] == 2
    assert "换链" in focus["reason"]
    planner.focus = focus
    assert focus_pending(planner) is False


def test_exhausted_chain_yields_to_healthy_chain():
    planner = SimpleNamespace(
        chains=[
            {"id": "c1", "name": "chain-1", "blocked_at": "后台会话",
             "steps": [{"node": "后台入口", "kind": "other", "status": "have"},
                       {"node": "写模板", "kind": "file_write", "status": "missing"}]},
            {"id": "c2", "name": "chain-2", "blocked_at": "",
             "steps": [{"node": "会员越权", "kind": "idor", "status": "missing"}]},
        ],
        focus_tried=[],
        credentials=[],
        auth_session="",
        chain_rounds={"c1": 5, "c2": 0},
        focus_history=["c1|后台会话", "c1|后台会话"],
    )
    focus = focus_of(planner, 5)
    assert focus["chain_id"] == "c2"
    assert focus["exhausted"] is False


def test_exhausted_focus_does_not_block_convergence():
    """卡死链不再用 focus_pending 压住收敛：有 pending 用例时仍应判定停滞收敛。"""
    planner = _planner()
    planner.chains = [{"id": "c1", "name": "chain-1", "blocked_at": "后台会话",
                       "steps": [{"node": "后台入口", "kind": "other", "status": "have"},
                                 {"node": "写模板", "kind": "file_write", "status": "missing"}]}]
    planner.chain_rounds = {"c1": 3}
    planner.focus_history = ["c1|后台会话", "c1|后台会话"]
    planner.focus = focus_of(planner, 3)
    assert planner.focus["exhausted"] is True
    planner.test_plan = {"directions": [{"name": "d1", "cases": [
        {"id": "C1", "status": "pending", "desc": "写模板"}]}]}
    planner.scenarios = [{"name": "后台", "status": "tested"}]
    st = SimpleNamespace(planner=planner, execution_round=5,
                         no_finding_streak=4, unproductive_streak=4,
                         should_continue=True, stop_reason="")
    assert _maybe_converge_rounds(st) is True
