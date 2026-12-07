"""硬 gate 与结构化记录的单元测试。"""
from types import SimpleNamespace

from deepagent import chain as chain_lib
from deepagent import graph_support as gs
from deepagent import report_records as rr
from deepagent.context import PlannerContext


def _planner(**kw):
    p = PlannerContext()
    for k, v in kw.items():
        setattr(p, k, v)
    return SimpleNamespace(planner=p)


# ── 无测绘事实不规划 ──────────────────────────────────────────────────

def test_has_surface_facts_false_when_empty():
    assert gs._has_surface_facts(PlannerContext()) is False


def test_has_surface_facts_true_with_routes_or_seeds():
    assert gs._has_surface_facts(PlannerContext(surface={"routes": [{"url": "/a"}]})) is True
    assert gs._has_surface_facts(PlannerContext(surface_inventory="入口: /")) is True
    assert gs._has_surface_facts(PlannerContext(scan_seeds=[{"url": "/x"}])) is True


def test_force_recon_keeps_only_recon_tools():
    tasks = [
        {"tool": "http_surface", "arguments": {"url": "http://t/"}},
        {"tool": "http_fuzz", "arguments": {"url": "http://t/a"}},
        {"tool": "execute_python", "arguments": {}},
        {"tool": "enumerate_actions", "arguments": {"url": "http://t/"}},
    ]
    kept, dropped = gs._force_recon_tasks(tasks, "http://t/")
    assert [t["tool"] for t in kept] == ["http_surface", "enumerate_actions"]
    assert dropped == 2


def test_force_recon_falls_back_to_surface_when_nothing_kept():
    kept, dropped = gs._force_recon_tasks(
        [{"tool": "http_fuzz", "arguments": {}}], "http://t/")
    assert [t["tool"] for t in kept] == ["http_surface"]
    assert kept[0]["arguments"]["url"] == "http://t/"
    assert dropped == 1


# ── 链未走完不开新链 ──────────────────────────────────────────────────

def _surface():
    return {"target": "http://t/", "routes": [{"url": "http://t/a.php", "existence": "real"}],
            "forms": [], "soft404": {}}


def test_apply_updates_defers_new_chain_when_active_incomplete():
    active = {"id": "c1", "name": "后台链",
              "steps": [{"node": "登录页", "state": "have", "evidence": "/login 200"},
                        {"node": "后台", "state": "unknown"}],
              "blocked_at": "", "next": ""}
    new = {"id": "c2", "name": "另一条链",
           "steps": [{"node": "文件读取", "state": "unknown"}]}
    res = chain_lib.apply_updates([active], [new], _surface(), [], [])
    assert res["deferred"] == 1
    assert res["accepted"] == 0
    assert [c["id"] for c in res["chains"]] == ["c1"]


def test_apply_updates_allows_new_chain_when_active_blocked_or_absent():
    blocked = {"id": "c1", "name": "后台链",
               "steps": [{"node": "登录页", "state": "have"}],
               "blocked_at": "后台会话"}
    new = {"id": "c2", "name": "另一条链", "steps": [{"node": "文件读取", "state": "unknown"}]}
    assert chain_lib.apply_updates([blocked], [new], _surface(), [], [])["accepted"] == 1
    assert chain_lib.apply_updates([], [new], _surface(), [], [])["accepted"] == 1


def test_apply_updates_defer_can_be_disabled():
    active = {"id": "c1", "name": "a", "steps": [{"node": "x", "state": "have"},
                                                 {"node": "y", "state": "unknown"}]}
    new = {"id": "c2", "name": "b", "steps": [{"node": "z", "state": "unknown"}]}
    res = chain_lib.apply_updates([active], [new], _surface(), [], [],
                                  defer_new_when_active=False)
    assert res["accepted"] == 1


# ── 报告结构化记录 ────────────────────────────────────────────────────

def test_collect_counts_tools_and_chains():
    history = [
        {"task": {"tool": "http_request"}, "success": True},
        {"task": {"tool": "http_request"}, "success": False},
        {"task": {"tool": "cred_spray"}, "success": True},
    ]
    st = SimpleNamespace(
        current_goal="对 http://t/ 测试",
        execution_round=3,
        planner=PlannerContext(
            stop_reason="goal_achieved",
            surface={"routes": [{"url": "/a", "existence": "real"},
                                {"url": "/b", "existence": "soft"}],
                     "forms": [], "soft404": {"filtered": 2}},
            chains=[{"id": "c1", "steps": [{"node": "x", "state": "have"},
                                           {"node": "y", "state": "missing"}],
                     "blocked_at": "y"}],
            credentials=[{"user": "admin", "pass": "12345", "session": "auth"}],
            auth_session="auth",
            goal_artifact={"token": "NSSCTF{x}"},
            user_questions=[{"id": "Q1", "status": "answered", "source": "derived"}],
            confirmed_vulns=[{"vuln_type": "任意文件读取"}],
        ),
        executor=SimpleNamespace(execution_history=history),
        reflector=SimpleNamespace(reflection_log=[], persistent_insights=[]),
    )
    rec = rr.collect(st)
    assert rec["rounds"] == 3
    assert rec["artifact"] == "NSSCTF{x}"
    assert rec["tools"]["total"] == 3 and rec["tools"]["failed_total"] == 1
    assert rec["surface"]["soft_filtered"] == 2
    assert rec["chains"]["have"] == 1 and rec["chains"]["blocked"] == 1
    assert rec["questions"]["answered"] == 1 and rec["questions"]["derived"] == 1

    text = rr.render_text(rec)
    assert "运行记录" in text and "http_request×2" in text
    assert "admin/12345" in text and "NSSCTF{x}" in text

    md = "\n".join(rr.render_md(rec))
    assert "## 运行记录" in md and "工具分布" in md


def test_fallback_report_contains_records_section():
    from deepagent.agents import ReporterAgent

    st = SimpleNamespace(
        current_goal="对 http://t/ 测试",
        execution_round=2,
        planner=PlannerContext(stop_reason="rounds_exhausted",
                               surface={"routes": [], "forms": [], "soft404": {}}),
        executor=SimpleNamespace(execution_history=[], last_result={}),
        reflector=SimpleNamespace(reflection_log=[], persistent_insights=[]),
    )
    report = ReporterAgent(llm=None).build_fallback_report(st)
    assert "## 运行记录（机器统计）" in report
    assert "工具调用 0 次" in report
