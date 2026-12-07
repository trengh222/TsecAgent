# -*- coding: utf-8 -*-
"""LLM 场景标签：服务端校验、状态只升不降、兜底与收口停止规则（附录 C.3/C.5）。"""
from types import SimpleNamespace

from deepagent import graph
from deepagent import surface_facts as sf


def _surface():
    return sf.from_scan_seeds([
        {"kind": "inventory", "desc": "Server: nginx/1.14.2\ngenerator: chanzhi7.7\n"
                                       "可达入口: /index.php?m=user&f=login 200/9850 登录"},
    ])


def _state(scenarios=None, plan=None, goal="对站点做渗透测试"):
    planner = SimpleNamespace(
        surface=_surface(),
        threat_model={"entry_points": [{"url": "/admin.php"}]},
        scenarios=scenarios or [],
        scenario_stats={},
        test_plan=plan,
        confirmed_vulns=[],
        applicable_directions=[],
        completed_directions=[],
        stalled_directions=[],
    )
    return SimpleNamespace(planner=planner, current_goal=goal, execution_round=3)


def test_valid_entries_are_traceable_dangling_are_dropped():
    st = _state()
    stats = graph._apply_llm_scenarios(st, [{
        "name": "登录/认证",
        "status": "testing",
        "entries": ["/index.php?m=user&f=login"],
        "angles": ["默认口令", "验证码复用"],
        "confidence": "high",
    }])
    assert stats == {"llm": 1, "fallback": 0, "downgraded": 0}
    scn = st.planner.scenarios[0]
    assert scn["entries"] == ["/index.php?m=user&f=login"]
    assert scn["source"] == "llm"
    assert "默认口令" in scn["angles"]


def test_all_dangling_entries_count_as_downgraded():
    st = _state()
    stats = graph._apply_llm_scenarios(st, [{
        "name": "臆造场景", "entries": ["/nope-does-not-exist"],
    }])
    assert stats["downgraded"] == 1
    assert st.planner.scenarios[0]["entries"] == []


def test_entry_point_number_resolves_to_threat_model_url():
    st = _state()
    graph._apply_llm_scenarios(st, [{"name": "后台管理", "entries": ["EP1"]}])
    assert st.planner.scenarios[0]["entries"] == ["/admin.php"]


def test_status_never_downgrades():
    st = _state(scenarios=[{"name": "登录/认证", "status": "tested",
                            "entries": [], "angles": [], "source": "llm"}])
    graph._apply_llm_scenarios(st, [{"name": "登录/认证", "status": "observed"}])
    assert st.planner.scenarios[0]["status"] == "tested"


def test_composite_entry_text_resolves_to_route():
    st = _state()
    st.planner.surface["routes"].append({
        "method": "GET", "url": "/index.php?m=admin&f=index", "status": 200,
        "size": 198, "existence": "unknown", "source": "", "note": "",
    })
    graph._apply_llm_scenarios(st, [
        {"name": "后台管理", "entries": ["EP8 后台（/index.php?m=admin&f=index）"]},
        {"name": "登录认证",
         "entries": ["登录页（http://t:22293/index.php?m=user&f=login）"]},
    ])
    got = {s["name"]: s["entries"] for s in st.planner.scenarios}
    assert got["后台管理"] == ["/index.php?m=admin&f=index"]
    assert got["登录认证"] == ["/index.php?m=user&f=login"]


def test_empty_llm_output_falls_back_to_regex():
    st = _state(goal="对后台登录和注册接口做测试")
    stats = graph._apply_llm_scenarios(st, [])
    assert stats["fallback"] >= 1
    names = [s["name"] for s in st.planner.scenarios]
    assert any("登录" in n for n in names)
    assert all(s["source"] == "fallback" for s in st.planner.scenarios)


def test_render_view_mentions_open_and_terminal():
    view = graph._render_scenarios_view([
        {"name": "登录/认证", "status": "testing", "entries": ["/a"], "angles": []},
        {"name": "后台管理", "status": "tested", "entries": [], "angles": []},
    ])
    assert "登录/认证" in view and "未收口 1 个" in view


def test_coverage_stop_requires_all_cases_and_scenarios_closed():
    plan = {"directions": [{"cases": [{"status": "done"}, {"status": "done"},
                                      {"status": "failed"}]}]}
    closed = [{"name": "登录/认证", "status": "tested"}]
    st = _state(scenarios=closed, plan=plan)
    assert graph._coverage_stop_reason(st) == graph._STOP_COVERAGE

    st_open = _state(scenarios=[{"name": "登录/认证", "status": "observed"}], plan=plan)
    assert graph._coverage_stop_reason(st_open) == ""

    pending = {"directions": [{"cases": [{"status": "done"}, {"status": "pending"},
                                         {"status": "done"}]}]}
    st_pending = _state(scenarios=closed, plan=pending)
    assert graph._coverage_stop_reason(st_pending) == ""

    assert graph._coverage_stop_reason(_state(plan=None)) == ""
