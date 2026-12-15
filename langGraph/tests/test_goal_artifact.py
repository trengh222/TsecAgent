"""目标物机器实证（goal_artifact）的回归测试。

背景：2026-11-26 本地 28935 验收里，http_request 已经读到
`NSSCTF{local-param-hunt-ok}`，但 reflector 判 no_finding、confirmed_vulns 为空，
`_should_continue` 于是把收尾原因写成 blocked_by_user，报告里没有战果。
这里锁住"按工具原文确定性判定"的链路：识别 → 强制 goal_achieved → 报告写入。
"""

from deepagent.agents import ReporterAgent
from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph, _find_goal_artifact


def _graph(max_iterations: int = 6) -> DeepAgentGraph:
    g = object.__new__(DeepAgentGraph)
    g.max_iterations = max_iterations
    return g


def _state(**planner) -> DeepAgentState:
    st = DeepAgentState(current_goal="对 http://127.0.0.1:28935 做渗透测试")
    for k, v in planner.items():
        setattr(st.planner, k, v)
    return st


# ── 识别 ────────────────────────────────────────────────────────────────────

def test_find_goal_artifact_detects_nssctf_flag():
    results = [{
        "tool": "http_request",
        "success": True,
        "output": "HTTP 200 · 27B · 0.0s\nNSSCTF{local-param-hunt-ok}",
        "arguments": {"url": "http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme"},
    }]

    art = _find_goal_artifact(results, round_no=2)

    assert art["token"] == "NSSCTF{local-param-hunt-ok}"
    assert art["tool"] == "http_request"
    assert "downloadtheme" in art["url"]
    assert art["round"] == 2
    assert "local-param-hunt-ok" in art["excerpt"]


def test_find_goal_artifact_ignores_placeholder_and_json_braces():
    """goal 里的占位 NSSCTF{...}、普通 JSON 花括号都不能算目标物。"""
    results = [
        {"tool": "http_request", "success": True,
         "output": "目标要求：读到 NSSCTF{...} 或 flag{...} 才算成功"},
        {"tool": "http_request", "success": True,
         "output": '{"code": 1, "data": {"flag": 0, "msg": "ok"}}'},
        {"tool": "execute_python", "success": True, "output": "> {}\n>> []"},
    ]

    assert _find_goal_artifact(results, round_no=1) == {}


def test_find_goal_artifact_scans_nested_payloads():
    """工具原文可能套在 raw/body/data 里，必须递归找。"""
    results = [{
        "tool": "http_request",
        "success": True,
        "raw": {"resp": {"body": "<h1>flag{abc123def}</h1>"}},
    }]

    art = _find_goal_artifact(results, round_no=3)

    assert art["token"] == "flag{abc123def}"
    assert art["round"] == 3


def test_find_goal_artifact_ignores_payload_in_arguments():
    """参数里出现 flag 形态的 payload 不算"拿到"——只认工具输出。"""
    results = [{
        "tool": "http_request",
        "success": True,
        "output": "HTTP 500 · 0B",
        "arguments": {"url": "http://t.local/?x=flag{injected_in_payload}"},
        "description": "测试 flag{fake_in_desc} 是否回显",
    }]

    assert _find_goal_artifact(results, round_no=1) == {}


# ── 收尾判定 ────────────────────────────────────────────────────────────────

def _blocked_state():
    """轮数耗尽 + 还有 blocked 场景/待回答卡点：没有目标物时应报 blocked_by_user。"""
    st = _state(
        total_rounds=3,
        scenarios=[{"name": "后台下载", "status": "blocked"}],
        user_questions=[{"id": "Q1", "question": "有无管理员会话？", "status": "pending"}],
    )
    st.execution_round = 3
    return st


def test_blocked_state_without_artifact_reports_blocked_by_user():
    st = _blocked_state()

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "blocked_by_user"


def test_flag_artifact_forces_goal_achieved_stop():
    st = _blocked_state()
    st.planner.goal_artifact = {
        "token": "NSSCTF{local-param-hunt-ok}",
        "tool": "http_request",
        "url": "http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme",
        "round": 2,
        "excerpt": "HTTP 200 · 27B\nNSSCTF{local-param-hunt-ok}",
    }

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "goal_achieved"


def test_flag_artifact_stops_before_rounds_exhausted():
    """轮数没跑完也要收：实物已经在手，继续跑只会烧钱。"""
    st = _state(total_rounds=9)
    st.execution_round = 2
    st.planner.goal_artifact = {"token": "flag{early_hit}", "round": 2}

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "goal_achieved"


# ── LLM 自称 goal_achieved 但无实证：必须降级 ──────────────────────────────

def test_llm_goal_without_evidence_downgraded_to_rounds():
    """2026-11-27 gate1 实测：reflector 置 goal_achieved，但没有 goal_artifact，
    报告首句写「尚未拿到 flag」——自相矛盾。无实证时不得报"目标达成"。"""
    st = _state(total_rounds=10)
    st.execution_round = 3
    st.should_continue = False
    st.planner.confirmed_vulns = []

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "rounds_exhausted"


def test_llm_goal_without_evidence_but_pending_question_is_blocked():
    st = _state(
        total_rounds=10,
        user_questions=[{"id": "Q1", "question": "有无后台会话？", "status": "pending"}],
    )
    st.execution_round = 3
    st.should_continue = False

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "blocked_by_user"


def test_llm_goal_with_confirmed_vuln_but_no_artifact_is_not_goal_achieved():
    """有 confirmed 漏洞但没有机器目标物 → 不能报 goal_achieved（24753 实测：
    SQL/文件读取被判 confirmed，但 flag 没拿到，仍被写成"目标达成"）。"""
    st = _state(total_rounds=10)
    st.execution_round = 3
    st.should_continue = False
    st.planner.confirmed_vulns = [{"title": "后台未授权读取 theme 参数", "type": "未授权访问"}]

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason != "goal_achieved"


# ── 报告写入 ────────────────────────────────────────────────────────────────

def _artifact_state() -> DeepAgentState:
    st = _state(stop_reason="goal_achieved")
    st.execution_round = 2
    st.planner.goal_artifact = {
        "token": "NSSCTF{local-param-hunt-ok}",
        "tool": "http_request",
        "url": "http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc",
        "round": 2,
        "excerpt": "HTTP 200 · 27B · 0.0s\nNSSCTF{local-param-hunt-ok}",
    }
    return st


def test_fallback_report_includes_goal_artifact():
    md = ReporterAgent(llm=None).build_fallback_report(_artifact_state())

    assert "## 目标物" in md
    assert "NSSCTF{local-param-hunt-ok}" in md
    assert "目标已达成" in md
    assert "downloadtheme" in md


def test_report_prompt_includes_goal_artifact():
    prompt = ReporterAgent(llm=None)._build_prompt(_artifact_state())

    assert "目标物已获取" in prompt
    assert "NSSCTF{local-param-hunt-ok}" in prompt
    # 结论与利用链两节必须据此改写
    assert "结论第一句必须先写" in prompt
    assert "这条链的\"读目标物\"节点必须标 have" in prompt
