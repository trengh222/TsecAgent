"""2026-12-08 实测三修复的回归：
① 轮数耗尽时，没有 artifact 不得记 goal_achieved；
② 登录成功后要能用新会话回放已发现端点（避免登录页把入口判死）；
③ 报表取入参按"轮次+任务描述"匹配（避免同工具多行共享第一份参数）。
"""

from types import SimpleNamespace

from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph
from deepagent.nodes.executor import _pick_replay_urls


def _graph(max_iterations: int = 10) -> DeepAgentGraph:
    g = object.__new__(DeepAgentGraph)
    g.max_iterations = max_iterations
    return g


def _state(**planner) -> DeepAgentState:
    st = DeepAgentState(current_goal="对 http://t.local 做渗透测试")
    for k, v in planner.items():
        setattr(st.planner, k, v)
    return st


# ── ① 停止原因 ────────────────────────────────────────────────────────────

def test_rounds_exhausted_without_artifact_is_not_goal_achieved():
    st = _state(total_rounds=1,
                confirmed_vulns=[{"vuln_type": "任意文件读取"}],
                goal_artifact={}, stop_reason="")
    st.execution_round = 1
    out = _graph()._should_continue(st)
    assert out == "summarize"
    assert st.planner.stop_reason != "goal_achieved"


def test_rounds_exhausted_with_artifact_is_goal_achieved():
    st = _state(total_rounds=1,
                confirmed_vulns=[{"vuln_type": "任意文件读取"}],
                goal_artifact={"token": "NSSCTF{x}", "tool": "http_request"},
                stop_reason="")
    st.execution_round = 1
    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "goal_achieved"


# ── ② 登录态回放目标选择 ──────────────────────────────────────────────────

def test_pick_replay_urls_dedupes_and_limits():
    facts = [
        {"value": {"url": "http://t.local/api/users"}},
        {"value": {"url": "http://t.local/api/users"}},      # 重复
        {"value": {"url": "/api/relative"}},                  # 非绝对 URL
        {"value": {"url": "https://t.local/api/login"}},
        {"value": {"url": "http://t.local/admin/index"}},
        {"value": {"url": "http://t.local/api/update"}},
        {"value": {"url": "http://t.local/api/list"}},
        {"value": {"url": "http://t.local/api/extra"}},
    ]
    urls = _pick_replay_urls(facts, limit=4)
    assert urls == [
        "http://t.local/api/users",
        "https://t.local/api/login",
        "http://t.local/admin/index",
        "http://t.local/api/update",
    ]


def test_pick_replay_urls_handles_objects_and_garbage():
    class F:
        value = {"url": "http://t.local/a"}

    urls = _pick_replay_urls([F(), {"value": None}, SimpleNamespace(value={"url": ""})])
    assert urls == ["http://t.local/a"]


# ── ③ 报表入参匹配（纯逻辑模拟）────────────────────────────────────────────

def test_report_args_keyed_by_desc_not_shared_by_tool():
    # 模拟 _flow_run4.py 的构建逻辑：同轮同工具两条调用，参数必须各归各。
    tasks = [
        {"tool": "http_request", "description": "下载源码包",
         "arguments": {"url": "http://t.local/www.zip"}},
        {"tool": "http_request", "description": "探测登录页",
         "arguments": {"url": "http://t.local/admin/login"}},
    ]
    args_by = {}
    for t in tasks:
        args_by[(0, str(t.get("description") or t.get("tool") or ""))] = t["arguments"]
    ends = [
        {"round": 0, "tool": "http_request", "desc": "下载源码包", "id": "0:0"},
        {"round": 0, "tool": "http_request", "desc": "探测登录页", "id": "0:1"},
    ]
    picked = []
    for ev in ends:
        key = (ev.get("round"), str(ev.get("desc") or ev.get("tool") or ""))
        if key not in args_by:
            key = (ev.get("round"), str(ev.get("tool") or ""))
        picked.append(args_by.get(key))
    assert picked == [{"url": "http://t.local/www.zip"},
                      {"url": "http://t.local/admin/login"}]
