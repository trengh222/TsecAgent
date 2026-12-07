"""P0 强制层单元测试：路由语法族账本 + 新族限流 + 信息增益计分。

实网背景：只给一个 URL 时，Agent 两轮分别在 41% / 66.7% 的请求上打 404——
它认准"伪静态注入"这条假设后，会持续在 `/index.php/content/...` 这类语法
族外的路径上猜。手册注入改变不了行为，必须由服务端账本强制：

1. 同族累计 >=4 次且 0 次可达 -> 判死，进提示词禁止清单；
2. 执行前置跳过落在死族里的任务；
3. 每轮只准引入 1 个没试过的语法族（首轮 2 个）；
4. 连续 2 轮 0 信息增益 -> 强制换向。
"""

from deepagent.context import PlannerContext
from deepagent.graph import (
    _result_http_pairs,
    _route_grammar_hint,
    _task_urls,
    _update_route_stats,
    _url_grammar,
)


def _result(url: str, code: int) -> dict:
    return {
        "task": {"tool": "execute_python", "arguments": {"code": f"httpx.get('{url}')"}},
        "success": True,
        "output": {"stdout": f"{url} -> {code}"},
    }


def test_url_grammar_classification():
    assert _url_grammar("http://t/index.php?m=admin&c=index&a=login") == "query:a,c,m"
    assert _url_grammar("http://t/index.php/admin/index/login") == "pathinfo:4"
    assert _url_grammar("http://t/link/index.html") == "rewrite:2"
    assert _url_grammar("http://t/admin") == "plain"
    assert _url_grammar("http://t/") == "plain"


def test_task_urls_from_inline_code():
    task = {
        "tool": "execute_python",
        "arguments": {"code": "import httpx\nhttpx.get('http://t/a?m=x')\nhttpx.get('http://t/b')"},
    }
    assert _task_urls(task) == ["http://t/a?m=x", "http://t/b"]
    assert _task_urls({"tool": "knowledge_search", "arguments": {"query": "ssrf"}}) == []


def test_result_http_pairs_needs_url_and_code_on_same_line():
    text = "GET http://t/x 200\nnoise 404 without url\nhttp://t/y -> 500"
    assert _result_http_pairs(text) == [("http://t/x", 200), ("http://t/y", 500)]
    assert _result_http_pairs("") == []


def test_grammar_dies_after_four_all_404():
    stats, seen, dead = {}, [], []
    for _ in range(4):
        stats, dead, gain, seen_new = _update_route_stats(
            stats, [_result("http://t/index.php/content/lists", 404)], seen
        )
        seen += seen_new
    assert dead == ["pathinfo:3"]
    assert stats["pathinfo:3"] == {"tries": 4, "ok": 0}


def test_grammar_survives_if_any_200():
    stats, seen, dead = {}, [], []
    for c in (404, 404, 404, 200):
        stats, dead, _, new = _update_route_stats(
            stats, [_result("http://t/index.php/content/lists", c)], seen
        )
        seen += new
    assert dead == []
    assert stats["pathinfo:3"] == {"tries": 4, "ok": 1}


def test_gain_counts_only_first_seen_urls():
    stats, seen = {}, []
    stats, _, gain, new = _update_route_stats(
        stats, [_result("http://t/a", 200), _result("http://t/b", 404)], seen
    )
    assert gain == 2 and sorted(new) == ["http://t/a", "http://t/b"]
    seen += new
    _, _, gain2, new2 = _update_route_stats(stats, [_result("http://t/a", 200)], seen)
    assert gain2 == 0 and new2 == []


def test_stats_infer_ok_when_output_has_no_url_status_pair():
    """真实输出常只打状态码（print(r.status_code)），不能因此把可用族判死。"""
    results = [{
        "task": {"tool": "execute_python", "arguments": {"code": "httpx.get('http://t/i.php?m=link')"}},
        "success": True,
        "output": {"stdout": "200"},
    }] * 5
    stats, dead, _, _ = _update_route_stats({}, results, [])
    assert dead == []
    assert stats["query:m"] == {"tries": 5, "ok": 5}


def test_stats_infer_dead_when_output_says_404():
    results = [{
        "task": {"tool": "execute_python", "arguments": {"code": "httpx.get('http://t/i.php?m=x&c=y&a=z')"}},
        "success": True,
        "output": {"stdout": "404"},
    }] * 4
    stats, dead, _, _ = _update_route_stats({}, results, [])
    assert dead == ["query:a,c,m"]
    assert stats["query:a,c,m"]["ok"] == 0


def test_route_hint_lists_dead_and_known():
    stats = {"pathinfo:3": {"tries": 5, "ok": 0}, "query:a,c,m": {"tries": 3, "ok": 3}}
    hint = _route_grammar_hint(["pathinfo:3"], stats, ["query:a,c,m"])
    assert "禁止再试的路由语法族" in hint
    assert "pathinfo:3" in hint and "已试 5 次" in hint
    assert "query:a,c,m" in hint
    assert _route_grammar_hint([], {}, []) == ""


def test_planner_context_new_fields_default():
    p = PlannerContext()
    assert p.route_stats == {}
    assert p.dead_routes == []
    assert p.seen_urls == []
    assert p.zero_gain_streak == 0
    assert p.last_gain == 0


# ── 执行前置跳过（集成到 _executor_node 的预检阶段）──────────────────

class _FakeMeta:
    timeout = 60

    def __init__(self):
        self.calls = []

    async def execute(self, task):
        self.calls.append(task)
        return {"success": True, "output": {"stdout": "http://t/index.php?m=x 200"}}


def _bare_graph():
    from collections import deque

    from deepagent.guard import AntiAddictionGuard
    from deepagent.graph import DeepAgentGraph

    g = object.__new__(DeepAgentGraph)
    g.max_iterations = 6
    g.meta_executor = _FakeMeta()
    g.guard = AntiAddictionGuard()
    g._exec_fingerprints = deque(maxlen=40)
    return g


def _task(url: str) -> dict:
    return {
        "tool": "execute_python",
        "arguments": {"code": f"import httpx\nprint(httpx.get('{url}').status_code)"},
        "description": f"GET {url}",
    }


def test_executor_skips_dead_route_tasks_before_execution():
    import asyncio

    from deepagent.context import DeepAgentState

    g = _bare_graph()
    st = DeepAgentState(current_goal="test http://t/")
    st.planner.dead_routes = ["pathinfo:3"]
    st.planner.route_stats = {"pathinfo:3": {"tries": 5, "ok": 0}}
    st.current_tasks = [
        _task("http://t/index.php/content/lists"),
        _task("http://t/index.php?m=link"),
    ]

    out = asyncio.run(g._executor_node(st))

    assert len(g.meta_executor.calls) == 1, "死族任务不应进入执行器"
    assert len([r for r in out.current_results if r.get("skipped_dead_route")]) == 1


def test_executor_caps_new_grammars_per_round():
    import asyncio

    from deepagent.context import DeepAgentState

    g = _bare_graph()
    st = DeepAgentState(current_goal="test http://t/")
    st.planner.route_stats = {"query:a,c,m": {"tries": 2, "ok": 2}}
    st.execution_round = 1                      # 非首轮 -> 每轮 2 个新族
    st.current_tasks = [
        _task("http://t/index.php/content/lists"),          # pathinfo:3 新
        _task("http://t/link/index.html"),                  # rewrite:2 新
        _task("http://t/a/b/c/d"),                          # pathinfo:4 新（超额）
        _task("http://t/index.php?m=link&c=index&a=init"),  # 已试族
    ]

    out = asyncio.run(g._executor_node(st))

    assert len(g.meta_executor.calls) == 3, "两个新族 + 一个已知族"
    assert len([r for r in out.current_results if r.get("skipped_new_grammar")]) == 1
