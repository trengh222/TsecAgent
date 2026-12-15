"""编排层流程自洽的回归测试（L3-1 强制换向 / L2-2 收尾门槛 / L1-1 轮次记录）。"""

import asyncio
import json
from collections import deque

from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph
from deepagent.guard import AntiAddictionGuard


def _graph(max_iterations: int = 6) -> DeepAgentGraph:
    """绕过 __init__（要 LLM/工具），只测纯编排逻辑。"""
    g = object.__new__(DeepAgentGraph)
    g.max_iterations = max_iterations
    return g


def _state(**planner) -> DeepAgentState:
    st = DeepAgentState(current_goal="对 http://t.local 做渗透测试")
    for k, v in planner.items():
        setattr(st.planner, k, v)
    return st


# ── L3-1 强制换向 ────────────────────────────────────────────────────────────

def test_force_pivot_overrides_repeated_focus():
    """Planner 无视 pivot 指令仍选同一方向时，编排层必须真换向。"""
    st = _state(
        applicable_directions=["A01-访问控制", "A03-SQL注入", "A05-安全配置错误"],
        current_vuln_focus="A01-访问控制",
        force_pivot=True,
    )
    g = _graph()
    new = g._apply_focus_decision(st, {"vuln_focus": "A01-访问控制"})

    assert new == "A03-SQL注入"
    assert st.planner.current_vuln_focus == "A03-SQL注入"
    assert "A01-访问控制" in st.planner.stalled_directions
    assert st.planner.force_pivot is False
    assert any("强制换向" in n for n in st.planner.chain_notes)


def test_force_pivot_skips_completed_and_stalled():
    st = _state(
        applicable_directions=["A01-访问控制", "A03-SQL注入", "A05-安全配置错误"],
        current_vuln_focus="A01-访问控制",
        force_pivot=True,
        completed_directions=["A03-SQL注入"],
        stalled_directions=["A05-安全配置错误"],
    )
    g = _graph()
    new = g._apply_focus_decision(st, {"vuln_focus": "A01-访问控制"})

    # 三个方向里 A03 已完成、A05 已停滞 → 重开停滞列表后换到 A05，旧方向的停滞记录重新累积
    assert new == "A05-安全配置错误"
    assert st.planner.stalled_directions == ["A01-访问控制"]


def test_planner_driven_pivot_marks_old_focus_stalled():
    st = _state(current_vuln_focus="A01-访问控制", force_pivot=True,
                applicable_directions=["A01-访问控制", "A03-SQL注入"])
    g = _graph()
    new = g._apply_focus_decision(st, {"vuln_focus": "A03-SQL注入"})

    assert new == "A03-SQL注入"
    assert "A01-访问控制" in st.planner.stalled_directions
    assert not any("强制换向" in n for n in st.planner.chain_notes)


def test_no_pivot_keeps_focus_and_clears_flag():
    st = _state(current_vuln_focus="A03-SQL注入", force_pivot=False,
                tried_payloads=["' OR 1=1--"])
    g = _graph()
    new = g._apply_focus_decision(st, {"vuln_focus": "A03-SQL注入"})

    assert new == "A03-SQL注入"
    assert st.planner.current_vuln_focus == "A03-SQL注入"
    assert st.planner.tried_payloads == ["' OR 1=1--"]


# ── L2-2 提前收尾门槛 ───────────────────────────────────────────────────────

def _done_plan(*dirs):
    return {
        "objective": "test",
        "directions": [
            {"direction": d, "cases": [
                {"id": f"{d}-1", "desc": "x", "status": "done"},
                {"id": f"{d}-2", "desc": "y", "status": "failed"},
                {"id": f"{d}-3", "desc": "z", "status": "done"},
            ]}
            for d in dirs
        ],
    }


def test_plan_done_without_findings_keeps_planning():
    """用例全标终态但没有战果 → 不能收场（旧实现在此直接 summarize）。"""
    st = _state(test_plan=_done_plan("A01-访问控制"))
    st.execution_round = 1
    st.planner.total_rounds = 6

    assert _graph()._should_continue(st) == "continue"


def test_plan_done_with_confirmed_findings_summarizes():
    st = _state(test_plan=_done_plan("A01-访问控制"),
                confirmed_vulns=[{"vuln_type": "A01-访问控制"}])
    st.execution_round = 2
    st.planner.total_rounds = 6

    assert _graph()._should_continue(st) == "summarize"


def test_plan_done_with_coverage_summarizes_after_three_rounds():
    st = _state(test_plan=_done_plan("A01-访问控制", "A03-SQL注入"),
                applicable_directions=["A01-访问控制", "A03-SQL注入"],
                completed_directions=["A01-访问控制"],
                stalled_directions=["A03-SQL注入"])
    st.execution_round = 3
    st.planner.total_rounds = 6

    assert _graph()._should_continue(st) == "summarize"


def test_rounds_exhausted_still_summarizes():
    st = _state(test_plan=_done_plan("A01-访问控制"))
    st.execution_round = 4
    st.planner.total_rounds = 4

    assert _graph()._should_continue(st) == "summarize"


# ── L2-2 目标达成范围 ───────────────────────────────────────────────────────

def test_goal_scope_requires_all_applicable_covered():
    st = _state(applicable_directions=["A01-访问控制", "A03-SQL注入"],
                completed_directions=["A01-访问控制"])
    assert _graph()._goal_achieved_safe(st) is False

    st.planner.stalled_directions = ["A03-SQL注入"]
    st.planner.goal_artifact = {"token": "FLAG{x}"}
    assert _graph()._goal_achieved_safe(st) is True


def test_goal_scope_falls_back_to_declared_test_plan():
    """未预筛时以测试文档声明方向为范围，而不是要求覆盖全部 17 个。"""
    st = _state(test_plan=_done_plan("A01-访问控制"),
                completed_directions=["A01-访问控制"])
    st.planner.goal_artifact = {"token": "FLAG{x}"}
    assert _graph()._goal_achieved_safe(st) is True


def test_goal_scope_empty_scope_is_not_achieved():
    assert _graph()._goal_achieved_safe(_state()) is False


# ── L1-1 轮次记录 ───────────────────────────────────────────────────────────

def test_test_plan_synthesized_when_model_omits_it():
    """模型整段省略 test_plan 时，用本轮任务补一份最小文档。

    没有文档：前端「测试文档/任务清单」卡片整轮空白，`_should_continue`
    的"用例全终态"分支也永远走不到。
    """
    st = _state(current_vuln_focus="A03-SQL注入")
    st.current_tasks = [
        {"tool": "execute_python", "description": "布尔盲注探测 /search?q=1"},
        {"tool": "execute_python", "description": "时间盲注探测 SLEEP(3)"},
    ]
    _graph()._synthesize_test_plan(st)

    tp = st.planner.test_plan
    assert tp["synthesized"] is True
    assert tp["directions"][0]["direction"] == "A03-SQL注入"
    assert [c["id"] for c in tp["directions"][0]["cases"]] == ["A03-1", "A03-2"]
    assert all(c["status"] == "pending" for c in tp["directions"][0]["cases"])


def test_test_plan_synthesis_keeps_real_plan_and_skips_empty_tasks():
    """已有真实文档时不能覆盖；没有任务时不生成空文档。"""
    st = _state()
    st.planner.test_plan = {"directions": [{"direction": "A01-访问控制", "cases": []}]}
    _graph()._synthesize_test_plan(st)
    assert st.planner.test_plan == {"directions": [{"direction": "A01-访问控制", "cases": []}]}

    st2 = _state()
    st2.current_tasks = []
    _graph()._synthesize_test_plan(st2)
    assert not (st2.planner.test_plan or {}).get("directions")


def test_round_record_is_compact_and_contains_signal():
    st = _state(current_vuln_focus="A03-SQL注入")
    st.execution_round = 2
    st.current_tasks = [{"tool": "execute_python"}, {"tool": "execute_python"}]
    st.current_results = [
        {"success": True, "output": "sql syntax error"},
        {"success": False, "error": "timeout"},
    ]
    st.planner.latest_reflection = {"finding_level": "suspected", "summary": "疑似注入"}

    rec = _graph()._round_record(st)

    assert rec.startswith("[R3]")
    assert "A03-SQL注入" in rec
    assert "成功1/失败1" in rec
    assert "判定=suspected" in rec
    assert "疑似注入" in rec
    assert len(rec) < 400


# ── L4-1 依赖波次：被跳过的依赖同样算"已了结" ──────────────────────────────

class _OrderMeta:
    """记录执行顺序的假 MetaToolExecutor。"""

    timeout = 30

    def __init__(self):
        self.done = []
        self.c_started_before_b_done = None

    async def execute(self, task):
        desc = task.get("description")
        if desc == "B":
            await asyncio.sleep(0.05)  # 让并发的 C 有机会先跑
            self.done.append("B")
        elif desc == "C":
            self.c_started_before_b_done = "B" not in self.done
            self.done.append("C")
        else:
            self.done.append(desc)
        return {"success": True, "tool": task.get("tool"), "output": f"out-{desc}"}


def _exec_graph() -> DeepAgentGraph:
    g = _graph()
    g.meta_executor = _OrderMeta()
    g.guard = AntiAddictionGuard()
    g._exec_fingerprints = deque(maxlen=40)
    return g


def test_dependent_task_waits_when_its_dependency_was_skipped():
    """A 被指纹去重跳过时，依赖 A 的 B 仍要等 A"了结"后才跑，C 要等 B 跑完。"""
    g = _exec_graph()
    a = {"tool": "execute_python", "arguments": {"code": "a"}, "description": "A"}
    b = {"tool": "execute_python", "arguments": {"code": "b"},
         "description": "B", "depends_on": 1}
    c = {"tool": "execute_python", "arguments": {"code": "c"},
         "description": "C", "depends_on": 2}
    st = _state()
    st.current_tasks = [a, b, c]

    # 预置 A 的指纹 → A 在预检阶段被跳过（进 results 且带 skipped_duplicate）
    g._exec_fingerprints.append(
        f"{a['tool']}_{json.dumps(a['arguments'], sort_keys=True)}"
    )

    asyncio.run(g._executor_node(st))

    assert g.meta_executor.done == ["B", "C"]
    assert g.meta_executor.c_started_before_b_done is False
    skipped = [r for r in st.current_results if r.get("skipped_duplicate")]
    assert len(skipped) == 1 and skipped[0]["task"] is a


def test_independent_tasks_run_in_one_wave():
    g = _exec_graph()
    st = _state()
    st.current_tasks = [
        {"tool": "execute_python", "arguments": {"code": "1"}, "description": "A"},
        {"tool": "execute_python", "arguments": {"code": "2"}, "description": "B"},
    ]

    asyncio.run(g._executor_node(st))

    assert sorted(g.meta_executor.done) == ["A", "B"]
    assert all(r.get("success") for r in st.current_results)

# ── 目标不可达早停 ────────────────────────────────────────────────────────────
# 2026-12-13 24310：实例中途掉线，错误落在 output/text 里且和本地工具结果混在
# 一轮里，旧判定没命中，白烧两轮。现在只看 HTTP 类结果，连续两轮全失败即收尾。

def test_target_unreachable_after_two_rounds():
    st = _state()
    st.current_results = [{
        "tool": "http_request", "ok": False,
        "output": "[WinError 10061] 由于目标计算机积极拒绝，无法连接。",
    }]
    g = _graph()
    assert g._should_continue(st) == "continue"
    assert st.planner.unreachable_rounds == 1

    st.current_results = [{
        "tool": "http_request", "status": None,
        "text": "connect timed out",
    }]
    assert g._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "target_unreachable"


def test_reachable_response_resets_unreachable_streak():
    st = _state()
    st.current_results = [{"tool": "http_request", "status": 200, "text": "ok",
                           "headers": {"connection": "close"}}]
    g = _graph()
    assert g._should_continue(st) == "continue"
    assert st.planner.unreachable_rounds == 0


def test_local_tool_failures_do_not_count_as_unreachable():
    st = _state()
    st.current_results = [
        {"tool": "execute_python", "ok": False, "error": "SyntaxError"},
        {"tool": "http_request", "ok": False, "output": "Connection refused"},
    ]
    g = _graph()
    assert g._should_continue(st) == "continue"
    assert st.planner.unreachable_rounds == 1
