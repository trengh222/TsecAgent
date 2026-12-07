# -*- coding: utf-8 -*-
"""reflector 提示词前缀缓存回归测试。

背景：reflector 每轮一次 LLM 调用，旧实现把「目标/轮次/方向/结果」放在提示词最前面，
每轮都不一样 → provider 前缀缓存完全命中不了（2026-11-27 实测 24 轮 cache_hit_tok 恒为 0）。
现在静态规则（判断标准/判断规则/输出格式）固化成 `_REFLECT_RULES` 放在最前面，
动态数据接在后面，前 N 个字符每轮逐字节相同。
"""

import asyncio
import json

from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph
from deepagent.nodes import reflector as refl_mod
from deepagent.nodes.reflector import _REFLECT_RULES


def _graph() -> DeepAgentGraph:
    g = object.__new__(DeepAgentGraph)
    g.llm = None
    g.max_iterations = 6
    g._skill_cache = {}
    return g


def _state(round_no: int, goal: str = "对 http://127.0.0.1:28935 做渗透测试") -> DeepAgentState:
    st = DeepAgentState(current_goal=goal)
    st.execution_round = round_no
    st.current_results = [{
        "tool": "http_request",
        "success": True,
        "output": f"HTTP 200 · {round_no * 7}B · 第{round_no}轮响应片段",
    }]
    return st


def _capture(monkeypatch):
    seen = []

    async def fake_invoke(llm, prompt, **kwargs):
        seen.append(prompt)
        return json.dumps({
            "summary": "ok",
            "goal_achieved": False,
            "has_new_finding": False,
            "finding_level": "no_finding",
        }, ensure_ascii=False)

    monkeypatch.setattr(refl_mod.graph_support, "_llm_invoke_with_retry", fake_invoke)
    return seen


def test_prompt_starts_with_static_rules(monkeypatch):
    seen = _capture(monkeypatch)

    asyncio.run(_graph()._generate_reflection(_state(1)))

    assert seen, "LLM 没有被调用"
    prompt = seen[0]
    assert prompt.startswith(_REFLECT_RULES)
    # 静态前缀要足够长才有缓存价值（实测瘦身前 reflector 提示词平均 9.8k 字符）
    assert len(_REFLECT_RULES) > 2000


def test_prompt_prefix_identical_across_rounds(monkeypatch):
    seen = _capture(monkeypatch)
    g = _graph()

    asyncio.run(g._generate_reflection(_state(1)))
    asyncio.run(g._generate_reflection(_state(5, goal="对 http://127.0.0.1:8080 做渗透测试")))

    first, second = seen[0], seen[1]
    head = len(_REFLECT_RULES)
    assert first[:head] == second[:head]
    # 动态部分确实不同（轮次/目标/结果都在后半段）
    assert first[head:] != second[head:]
    assert "执行轮次" in first[head:]


def test_static_rules_have_no_unrendered_placeholders():
    assert "{real_goal}" not in _REFLECT_RULES
    assert "{state." not in _REFLECT_RULES
    assert "{{" not in _REFLECT_RULES
    # JSON 输出格式里的花括号必须是单层（普通字符串，不能残留 f-string 的双写）
    assert '"goal_achieved": false' in _REFLECT_RULES
