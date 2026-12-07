"""Planner 提示词预算：超长时必须丢参考材料，而不是丢规则。

旧实现是 `prompt[:LLM_MAX_PROMPT_CHARS]`——从尾部砍。Planner 提示词把
"引用铁律（禁止编造 payload）"和"规划原则"放在最后，一旦超长正好全部消失，
模型随后就开始凭印象写 payload、把"可能"写成"已确认"。
"""

from deepagent.graph import _fit_prompt_budget

RULES = "\n━━━ 引用铁律（源自 SKILL.md 行为准则，违反即失败）━━━\n① 禁止编造 payload\n"
PRINCIPLES = "━━━ 规划原则（强制执行）━━━\n2. 覆盖\n"
MANUAL = "━━━ 侦察操作手册（静态文档）━━━\n" + ("m" * 6000) + "\n"
DICT = "━━━ 字典库（本地字典源）━━━\n" + ("d" * 6000) + "\n"
KB = "━━━ 漏洞知识库（SKILL.md）━━━\n" + ("k" * 6000) + "\n"

PROMPT = ("HEAD-" + ("h" * 2000) + "\n" + MANUAL + DICT + KB + RULES + PRINCIPLES)


def test_within_budget_is_untouched():
    assert _fit_prompt_budget(PROMPT, 10 ** 6) == PROMPT


def test_over_budget_drops_reference_sections_first():
    out = _fit_prompt_budget(PROMPT, 4000)
    assert len(out) <= 4000
    assert "禁止编造 payload" in out          # 规则还在
    assert "（侦察操作手册" in out            # 手册被替换成一行占位说明
    assert "mmmm" not in out


def test_extreme_budget_still_keeps_rules():
    out = _fit_prompt_budget(PROMPT, 900)
    assert len(out) <= 900
    assert "禁止编造 payload" in out
    assert "中间内容已省略" in out


def test_default_budget_comes_from_env(monkeypatch):
    """默认预算读环境变量；常量住在 graph_support（graph.py 只 re-export）。"""
    import importlib

    import deepagent.graph_support as support_mod

    monkeypatch.setenv("LLM_MAX_PROMPT_CHARS", "5000")
    reloaded = importlib.reload(support_mod)
    try:
        assert reloaded._PROMPT_BUDGET == 5000
    finally:
        monkeypatch.delenv("LLM_MAX_PROMPT_CHARS", raising=False)
        importlib.reload(support_mod)
