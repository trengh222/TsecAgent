"""Planner 动态 hint 预算：超预算时先丢手册片段，绝不丢战况。

29 段 hint 无条件拼接把 planner 单轮 prompt 顶到 25.8k~27.1k 字符（in_tok≈12.4k），
其中手册/知识库片段模型本可以用工具自己取回；而链进度、卡点问题、死族账本、
用户实时指令一旦丢了就会重复劳动或踩同一条死路。因此按 T0 > T1 > T2 裁剪，
且输出顺序永远保持调用方传入的顺序（提示词结构稳定，便于逐轮对比）。
"""

from deepagent.nodes.planner import (
    _HINT_TIER_T0,
    _HINT_TIER_T1,
    _HINT_TIER_T2,
    _HINT_TIER_T3,
    _HINT_TIER_T5,
    _assemble_hint_block,
    _filter_json_template,
    _planner_hint_budget,
)


def test_under_budget_keeps_order_and_text():
    parts = [("b", "BB", _HINT_TIER_T2), ("a", "AAAA", _HINT_TIER_T0)]
    text, stats = _assemble_hint_block(parts, budget=100)
    assert text == "BBAAAA"                       # 输出顺序＝传入顺序
    assert stats["dropped"] == [] and stats["trimmed"] == []
    assert stats["before"] == stats["after"] == 6
    assert stats["sizes"] == {"b": 2, "a": 4}


def test_over_budget_drops_t2_first():
    parts = [
        ("state", "S" * 100, _HINT_TIER_T0),
        ("kb", "K" * 900, _HINT_TIER_T2),
        ("facts", "F" * 300, _HINT_TIER_T1),
    ]
    text, stats = _assemble_hint_block(parts, budget=500)
    assert "S" * 100 in text and "F" * 300 in text
    assert "kb" in stats["dropped"]
    assert len(text) <= 500


def test_t0_survives_even_when_budget_is_tight():
    parts = [
        ("state", "S" * 400, _HINT_TIER_T0),
        ("kb", "K" * 400, _HINT_TIER_T2),
        ("notes", "N" * 400, _HINT_TIER_T1),
    ]
    text, stats = _assemble_hint_block(parts, budget=450)
    assert "S" * 400 in text
    assert "notes" in stats["dropped"] and "kb" in stats["dropped"]
    assert len(text) <= 450


def test_zero_budget_disables_trimming():
    parts = [("kb", "K" * 100, _HINT_TIER_T2)]
    text, stats = _assemble_hint_block(parts, budget=0)
    assert text == "K" * 100
    assert stats["dropped"] == []


def test_single_large_hint_is_truncated_with_marker():
    parts = [("facts", "F" * 2000, _HINT_TIER_T1)]
    text, stats = _assemble_hint_block(parts, budget=800)
    assert len(text) <= 800
    assert "提示已按预算截断" in text
    assert stats["trimmed"] == ["facts"]


def test_budget_defaults_to_14000_and_env_override(monkeypatch):
    monkeypatch.delenv("PLANNER_HINT_BUDGET", raising=False)
    assert _planner_hint_budget() == 14000
    monkeypatch.setenv("PLANNER_HINT_BUDGET", "5000")
    assert _planner_hint_budget() == 5000
    monkeypatch.setenv("PLANNER_HINT_BUDGET", "abc")
    assert _planner_hint_budget() == 14000
    monkeypatch.setenv("PLANNER_HINT_BUDGET", "0")
    assert _planner_hint_budget() == 0


def test_empty_hints_ignored():
    parts = [("a", "", _HINT_TIER_T0), ("b", "BB", _HINT_TIER_T1)]
    text, stats = _assemble_hint_block(parts, budget=100)
    assert text == "BB"
    assert stats["sizes"] == {"b": 2}


# ── 裁剪顺序：档位越小越先保 ────────────────────────────────────────
def test_drop_order_follows_tier_not_position():
    """靠后的高价值段（T1）不能被靠前的低价值段（T5）挤掉。"""
    parts = [
        ("kb", "K" * 500, _HINT_TIER_T5),
        ("facts", "F" * 300, _HINT_TIER_T1),
        ("method", "M" * 200, _HINT_TIER_T3),
        ("state", "S" * 100, _HINT_TIER_T0),
    ]
    text, stats = _assemble_hint_block(parts, budget=700)
    assert "S" * 100 in text and "F" * 300 in text and "M" * 200 in text
    assert stats["dropped"] == ["kb"]
    # 输出仍按传入顺序，而不是按档位重排
    assert text.index("F" * 300) < text.index("M" * 200)


# ── JSON 模板按模式裁剪 ─────────────────────────────────────────────
TEMPLATE = (
    "输出JSON:\n{\n"
    '    "plan_mode": "init",\n'
    '    "test_plan": {"objective": "x"},\n'
    '    "test_plan_patch": {"directions": []},\n'
    '    "threat_model": {"assets": []},\n'
    '    "tasks": []\n'
    "}"
)


def test_init_template_drops_patch_example():
    out = _filter_json_template(TEMPLATE, "init")
    assert '"test_plan":' in out and '"threat_model":' in out
    assert '"test_plan_patch":' not in out


def test_update_template_drops_init_only_examples():
    out = _filter_json_template(TEMPLATE, "update")
    assert '"test_plan_patch":' in out
    assert '"test_plan":' not in out and '"threat_model":' not in out
    assert '"tasks":' in out


def test_final_template_same_as_update():
    assert _filter_json_template(TEMPLATE, "final") == _filter_json_template(TEMPLATE, "update")


# ── 事实保底：确定性事实撑爆预算时扩充预算，绝不丢弃 ────────────────
def test_guarantee_tier_expands_budget_instead_of_dropping_facts():
    """回归 2026-11-27：32k 种子段吃光 8k 预算，surface_facts 19/19 轮被丢。"""
    parts = [
        ("state", "S" * 100, _HINT_TIER_T0),
        ("facts", "F" * 600, _HINT_TIER_T1),
        ("threat", "T" * 400, _HINT_TIER_T1),
        ("seeds", "D" * 3000, _HINT_TIER_T2),
        ("kb", "K" * 3000, _HINT_TIER_T5),
    ]
    text, stats = _assemble_hint_block(parts, budget=800, guarantee_tier=_HINT_TIER_T1)
    assert stats["expanded"] is True
    assert stats["budget"] == 1100                 # 100+600+400 的事实总量
    assert "facts" not in stats["dropped"] and "threat" not in stats["dropped"]
    assert "F" * 600 in text and "T" * 400 in text and "S" * 100 in text
    assert stats["dropped"] == ["seeds", "kb"]


def test_guarantee_tier_respects_hard_max():
    parts = [("facts", "F" * 40000, _HINT_TIER_T1)]
    text, stats = _assemble_hint_block(parts, budget=1000, guarantee_tier=_HINT_TIER_T1)
    assert stats["budget"] == 26000                # 硬上限，不无界膨胀
    assert len(text) <= 26000
    assert stats["trimmed"] == ["facts"]


def test_guarantee_tier_off_keeps_old_behaviour():
    parts = [("facts", "F" * 600, _HINT_TIER_T1), ("kb", "K" * 300, _HINT_TIER_T5)]
    _text, stats = _assemble_hint_block(parts, budget=700)
    assert stats["expanded"] is False
    assert stats["dropped"] == ["kb"]              # guarantee 关闭时按纯预算裁剪
