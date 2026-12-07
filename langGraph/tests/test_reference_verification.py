"""「引用即验证」与 suspected 两轮容忍的单元测试。

实网靶场背景：后台登录页把验证码明文预填在 HTML 里
（``<input name="code" value="gxngxngxn">``），反思 Agent 把这串值写进了
finding，下一轮却只试了 0000 / 123456 这些自造变体，从没把原值提交回去，
最终把一条真实发现判成了 no_finding。这里验证四件事：

1. 能从反思文本里抽出真正的字面量（而不是 ``value="text"`` 这类属性值）；
2. 字面量被登记进待验证清单，且本轮用过就销账；
3. 提示词确实把待验证项顶到最高优先级；
4. 第一次 suspected 不推进停滞计数（给第二轮闭环机会）。
"""

from deepagent.graph import (
    _consume_pending_verifications,
    _extract_literal_tokens,
    _merge_pending_verifications,
    _pending_verification_hint,
    _stall_suppressed_by_suspected,
    _update_suspected_streak,
)


LOGIN_HTML = (
    '<input type="text" name="code" value="gxngxngxn" class="yzm-verify-input">'
    '<input type="text" name="username" value="text">'
    '<input type="hidden" name="csrf_token" value="a1b2c3d4e5">'
)


def test_extract_prefilled_captcha_value():
    tokens = _extract_literal_tokens(LOGIN_HTML)
    values = [t for _, t in tokens]
    assert "gxngxngxn" in values
    # value="text" 是属性占位符，不是可重放数据
    assert "text" not in values
    # csrf token 也要抽到
    assert "a1b2c3d4e5" in values


def test_extract_ignores_short_and_plain_words():
    assert _extract_literal_tokens('value="ab"') == []
    assert _extract_literal_tokens('value="submit"') == []
    assert _extract_literal_tokens("完全没有字面量的普通描述") == []


def test_extract_code_assignment():
    tokens = _extract_literal_tokens('服务端返回 code=gx9x9x 作为校验凭据')
    assert ("token", "gx9x9x") in tokens


def test_merge_pending_dedupes_and_caps():
    pending = _merge_pending_verifications([], [("form_value", "gxngxngxn")], 3, "A07-身份认证失败")
    assert len(pending) == 1
    assert pending[0]["token"] == "gxngxngxn"
    assert pending[0]["round"] == 3
    assert pending[0]["tries"] == 0

    again = _merge_pending_verifications(pending, [("form_value", "gxngxngxn")], 4, "A07-身份认证失败")
    assert len(again) == 1, "同一字面值不应重复登记"

    many = _merge_pending_verifications(
        [], [(f"form_value", f"tok{i}") for i in range(12)], 1, "A01", cap=8
    )
    assert len(many) == 8


def test_consume_marks_replayed_token_done():
    pending = _merge_pending_verifications([], [("form_value", "gxngxngxn")], 3, "A07")
    remaining, done = _consume_pending_verifications(
        pending, '{"code": "POST username=admin&code=gxngxngxn"}'
    )
    assert [p["token"] for p in done] == ["gxngxngxn"]
    assert remaining == []


def test_consume_bumps_tries_when_not_replayed():
    pending = _merge_pending_verifications([], [("form_value", "gxngxngxn")], 3, "A07")
    remaining, done = _consume_pending_verifications(pending, '{"code": "code=123456"}')
    assert done == []
    assert remaining[0]["tries"] == 1


def test_pending_hint_is_top_priority_and_names_token():
    pending = _merge_pending_verifications([], [("form_value", "gxngxngxn")], 3, "A07")
    hint = _pending_verification_hint(pending)
    assert "最高优先级" in hint
    assert "gxngxngxn" in hint
    assert "suspected" in hint


def test_pending_hint_empty_without_items():
    assert _pending_verification_hint([]) == ""


def test_suspected_streak_grace_then_pivot():
    streak = {}
    assert _update_suspected_streak(streak, "A07-身份认证失败", "suspected") == 1
    assert _stall_suppressed_by_suspected(1) is True, "第一轮 suspected 应给第二轮机会"

    assert _update_suspected_streak(streak, "A07-身份认证失败", "suspected") == 2
    assert _stall_suppressed_by_suspected(2) is False, "第二轮 suspected 恢复停滞计数"

    assert _update_suspected_streak(streak, "A07-身份认证失败", "confirmed") == 0
    assert streak["A07-身份认证失败"] == 0


def test_suspected_streak_isolated_per_direction():
    streak = {}
    _update_suspected_streak(streak, "A03-SQL注入", "suspected")
    _update_suspected_streak(streak, "A01-访问控制", "suspected")
    assert streak == {"A03-SQL注入": 1, "A01-访问控制": 1}
