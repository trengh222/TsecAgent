"""增量测试文档（test_plan_patch）与角色级 max_tokens 的回归测试。

背景：旧实现要求 planner 每轮输出完整 test_plan——实测单轮输出 5.8k token
（占全部 token 的 45%），而且模型经常漏带/改号，用例数在 29→38→35→29 之间
抖动。改为"init 出全量、update 只回补丁"后，未列出的用例必须由服务端保留。
"""
from typing import Any, Dict

import pytest

from deepagent.graph import DeepAgentGraph


def _plan(**overrides: Any) -> Dict[str, Any]:
    base = {
        "objective": "拿下后台",
        "directions": [
            {
                "direction": "A03-SQL注入",
                "cases": [
                    {"id": "A03-1", "desc": "布尔盲注", "status": "done"},
                    {"id": "A03-2", "desc": "时间盲注", "status": "pending"},
                ],
            },
            {
                "direction": "A07-身份认证失败",
                "cases": [{"id": "A07-1", "desc": "验证码复用", "status": "found"}],
            },
        ],
    }
    base.update(overrides)
    return base


def _patch(directions, **overrides):
    payload = {"directions": directions}
    payload.update(overrides)
    return payload


class TestTestPlanBrief:
    def test_lists_progress_and_pending_cases(self):
        brief = DeepAgentGraph._test_plan_brief(_plan())
        assert "目标: 拿下后台" in brief
        assert "方向 A03-SQL注入: 2 用例 (pending=1 done=1 found=0 failed=0)" in brief
        assert "A03-2 [pending] 时间盲注" in brief
        # 已终态用例不占清单，只体现在计数里
        assert "A03-1 [done]" not in brief

    def test_empty_plan_returns_init_hint(self):
        assert "init" in DeepAgentGraph._test_plan_brief(None)
        assert "init" in DeepAgentGraph._test_plan_brief({})
        assert "init" in DeepAgentGraph._test_plan_brief({"directions": []})

    def test_respects_char_budget(self):
        big = _plan(directions=[
            {"direction": f"A{i:02d}-x",
             "cases": [{"id": f"A{i:02d}-{j}", "desc": "长" * 80, "status": "pending"}
                       for j in range(40)]}
            for i in range(1, 9)
        ])
        assert len(DeepAgentGraph._test_plan_brief(big, max_chars=800)) <= 800


class TestApplyTestPlanPatch:
    def test_updates_status_by_id_and_keeps_unlisted(self):
        merged, added, updated = DeepAgentGraph._apply_test_plan_patch(
            _plan(), _patch([{"direction": "A03-SQL注入",
                              "cases": [{"id": "A03-2", "status": "failed"}]}])
        )
        assert (added, updated) == (0, 1)
        cases = {c["id"]: c for c in merged["directions"][0]["cases"]}
        assert cases["A03-2"]["status"] == "failed"
        # 未出现在补丁里的用例必须原样保留（协议层禁止删除）
        assert cases["A03-1"]["status"] == "done"
        assert cases["A03-1"]["desc"] == "布尔盲注"

    def test_adds_new_case_without_touching_others(self):
        merged, added, updated = DeepAgentGraph._apply_test_plan_patch(
            _plan(), _patch([{"direction": "A03-SQL注入",
                              "cases": [{"id": "A03-3", "desc": "报错注入",
                                         "status": "pending"}]}])
        )
        assert (added, updated) == (1, 0)
        ids = [c["id"] for c in merged["directions"][0]["cases"]]
        assert ids == ["A03-1", "A03-2", "A03-3"]

    def test_new_direction_is_appended(self):
        merged, added, _ = DeepAgentGraph._apply_test_plan_patch(
            _plan(), _patch([{"direction": "A10-SSRF",
                              "cases": [{"id": "A10-1", "desc": "内网探活",
                                         "status": "pending"}]}])
        )
        assert added == 1
        assert [d["direction"] for d in merged["directions"]] == [
            "A03-SQL注入", "A07-身份认证失败", "A10-SSRF"]

    def test_generates_stable_id_when_missing(self):
        merged, added, _ = DeepAgentGraph._apply_test_plan_patch(
            _plan(), _patch([{"direction": "A03-SQL注入",
                              "cases": [{"desc": "无 id 新用例", "status": "pending"}]}])
        )
        assert added == 1
        assert merged["directions"][0]["cases"][-1]["id"] == "A03-3"

    def test_illegal_status_falls_back_to_pending(self):
        merged, _, updated = DeepAgentGraph._apply_test_plan_patch(
            _plan(), _patch([{"direction": "A03-SQL注入",
                              "cases": [{"id": "A03-2", "status": "weird"}]}])
        )
        assert updated == 1
        assert merged["directions"][0]["cases"][1]["status"] == "pending"

    def test_patch_on_empty_current_builds_document(self):
        merged, added, _ = DeepAgentGraph._apply_test_plan_patch(
            None, _patch([{"direction": "A01-访问控制",
                           "cases": [{"id": "A01-1", "desc": "越权", "status": "pending"}]}])
        )
        assert added == 1
        assert merged["directions"][0]["cases"][0]["id"] == "A01-1"


class TestRoleMaxTokens:
    @pytest.mark.asyncio
    async def test_invoke_forwards_max_tokens(self, monkeypatch):
        from deepagent import graph as graph_mod
        from deepagent.agents import VerifierAgent

        seen = {}

        async def fake_invoke(llm, prompt, **kwargs):
            seen.update(kwargs)
            return "{}"

        monkeypatch.setattr(graph_mod, "_llm_invoke_with_retry", fake_invoke)
        await VerifierAgent()._invoke("hi", fast=True, max_tokens=400)
        assert seen["max_tokens"] == 400
        assert seen["fast"] is True
