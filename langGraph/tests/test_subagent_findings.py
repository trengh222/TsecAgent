# -*- coding: utf-8 -*-
"""子代理把 confirm 的 confirmed 结论带进 findings 账本。

2026-12-13 实测 25421：confirm_deser 已 confirmed，但 AgentResult.findings 为空，
链路仍停在「反序列化触发点」，主 planner 后续 refuted 反而写入 REFUTED。
"""
import pytest

from deepagent.runtime.contracts import TaskSpec
from deepagent.subagents.base import BaseAgent


class _Gateway:
    def __init__(self, output):
        self.output = output
        self.calls = []

    async def call(self, tool, args, timeout=None):
        self.calls.append((tool, dict(args or {})))
        return {"ok": True, "output": self.output, "elapsed_ms": 1}


def _task(tool="confirm_deser"):
    return TaskSpec(goal="验证存储型反序列化", agent="deser", tool=tool,
                    arguments={"url": "http://t/api/list", "write_url": "http://t/api/update"})


@pytest.mark.asyncio
async def test_confirmed_output_becomes_confirmed_finding():
    out = {"verdict": "confirmed", "vuln_type": "反序列化",
           "url": "http://t/api/list", "param": "",
           "evidence": "写入载荷中的标记 MK1 出现在读取响应里（200/359B）",
           "probe": "已确证：写入后可回读到标记"}
    agent = BaseAgent(_Gateway(out))
    agent.tools = ["confirm_deser"]
    res = await agent.handle(_task())
    assert res.ok
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f["status"] == "CONFIRMED"
    assert f["vuln_type"] == "反序列化"
    assert f["evidence"]
    assert res.coverage[0].state == "reported"


@pytest.mark.asyncio
async def test_inconclusive_output_has_no_finding():
    out = {"verdict": "inconclusive", "vuln_type": "反序列化",
           "url": "http://t/api/list", "evidence": "基线 500"}
    agent = BaseAgent(_Gateway(out))
    agent.tools = ["confirm_deser"]
    res = await agent.handle(_task())
    assert res.findings == []
    assert res.coverage[0].state == "no_issue_found"
