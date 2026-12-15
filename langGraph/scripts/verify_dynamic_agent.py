# -*- coding: utf-8 -*-
"""验证动态技能子代理的真实 LLM 规划（只调 LLM，不请求目标）。

用法：``python scripts/verify_dynamic_agent.py``
读取 deepagent/.env 的 LLM 配置；断言：
1. SkillAgent 工具白名单 = 技能 tools ∩ 网关工具，且 spawn_agent 等元工具被剔除；
2. aplan 返回 1-2 条任务，工具都在白名单内，参数是 dict。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / "deepagent" / ".env", override=True)
except Exception as exc:  # noqa: BLE001
    print(f"dotenv 加载失败（继续用当前环境）: {exc}")


class _Gateway:
    """只提供工具名单与 schema，不真正执行请求。"""

    def names(self):
        return ["http_request", "response_diff", "confirm_file_read",
                "spawn_agent", "finish_scan"]

    def signature(self, name):
        return {"type": "object", "properties": {
            "url": {"type": "string"}, "method": {"type": "string"},
            "params": {"type": "object"}, "session": {"type": "string"},
            "param": {"type": "string"}, "value": {"type": "string"},
        }}

    async def call(self, tool, arguments, *, timeout=None):  # pragma: no cover
        raise RuntimeError("verify script only plans")


async def main() -> int:
    from deepagent.subagents.skill_agent import SkillAgent

    pl = SimpleNamespace(
        target="http://127.0.0.1:28935/", auth_session="",
        param_diffs=[{
            "signal": "file", "url": "http://127.0.0.1:28935/api/file",
            "param": "filename", "method": "GET",
            "diff": "filename=index 200 与 filename=index.php 内容不同",
        }],
        findings=[], subagent_results=[], agent_goals={},
        goal_specs={
            "G1": {"id": "G1", "agent": "pathprobe",
                   "goal": "验证路径穿越是否能读取 /flag",
                   "success_criteria": "拿到确定性 confirmed 证据",
                   "status": "pending"},
        },
        goal_spec_seq=1,
    )
    state = SimpleNamespace(
        planner=pl,
        goal="对 http://127.0.0.1:28935/ 做渗透测试，拿到 flag",
        session_id="verify-dyn", execution_round=1,
    )
    agent = SkillAgent("pathprobe", ["path-traversal"], gateway=_Gateway())
    print("skills:", agent.skills)
    print("tools :", agent.tools)
    assert "http_request" in agent.tools, "技能声明的工具未进入白名单"
    assert "spawn_agent" not in agent.tools, "元工具未被剔除"
    assert "finish_scan" not in agent.tools, "元工具未被剔除"
    tasks = await agent.aplan(state, limit=2)
    print("tasks :", len(tasks))
    for t in tasks:
        print(f"  - {t.tool} args={t.arguments} goal={t.goal[:120]}")
    ok = bool(tasks) and all(
        t.tool in agent.tools and isinstance(t.arguments, dict) for t in tasks)
    print("PASS" if ok else "FAIL: LLM 未返回可用白名单任务")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
