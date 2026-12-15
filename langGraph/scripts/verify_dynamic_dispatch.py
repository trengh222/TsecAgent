# -*- coding: utf-8 -*-
"""验证动态技能代理的派发链路（真实 LLM 规划 + 假工具执行，不请求目标）。

流程与线上一致：spawn queue → dispatch.run_round → Orchestrator.agent_for(name, skills)
→ SkillAgent.aplan（LLM）→ ToolGateway 过滤参数 → 假工具执行 → 结果回写会话/GoalSpec。

用法：``python scripts/verify_dynamic_dispatch.py``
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

CALLS = []


async def http_request(url="", method="GET", params=None, headers=None,
                       data=None, session="", timeout=30):
    CALLS.append(("http_request", url, method))
    return {"ok": True, "status": 200, "url": url, "text": "index",
            "headers": {}, "json": None}


async def response_diff(url="", param="", value="", method="GET",
                        session="", baseline_url=""):
    CALLS.append(("response_diff", url, param))
    return {"ok": True, "url": url, "param": param, "value": value,
            "verdict": "refuted", "diff": "同长度同结构"}


async def confirm_file_read(url="", param="", value="/flag", method="GET",
                            session="", baseline_url="", max_variants=8):
    CALLS.append(("confirm_file_read", url, param))
    return {"ok": True, "verdict": "refuted", "vuln_type": "file_read",
            "url": url, "param": param, "evidence": "file not readable"}


async def main() -> int:
    from deepagent.context import PlannerContext
    from deepagent.mcp.executors.meta_executor import MetaToolExecutor
    from deepagent.subagents import dispatch

    pl = PlannerContext()
    pl.surface = {"target": "http://t/"}
    pl.delegations = []
    pl.param_diffs = [{
        "signal": "file", "url": "http://t/api/file", "param": "filename",
        "method": "GET", "diff": "filename=index 与 filename=index.php 不同",
    }]
    from deepagent.subagents import specs
    spec = specs.create(
        pl, "pathprobe", "验证路径穿越是否能读取 /flag",
        skills=["path-traversal"], kind="dynamic", round_no=1)
    pl.agent_spawn_queue.append({
        "agent": "pathprobe", "goal": spec["goal"], "round": 1,
        "spec_id": spec["id"], "skills": ["path-traversal"],
    })
    state = SimpleNamespace(
        session_id="dyn-e2e", current_goal="对 http://t/ 做渗透测试，拿到 flag",
        planner=pl, current_tasks=[], execution_round=1,
    )

    tools = {
        "http_request": http_request,
        "response_diff": response_diff,
        "confirm_file_read": confirm_file_read,
    }
    ex = MetaToolExecutor(tools)
    out = await dispatch.run_round(ex, state, steps=2, budget=2, llm=None)
    results = [r for r in out if r.get("subagent") == "pathprobe"]
    sess = pl.agent_sessions.get("pathprobe")
    print("results:", len(out), "pathprobe:", len(results))
    print("calls  :", CALLS)
    print("session:", (sess or {}).get("status"), (sess or {}).get("stop_reason"),
          "steps", (sess or {}).get("steps"))
    print("spec   :", spec["status"], "attempts", spec.get("attempts"))
    print("stored :", len(pl.subagent_results))
    ok = (
        len(results) >= 1
        and len(CALLS) >= 1
        and all(r.get("subagent") == "pathprobe" for r in results)
        and any(r.get("tool") in ("confirm_file_read", "http_request", "response_diff")
                for r in results)
        and len(pl.subagent_results) >= 1
        and spec["status"] in ("done", "failed")
    )
    print("PASS" if ok else "FAIL: 动态代理未经 dispatch 产出有效结果")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
