# -*- coding: utf-8 -*-
"""端到端验证 JWT 弱校验链（本机 PHP 靶场 ``_labs/jwt_28980``）。

链路：真实登录响应 → executor._note_jwt_tokens 登记 → dispatch.run_round →
AuthAgent 计划 confirm_jwt → 经 gateway 调真实 confirm_jwt（HttpClient 请求靶场）→
alg=none 重签访问 /api/me 返回 200（原 token 也 200、匿名 401）→ verdict=confirmed。

用法：先在 _labs/jwt_28980 下 `php -S 127.0.0.1:28980 router.php`，再运行
``python scripts/verify_jwt_chain.py``。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BASE = "http://127.0.0.1:28980"
FLAG = "NSSCTF{jwt-none-ok}"


async def main() -> int:
    from deepagent import confirm
    from deepagent.context import PlannerContext
    from deepagent.mcp.executors.http_client import HttpClient
    from deepagent.mcp.executors.meta_executor import MetaToolExecutor
    from deepagent.nodes.executor import _note_jwt_tokens
    from deepagent.subagents import dispatch

    client = HttpClient({})
    loop = asyncio.get_running_loop()

    async def confirm_jwt_tool(url="", token="", header="Authorization",
                               scheme="Bearer ", protected_url="", session="",
                               timeout=15):
        return await loop.run_in_executor(
            None,
            lambda: confirm.confirm_jwt(
                client, str(url or ""), str(token or ""),
                header=str(header or "Authorization"),
                scheme=str(scheme or "Bearer "),
                protected_url=str(protected_url or ""),
                session=str(session or ""),
                timeout=float(timeout or 15),
            ),
        )

    async def http_request(url="", method="GET", session="", timeout=15, **kw):
        return await loop.run_in_executor(
            None,
            lambda: client.request(str(method or "GET").upper(), str(url or ""),
                                   session=str(session or "") or None,
                                   timeout=float(timeout or 15)),
        )

    async def login_session(**kw):
        return {"ok": False, "verdict": "inconclusive", "error": "not used in jwt e2e"}

    pl = PlannerContext()
    pl.surface = {
        "target": BASE + "/",
        "routes": [{"url": BASE + "/api/me", "existence": "real"}],
    }
    pl.auth_session = ""
    pl.credentials = []
    state = SimpleNamespace(
        session_id="jwt-e2e",
        current_goal=f"对 {BASE}/ 做渗透测试，确认 JWT 是否可伪造并读出 flag",
        planner=pl, current_tasks=[], current_results=[], execution_round=1,
    )

    # 1) 真实登录拿到 token，并经 executor 的登记函数落库
    login = await http_request(BASE + "/api/login")
    body = str(login.get("text") or "")
    _note_jwt_tokens(pl, [{
        "task": {"tool": "http_request", "arguments": {"url": BASE + "/api/login"}},
        "output": {"text": body[:4000], "status": login.get("status")},
    }], 1)
    tok = str((pl.jwt_tokens[0] if pl.jwt_tokens else {}).get("token") or "")
    print("login_status:", login.get("status"), "ingested_tokens:", len(pl.jwt_tokens))
    if not tok:
        print("FAIL: 登录响应里没有登记到 JWT")
        return 1

    # 2) AuthAgent 在 dispatch 里自行规划并执行 confirm_jwt
    ex = MetaToolExecutor({
        "confirm_jwt": confirm_jwt_tool,
        "http_request": http_request,
        "login_session": login_session,
    })
    out = await dispatch.run_round(ex, state, steps=1, budget=1, llm=None)
    rows = [r for r in out if r.get("agent") == "auth" or r.get("subagent") == "auth"]
    direct = [r for r in out if r.get("tool") == "confirm_jwt"]
    sess = pl.agent_sessions.get("auth") or {}
    print("auth_session:", sess.get("status"), sess.get("stopped_reason"),
          "steps", sess.get("steps"), "rows", len(direct))
    for r in direct:
        o = r.get("output") or {}
        print("row:", r.get("tool"), "ok=", r.get("success"),
              "verdict=", o.get("verdict"), "evidence=", str(o.get("evidence") or "")[:140])

    verdicts = [str((r.get("output") or {}).get("verdict") or "")
                for r in direct if isinstance(r, dict)]
    ok_confirm = "confirmed" in verdicts
    ok_agent = str(sess.get("status")) == "completed" and str(sess.get("stopped_reason")) == "confirmed"
    print("verdict_confirmed:", ok_confirm, "auth_confirmed:", ok_agent)
    print("PASS" if (ok_confirm and ok_agent) else "FAIL: JWT 链未闭环")
    return 0 if (ok_confirm and ok_agent) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
