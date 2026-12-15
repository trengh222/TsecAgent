# -*- coding: utf-8 -*-
"""P0 运行时骨架测试：契约、工具网关、事件总线、MetaToolExecutor 接入。"""
import asyncio
import json

import pytest

from deepagent.runtime import AgentResult, CoverageUpdate, EventBus, TaskSpec, ToolGateway
from deepagent.mcp.executors.meta_executor import MetaToolExecutor


# ── 契约 ────────────────────────────────────────────────────
def test_task_spec_roundtrip_and_validate():
    t = TaskSpec(goal="读 /api/users", tool="http_request", arguments={"url": "http://x/api/users"})
    assert t.validate() == []
    assert TaskSpec.from_dict(t.to_dict()).goal == "读 /api/users"
    assert "goal 为空" in TaskSpec(goal="").validate()
    assert TaskSpec(goal="x").validate() == ["tool 与 agent 至少填一个"]


def test_agent_result_roundtrip_keeps_nested_objects():
    r = AgentResult(
        agent="source",
        task_id="t1",
        summary="ok",
        coverage=[CoverageUpdate(url="http://x/a", state="ruled_out", param="id")],
        next=[TaskSpec(goal="下一步", agent="deser")],
    )
    data = r.to_dict()
    assert data["ok"] is True
    assert data["coverage"][0]["state"] == "ruled_out"
    back = AgentResult.from_dict(json.loads(json.dumps(data)))
    assert back.coverage[0].param == "id"
    assert back.next[0].goal == "下一步"


def test_coverage_update_rejects_unknown_state():
    assert CoverageUpdate(url="http://x/a", state="weird").validate() == ["state 非法：weird"]


# ── 工具网关 ─────────────────────────────────────────────────
def _build_gateway(**kwargs):
    async def read_file(url: str, session: str = "", param: str = "file"):
        return {"url": url, "session": session, "param": param}

    def echo(**kw):
        return {"got": kw}

    return ToolGateway({"read_file": read_file, "echo": echo}, **kwargs), read_file


def test_normalize_filters_unknown_and_maps_aliases():
    gw, _ = _build_gateway(aliases={"read_file": {"path": "param", "sid": "session"}})
    args, err = gw.normalize("read_file", {"url": "u", "path": "file", "sid": "auth", "junk": 1})
    assert err is None
    assert args == {"url": "u", "param": "file", "session": "auth"}


def test_normalize_missing_required_is_error():
    gw, _ = _build_gateway()
    args, err = gw.normalize("read_file", {"session": "auth"})
    assert args == {}
    assert err and "缺少必填参数" in err and "url" in err


def test_var_kwargs_dropped_by_default_but_kept_when_enabled():
    gw, _ = _build_gateway()
    # 与旧 MetaExecutor 语义一致：**kwargs 函数按签名过滤会丢参数
    assert gw.normalize("echo", {"a": 1, "b": 2})[0] == {}
    gw.preserve_var_kwargs = True
    assert gw.normalize("echo", {"a": 1, "b": 2})[0] == {"a": 1, "b": 2}


def test_gateway_call_records_stats_and_never_used():
    gw, _ = _build_gateway()
    out = asyncio.run(gw.call("read_file", {"url": "http://x/a"}))
    assert out["ok"] is True and out["output"]["url"] == "http://x/a"
    stats = gw.stats()
    assert stats["calls"] == 1
    assert stats["never_used"] == ["echo"]
    assert stats["tools"]["read_file"]["calls"] == 1


def test_gateway_call_timeout():
    async def slow():
        await asyncio.sleep(0.2)
        return 1

    gw = ToolGateway({"slow": slow})
    out = asyncio.run(gw.call("slow", {}, timeout=0.01))
    assert out["ok"] is False and "timed out" in out["error"]


# ── 事件总线 ─────────────────────────────────────────────────
def test_event_bus_emits_history_and_isolates_subscriber_errors():
    bus = EventBus(run_id="r1")
    seen = []

    def bad(_ev):
        raise RuntimeError("boom")

    bus.subscribe(bad)
    bus.subscribe(lambda ev: seen.append(ev.type))
    bus.emit("tool_start", tool="http_request")
    bus.emit("tool_end", tool="http_request", ok=True)
    assert seen == ["tool_start", "tool_end"]
    assert bus.stats()["events"] == 2
    hist = bus.history(limit=1)
    assert hist[0]["type"] == "tool_end" and hist[0]["run_id"] == "r1"


# ── MetaToolExecutor 接入（行为不变） ────────────────────────
def test_meta_executor_uses_gateway_and_records_stats():
    async def add(a: int, b: int = 1):
        return a + b

    ex = MetaToolExecutor({"add": add})
    ok = asyncio.run(ex.execute({"tool": "add", "arguments": {"a": 1, "b": 2}}))
    assert ok["success"] is True and ok["output"] == 3
    assert ex.gateway.stats()["tools"]["add"]["calls"] == 1

    missing = asyncio.run(ex.execute({"tool": "add", "arguments": {}}))
    assert missing["success"] is False and "缺少必填参数" in missing["error"]

    unknown = asyncio.run(ex.execute({"tool": "nope", "arguments": {}}))
    assert unknown["success"] is False and "not found" in unknown["error"]
