"""超时与取消语义的回归测试（L7-2）。

历史缺陷：graph 层用 `asyncio.wait_for(meta_executor.execute(task), 120)` 做外层
超时，而内层 TerminalExecutor 自己的 deadline 是 300s。外层先触发取消时，
`_poll_sentinel` 的超时分支根本走不到 → 命令继续在会话里跑，输出串到下一条
命令上，lane 锁却已被释放。

这里锁死两条语义：
1. 取消必须向上传播（不能被 meta_executor 当成普通异常吞成 "Tool execution failed"）；
2. 被取消的工具只调用一次（不能因为重试策略再跑一遍，产生重复副作用）。
"""

import asyncio

import pytest

from deepagent.mcp.executors.meta_executor import MetaToolExecutor


def test_meta_executor_propagates_cancellation():
    calls = {"n": 0}

    async def slow_tool(command: str = "", timeout: int = 0):  # noqa: ARG001
        calls["n"] += 1
        await asyncio.sleep(10)
        return {"success": True, "stdout": "late"}

    ex = MetaToolExecutor({"execute_shell": slow_tool}, max_retries=3, timeout=30)

    async def _run():
        task = asyncio.ensure_future(
            ex.execute(
                {
                    "tool": "execute_shell",
                    "arguments": {"command": "sleep 10", "timeout": 300},
                }
            )
        )
        await asyncio.sleep(0.2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_run())
    assert calls["n"] == 1


def test_meta_executor_retries_connection_errors_only():
    """连接类错误重试，超时错误不重试（否则一次 300s 超时会变成 900s）。"""
    calls = {"n": 0}

    async def flaky_tool():
        calls["n"] += 1
        raise ConnectionResetError("boom")

    ex = MetaToolExecutor({"flaky": flaky_tool}, max_retries=3, timeout=5)
    out = asyncio.run(ex.execute({"tool": "flaky", "arguments": {}}))

    assert calls["n"] == 3
    assert out["success"] is False


def test_meta_executor_does_not_retry_timeouts():
    calls = {"n": 0}

    async def slow_tool():
        calls["n"] += 1
        raise TimeoutError("too slow")

    ex = MetaToolExecutor({"slow": slow_tool}, max_retries=3, timeout=5)
    out = asyncio.run(ex.execute({"tool": "slow", "arguments": {}}))

    assert calls["n"] == 1
    assert out["success"] is False
