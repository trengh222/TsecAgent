"""execute_python 的可取消性。

线程池里的代码无法被 kill：`task.cancel()` 只让 await 提前返回，工作线程
还在继续打目标。这里用 PyThreadState_SetAsyncExc 注入 `_ExecutionCancelled`
（BaseException，业务代码的 `except Exception` 吞不掉），在下一个字节码边界
生效；同时丢弃该会话的 globals，避免半途状态污染下一次执行。
"""

import asyncio

import pytest

from deepagent.mcp.executors.PythonExecutor import (
    PythonExecutor,
    _ExecutionCancelled,
    _raise_in_thread,
)


def _run(coro):
    return asyncio.run(coro)


async def _wait_stable(values, deadline: float = 3.0) -> bool:
    """等计数不再增长（最多 deadline 秒），返回是否稳定。"""
    import time

    last = len(values)
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        await asyncio.sleep(0.2)
        if len(values) == last:
            return True
        last = len(values)
    return False


def test_cancel_stops_busy_loop():
    async def scenario():
        ex = PythonExecutor({})
        sid = "cancel-probe"
        await ex.execute("x = 1", timeout=5, session_id=sid)
        probe = []
        ex.sessions[sid]["probe"] = probe

        task = asyncio.create_task(
            ex.execute("while True:\n    probe.append(1)\n", timeout=30, session_id=sid)
        )
        await asyncio.sleep(0.3)
        assert len(probe) > 0, "沙箱代码没跑起来，测试前提不成立"

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # 会话 globals 被丢弃，计数不再增长
        assert sid not in ex.sessions
        assert await _wait_stable(probe) is True

    _run(scenario())


def test_timeout_stops_busy_loop():
    async def scenario():
        ex = PythonExecutor({})
        sid = "timeout-probe"
        await ex.execute("x = 1", timeout=5, session_id=sid)
        probe = []
        ex.sessions[sid]["probe"] = probe

        result = await ex.execute(
            "while True:\n    probe.append(1)\n", timeout=1, session_id=sid
        )
        assert result["success"] is False
        assert "超时" in result["error"]
        assert sid not in ex.sessions
        assert await _wait_stable(probe) is True

    _run(scenario())


def test_raise_in_thread_rejects_bad_tid():
    assert _raise_in_thread(0) is False
    # 不存在的线程 id：不应抛异常，也不该误伤其它线程
    assert _raise_in_thread(999_999) is False


def test_run_code_works_without_control():
    assert PythonExecutor._run_code("y = 1", {}) is None
    assert PythonExecutor._run_code("raise ValueError('x')", {}) is not None


def test_cancelled_exception_is_base_exception():
    # 必须是 BaseException：沙箱里的 `except Exception` 不能吞掉取消信号
    assert issubclass(_ExecutionCancelled, BaseException)
    assert not issubclass(_ExecutionCancelled, Exception)
