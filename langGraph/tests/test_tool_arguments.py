"""工具参数归一化测试。

实网一轮里模型把 6 个 ``execute_python`` 任务的参数写成 ``{"command": ...}``，
旧 ``_filter_arguments`` 静默丢掉未知参数，执行器收到空 dict 后报
``execute() missing 1 required positional argument: 'code'``，整轮白跑。
这里锁住三条行为：别名归一能救回常见错名；真缺参时显式报错而不执行；
多余参数仍然被丢弃但调用继续。
"""

import asyncio

import pytest

from deepagent.mcp.executors.meta_executor import MetaToolExecutor


async def _fake_python(code: str, timeout: int = 120):
    return {"code": code, "timeout": timeout}


async def _fake_shell(command: str, working_dir: str = None):
    return {"command": command}


def _exec(tools, task):
    return asyncio.run(MetaToolExecutor(tools).execute(task))


def test_command_alias_mapped_to_code():
    out = _exec({"execute_python": _fake_python},
                {"tool": "execute_python", "arguments": {"command": "print(1)"}})
    assert out["success"] is True, out
    assert out["output"]["code"] == "print(1)"


def test_shell_alias_code_mapped_to_command():
    out = _exec({"execute_shell": _fake_shell},
                {"tool": "execute_shell", "arguments": {"code": "id"}})
    assert out["success"] is True, out
    assert out["output"]["command"] == "id"


def test_missing_required_returns_error_without_calling():
    called = {"n": 0}

    async def _tool(code: str):
        called["n"] += 1
        return {"code": code}

    out = _exec({"execute_python": _tool},
                {"tool": "execute_python", "arguments": {"foo": "bar"}})
    assert out["success"] is False
    assert "缺少必填参数" in out["error"]
    assert "code" in out["error"]
    assert "'foo'" in out["error"]
    assert called["n"] == 0, "缺参时不应执行工具"


def test_extra_arguments_dropped_but_call_runs():
    out = _exec({"execute_python": _fake_python},
                {"tool": "execute_python",
                 "arguments": {"code": "print(2)", "no_such_param": 1}})
    assert out["success"] is True, out
    assert out["output"]["code"] == "print(2)"


def test_explicit_correct_name_wins_over_alias():
    out = _exec({"execute_python": _fake_python},
                {"tool": "execute_python",
                 "arguments": {"code": "real", "command": "fake"}})
    assert out["success"] is True
    assert out["output"]["code"] == "real"


def test_unknown_tool_still_reported():
    out = _exec({}, {"tool": "nope", "arguments": {}})
    assert out["success"] is False
    assert "not found" in out["error"]
