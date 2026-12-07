"""终端哨兵解析的回归测试（L7-1）。

历史缺陷：`_poll_sentinel` 用 `if sentinel in line` 逐行匹配，命中的第一条
永远是「被回显的命令行」（`cmd; echo DEEPAGENT_DONE_x:$?`）——这一行没有数字，
`int()` 抛 ValueError 被吞掉，`exit_code` 停在初始值 0 → 所有 shell 命令都
"成功"，且 stdout 为空。下面这些用例锁死正确语义。
"""

import asyncio

from deepagent.mcp.executors.TerminalExecutor import (
    TerminalExecutor,
    parse_sentinel_output,
)

SENT = "DEEPAGENT_DONE_deadbeef"


class _FakeTerminal:
    """最小终端替身：只实现 _poll_sentinel 需要的 get_output/mark_consumed。"""

    def __init__(self, text: str):
        self.text = text
        self.consumed = False

    def get_output(self, sid):  # noqa: ARG002 - 接口占位
        return self.text

    def mark_consumed(self, sid):  # noqa: ARG002 - 接口占位
        self.consumed = True


def _executor(text: str) -> TerminalExecutor:
    ex = TerminalExecutor.__new__(TerminalExecutor)  # 跳过 __init__，免建会话
    ex.terminal = _FakeTerminal(text)
    return ex


def test_echo_line_is_not_completion():
    """只有回显行（字面量 $?）时不得判定完成。"""
    out = f"PS C:\\> nmap -sV 10.0.0.1; echo {SENT}:$?\n"
    assert parse_sentinel_output(out, SENT) is None


def test_parses_exit_code_and_strips_echo():
    out = (
        f"PS C:\\> nmap -sV 10.0.0.1; echo {SENT}:$?\n"
        "Starting Nmap 7.94\n"
        "Nmap done: 1 IP address (1 host up) scanned\n"
        f"{SENT}:0\n"
    )
    exit_code, stdout = parse_sentinel_output(out, SENT)
    assert exit_code == 0
    assert "Starting Nmap" in stdout and "Nmap done" in stdout
    assert SENT not in stdout


def test_non_zero_exit_code():
    out = f"bash: foo: command not found\n{SENT}:127\n"
    assert parse_sentinel_output(out, SENT) == (127, "bash: foo: command not found")


def test_higher_priority_than_ansi_colors():
    """tmux capture-pane -p -e 会带颜色码，必须剥离后再匹配。"""
    out = f"\x1b[32mok\x1b[0m\n{SENT}\x1b[0m:3\n"
    assert parse_sentinel_output(out, SENT) == (3, "ok")


def test_crlf_output():
    out = f"line1\r\nline2\r\n{SENT}:2\r\n"
    assert parse_sentinel_output(out, SENT) == (2, "line1\nline2")


def test_last_sentinel_wins():
    """缓冲区里残留上一次命令的标记时，应取最后一次（当前命令）的退出码。"""
    out = f"old\n{SENT}:1\nnew\n{SENT}:0\n"
    exit_code, stdout = parse_sentinel_output(out, SENT)
    assert exit_code == 0
    # 两条标记行都不属于命令输出（含字面量哨兵），一并剔除
    assert stdout == "old\nnew"


def test_poll_sentinel_end_to_end_success():
    """整条链路：回显 + 真实输出 + 完成标记 → success 且 stdout 非空。"""
    transcript = (
        f"PS C:\\> nmap -sV 10.0.0.1; echo {SENT}:$?\n"
        "Starting Nmap 7.94\n"
        "Nmap done: 1 IP address (1 host up) scanned\n"
        f"{SENT}:0\n"
    )
    ex = _executor(transcript)
    result = asyncio.run(ex._poll_sentinel("sid", SENT, timeout=5, bash=True))
    assert result["success"] is True
    assert result["exit_code"] == 0
    assert "Starting Nmap" in result["stdout"]
    assert ex.terminal.consumed is True

# ── L7-2 取消语义：外层 wait_for 超时必须真的停掉命令 ────────────────────────

class _InterruptibleTerminal(_FakeTerminal):
    def __init__(self, text: str = ""):
        super().__init__(text)
        self.interrupted = False

    def interrupt(self, sid):  # noqa: ARG002
        self.interrupted = True


def test_cancel_interrupts_running_command():
    """取消协程时，会话里正在跑的命令要被 C-c 中断，否则输出串到下一条命令。"""
    import pytest

    ex = TerminalExecutor.__new__(TerminalExecutor)
    ex.terminal = _InterruptibleTerminal("")
    ex._backend = "tmux"
    ex._persistent = {}

    async def _run():
        task = asyncio.ensure_future(ex._poll_sentinel("sid-1", SENT, 30, bash=True))
        await asyncio.sleep(0.6)
        assert not task.done()          # 未被取消时仍在轮询
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_run())
    assert ex.terminal.interrupted is True
    assert ex.terminal.consumed is True


def test_cancel_kills_subprocess(monkeypatch):
    """直接模式下取消协程要杀掉子进程，避免留下孤儿进程。"""
    import pytest

    class _FakeProc:
        returncode = None

        def __init__(self):
            self.killed = False

        async def communicate(self):
            await asyncio.sleep(10)
            return b"", b""

        def kill(self):
            self.killed = True

        async def wait(self):
            return 0

    proc = _FakeProc()

    async def _fake_exec(*args, **kwargs):  # noqa: ARG001
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)
    monkeypatch.setattr(asyncio, "create_subprocess_shell", _fake_exec)

    ex = TerminalExecutor.__new__(TerminalExecutor)
    ex.terminal = None

    async def _run():
        task = asyncio.ensure_future(ex._execute_subprocess("echo hi", ".", 30))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_run())
    assert proc.killed is True
