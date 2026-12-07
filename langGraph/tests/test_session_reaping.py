"""持久会话回收的回归测试（L7-3）。

历史缺陷：`_persistent` 只增不减，`delete_session` 全仓没有调用点，
powershell.exe / tmux 会话随运行轮次无限累积（每个都常驻一个 shell 进程）。
"""

import asyncio

from deepagent.mcp.executors.TerminalExecutor import TerminalExecutor


class _FakeSessionTerminal:
    """只实现会话管理接口的终端替身。"""

    def __init__(self):
        self.alive = {}
        self._n = 0
        self.killed = []
        self.consumed = []

    def new_session(self):
        self._n += 1
        sid = f"b{self._n}"
        self.alive[sid] = True
        return sid

    def send_keys(self, session_id, keys, enter=True):  # noqa: ARG002
        return None

    def session_exists(self, sid):
        return bool(self.alive.get(sid))

    def kill_session(self, sid):
        self.killed.append(sid)
        self.alive[sid] = False

    def mark_consumed(self, sid):
        self.consumed.append(sid)


def _executor(**cfg) -> TerminalExecutor:
    ex = TerminalExecutor.__new__(TerminalExecutor)  # 免建真实会话
    ex.config = cfg
    ex.terminal = _FakeSessionTerminal()
    ex._backend = "tmux"
    ex._persistent = {}
    ex._persistent_lock = asyncio.Lock()
    ex._last_used = {}
    ex._max_sessions = int(cfg.get("max_sessions") or 8)
    ex._idle_ttl = float(cfg.get("idle_ttl") if cfg.get("idle_ttl") is not None else 1800)
    return ex


def test_idle_session_is_reaped():
    ex = _executor(idle_ttl=30)

    async def _run():
        await ex._get_or_create_session("a", ".")
        assert len(ex._persistent) == 1
        # 模拟 a 已空闲 100s（Windows 的 time.monotonic 只有 ~15ms 精度，
        # 靠真实 sleep 凑不出可判定的差值）
        ex._last_used["a"] -= 100
        await ex._get_or_create_session("b", ".")

    asyncio.run(_run())
    assert "a" not in ex._persistent
    assert "b" in ex._persistent
    assert len(ex.terminal.killed) == 1


def test_session_count_is_capped():
    ex = _executor(max_sessions=2, idle_ttl=1800)

    async def _run():
        for name in ("a", "b", "c"):
            await ex._get_or_create_session(name, ".")

    asyncio.run(_run())
    assert len(ex._persistent) == 2
    assert "a" not in ex._persistent          # 最早退出的被淘汰
    assert set(ex._persistent) == {"b", "c"}
    assert len(ex.terminal.killed) == 1


def test_close_kills_all_sessions():
    ex = _executor()

    async def _run():
        await ex._get_or_create_session("a", ".")
        await ex._get_or_create_session("b", ".")

    asyncio.run(_run())
    ex.close()

    assert ex._persistent == {}
    assert ex._last_used == {}
    assert len(ex.terminal.killed) == 2


def test_existing_session_is_reused_and_touched():
    ex = _executor()

    async def _run():
        sid1 = await ex._get_or_create_session("a", ".")
        sid2 = await ex._get_or_create_session("a", ".")
        return sid1, sid2

    sid1, sid2 = asyncio.run(_run())
    assert sid1 == sid2
    assert ex.terminal.killed == []
