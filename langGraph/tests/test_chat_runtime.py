"""会话运行时容器的回归测试（L8）。

覆盖三处"长期运行才暴露"的问题：
1. 事件广播串行 await —— 一个卡住的连接拖慢整轮推送；
2. `_SCAN_CACHE` 无上限 —— 每个扫过的目标永久驻留；
3. 记忆落盘非原子 —— 进程中断会留下半个 JSON，重启后记忆全丢。
"""

import json

import pytest

from deepagent import chat_server


class _FakeWS:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.sent = []

    async def send_text(self, payload):
        if self.fail:
            raise RuntimeError("socket closed")
        self.sent.append(payload)


def test_broadcast_delivers_to_all_and_drops_dead_sockets():
    sid = "sess-broadcast"
    good1, good2, dead = _FakeWS(), _FakeWS(), _FakeWS(fail=True)
    chat_server._session_subs[sid] = {good1, good2, dead}

    import asyncio

    asyncio.run(chat_server._broadcast(sid, {"type": "progress", "round": 1}))

    assert len(good1.sent) == 1 and len(good2.sent) == 1
    assert dead not in chat_server._session_subs[sid]
    assert chat_server._session_events[sid][-1]["type"] == "progress"


def test_broadcast_without_subscribers_only_buffers():
    sid = "sess-no-sub"
    import asyncio

    asyncio.run(chat_server._broadcast(sid, {"type": "start"}))
    assert chat_server._session_events[sid] == [{"type": "start"}]


def test_scan_cache_is_capped_and_evicts_oldest():
    chat_server._SCAN_CACHE.clear()
    for i in range(chat_server._SCAN_CACHE_MAX + 6):
        chat_server._remember_scan(f"http://t{i}", [{"kind": "nuclei", "desc": str(i)}])

    assert len(chat_server._SCAN_CACHE) == chat_server._SCAN_CACHE_MAX
    assert "http://t0" not in chat_server._SCAN_CACHE
    assert f"http://t{chat_server._SCAN_CACHE_MAX + 5}" in chat_server._SCAN_CACHE


def test_session_memory_write_is_atomic(tmp_path, monkeypatch):
    monkeypatch.setattr(chat_server, "_SESSION_MEMORY_FILE", tmp_path / "memory.json")
    monkeypatch.setattr(
        chat_server, "_session_memory", {"s1": [{"goal": "g", "summary": "s", "findings": []}]}
    )

    chat_server._save_session_memory()

    data = json.loads((tmp_path / "memory.json").read_text(encoding="utf-8"))
    assert data["s1"][0]["goal"] == "g"
    assert not list(tmp_path.glob("*.tmp"))   # 临时文件已原子替换掉


def test_session_lock_makes_check_and_register_atomic():
    """检查"是否空闲"与登记任务必须在同一把锁里完成。

    旧实现两者之间隔着 `await send(start)` 等多次让出，两条 start 消息可以
    同时看到"空闲"，于是并发跑两个 agent。这里让第一个持锁协程在临界区里
    await，第二个必须等它登记完才看得到占用。
    """
    import asyncio

    sid = "sess-race"
    chat_server._running_tasks.pop(sid, None)
    observed = []

    async def first():
        async with chat_server._session_lock(sid):
            chat_server._running_tasks[sid] = asyncio.current_task()
            await asyncio.sleep(0.05)      # 模拟 start 发送等 await 点

    async def second():
        await asyncio.sleep(0.01)          # 确保 second 在 first 的临界区内到达
        async with chat_server._session_lock(sid):
            observed.append(sid in chat_server._running_tasks)

    asyncio.run(_gather(first(), second()))
    assert observed == [True]
    chat_server._running_tasks.pop(sid, None)


async def _gather(*aws):
    import asyncio
    return await asyncio.gather(*aws)


def test_release_task_does_not_clear_a_newer_registration():
    """旧任务迟到收尾时不能抹掉新任务的登记（否则又能并发挤进来第三个）。"""
    import asyncio

    sid = "sess-release"
    chat_server._running_tasks.clear()
    chat_server._running_agents.clear()

    async def scenario():
        old = asyncio.ensure_future(asyncio.sleep(0))
        new = asyncio.ensure_future(asyncio.sleep(0))
        chat_server._running_tasks[sid] = new
        chat_server._running_agents[sid] = "new-agent"

        chat_server._release_task(sid, old)
        kept = chat_server._running_tasks.get(sid) is new

        chat_server._release_task(sid, new)
        cleared = sid not in chat_server._running_tasks and sid not in chat_server._running_agents
        await asyncio.gather(old, new)
        return kept, cleared

    assert asyncio.run(scenario()) == (True, True)


def test_coerce_max_iterations_clamps_and_defaults():
    assert chat_server._coerce_max_iterations(20) == 20
    assert chat_server._coerce_max_iterations(999) == 50
    assert chat_server._coerce_max_iterations(0) == 1
    assert chat_server._coerce_max_iterations(3) == 3  # 显式 3 轮仍尊重用户
    assert chat_server._coerce_max_iterations("abc") == 8
    assert chat_server._coerce_max_iterations(None) == 8


def test_pick_scan_url_prefers_current_goal_over_history():
    """会话历史里的旧 URL 不能抢走本轮预扫目标（实测踩过：22031 被 20351 顶掉）。"""
    enriched = (
        "【本次会话历史记录（请结合上下文理解当前目标）】\n"
        "第1次提问 目标: http://old.example:20351/\n"
        "第1次提问 收尾概括: ...\n\n"
        "【当前目标】\nhttp://new.example:22031/"
    )
    assert (chat_server._pick_scan_url("http://new.example:22031/", enriched)
            == "http://new.example:22031/")
    # 当前输入没写 URL 时退回历史，保持旧行为
    assert (chat_server._pick_scan_url("扫一下这个站", enriched)
            == "http://old.example:20351/")
    assert chat_server._pick_scan_url("没有网址", "也没有") is None


def test_extract_target_url_accepts_schemeless_host():
    """用户只写 host:port 时也必须能预扫——否则前端看不到任何确定性扫描。

    实测踩过：输入 `node4.anna.nssnode.cn:23267`（没带 http://），
    旧实现返回 None，预扫整段被跳过。
    """
    f = chat_server._extract_target_url
    assert f("node4.anna.nssnode.cn:23267") == "http://node4.anna.nssnode.cn:23267"
    assert f("扫一下 node4.anna.nssnode.cn:23267 这个站") == "http://node4.anna.nssnode.cn:23267"
    # 末尾全角句号不是 URL 的一部分
    assert f("node7.anna.nssnode.cn:22031。") == "http://node7.anna.nssnode.cn:22031"
    # 带路径/查询串
    assert f("扫描 127.0.0.1:8099/index.php?a=1") == "http://127.0.0.1:8099/index.php?a=1"
    # 显式 scheme 优先，且剥掉句子标点与右括号
    assert f("target: [http://1.2.3.4:8080/app]") == "http://1.2.3.4:8080/app"
    # 文件名/普通单词不能被当主机名
    assert f("看一下 chat.html") is None
    assert f("没有网址") is None
