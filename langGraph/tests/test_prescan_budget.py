"""预扫总预算的回归测试。

真实故障：目标上一个挂起的服务让 nuclei 卡住，`_run_prescan` 里
`asyncio.gather(...)` 会一直等（`return_exceptions=True` 只兜异常，不兜卡死），
`scan_start` 之后十几分钟没有任何 progress，用户只能干等或手动断开。

修复后两波各带硬预算，到点取消未完成的通道，用已完成的部分继续。
"""

import asyncio
import time

import pytest

from deepagent import chat_server


def _install_lanes(monkeypatch, overrides: dict) -> None:
    async def empty(*_args, **_kwargs):
        return []

    names = [
        "_run_nuclei_seeds", "_run_ffuf_seeds", "_run_httpx_seeds",
        "_run_katana_seeds", "_run_passive_seeds", "_run_subfinder_seeds",
        "_run_gau_seeds", "_run_naabu_ports", "_run_dnsx_seeds", "_run_nmap_seeds",
        # 以下通道会真发 HTTP / 起子进程（to_thread 不能被取消，会拖住 loop 关闭）→ 测试里必须打桩
        "_run_surface_inventory", "_run_dirsearch_seeds", "_run_js_seeds",
    ]
    for name in names:
        monkeypatch.setattr(chat_server, name, overrides.get(name, empty))


async def _never(*_args, **_kwargs):
    await asyncio.sleep(30)
    return []


def test_wave1_fast_lane_survives_hanging_lane(monkeypatch):
    seed = {"kind": "httpx", "url": "http://t", "desc": "200 长度 12"}

    async def fast_and_found(*_args, **_kwargs):
        return [seed]

    _install_lanes(monkeypatch, {"_run_httpx_seeds": fast_and_found,
                                 "_run_nuclei_seeds": _never})
    monkeypatch.setattr(chat_server, "_PRESCAN_BUDGET", 5.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE1", 0.4)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE2_MIN", 0.2)

    started = time.monotonic()
    seeds = asyncio.run(chat_server._run_prescan("http://192.0.2.10:8080"))
    elapsed = time.monotonic() - started

    assert elapsed < 5, f"预扫没有被预算截断，耗时 {elapsed:.1f}s"
    assert any(s.get("desc") == seed["desc"] for s in seeds)


def test_failing_lane_does_not_poison_others(monkeypatch):
    async def boom(*_args, **_kwargs):
        raise RuntimeError("nuclei crashed")

    async def found(*_args, **_kwargs):
        return [{"kind": "ffuf", "url": "http://t/admin", "desc": "admin 200"}]

    _install_lanes(monkeypatch, {"_run_nuclei_seeds": boom,
                                 "_run_ffuf_seeds": found})
    monkeypatch.setattr(chat_server, "_PRESCAN_BUDGET", 5.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE1", 2.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE2_MIN", 0.2)

    seeds = asyncio.run(chat_server._run_prescan("http://192.0.2.11:8080"))
    assert [s["kind"] for s in seeds] == ["ffuf"]


def test_deterministic_seeds_are_not_capped(monkeypatch):
    """目录/端点/JS 线索是枚举事实，不能因为"总量超过 30"被丢掉。"""

    async def directories(*_args, **_kwargs):
        return [{"kind": "directory", "desc": f"/p{i} [200]",
                 "evidence": f"len={i}", "covered": False} for i in range(45)]

    async def endpoints(*_args, **_kwargs):
        return [{"kind": "endpoint", "desc": f"端点: /api/x{i}（app.js）",
                 "evidence": "from=js:app.js", "covered": False} for i in range(45)]

    async def hypotheses(*_args, **_kwargs):
        return [{"kind": "cve-match", "desc": f"CVE-2020-{i:04d}",
                 "evidence": "", "covered": False} for i in range(100)]

    _install_lanes(monkeypatch, {"_run_dirsearch_seeds": directories,
                                 "_run_js_seeds": endpoints,
                                 "_run_nuclei_seeds": hypotheses})
    monkeypatch.setattr(chat_server, "_PRESCAN_BUDGET", 10.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE1", 5.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE2_MIN", 0.2)

    seeds = asyncio.run(chat_server._run_prescan("http://192.0.2.13:8080"))
    kinds = [s.get("kind") for s in seeds]
    assert kinds.count("directory") == 45, "dirsearch 命中被截断"
    assert kinds.count("endpoint") == 45, "JS 端点被截断"
    assert kinds.count("cve-match") == chat_server._PRESCAN_MAX_HYPOTHESES


def test_dedupe_uses_full_description(monkeypatch):
    """去重按完整 desc：共享 60 字符前缀但尾部不同的路径都得保留。"""

    async def directories(*_args, **_kwargs):
        prefix = "/a/very/long/shared/prefix/that/exceeds/sixty/characters/" * 2
        return [{"kind": "directory", "desc": f"/{prefix}alpha [200]",
                 "evidence": "", "covered": False},
                {"kind": "directory", "desc": f"/{prefix}beta [301]",
                 "evidence": "", "covered": False}]

    _install_lanes(monkeypatch, {"_run_dirsearch_seeds": directories})
    monkeypatch.setattr(chat_server, "_PRESCAN_BUDGET", 8.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE1", 4.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE2_MIN", 0.2)

    seeds = asyncio.run(chat_server._run_prescan("http://192.0.2.14:8080"))
    assert len([s for s in seeds if s.get("kind") == "directory"]) == 2


def test_wave2_hanging_nmap_is_cut_by_remaining_budget(monkeypatch):
    async def subdomains(*_args, **_kwargs):
        return [{"kind": "subdomain", "evidence": "a.example.com", "desc": "子域"}]

    async def dnsx(*_args, **_kwargs):
        return [{"kind": "dnsx", "evidence": "a.example.com -> 192.0.2.12", "desc": "解析"}]

    _install_lanes(monkeypatch, {"_run_subfinder_seeds": subdomains,
                                 "_run_dnsx_seeds": dnsx,
                                 "_run_nmap_seeds": _never})
    monkeypatch.setattr(chat_server, "_PRESCAN_BUDGET", 3.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE1", 1.0)
    monkeypatch.setattr(chat_server, "_PRESCAN_WAVE2_MIN", 0.3)

    started = time.monotonic()
    seeds = asyncio.run(chat_server._run_prescan("http://example.com:8080"))
    elapsed = time.monotonic() - started

    assert elapsed < 6, f"第二阶段没有被预算截断，耗时 {elapsed:.1f}s"
    kinds = {s.get("kind") for s in seeds}
    assert "dnsx" in kinds          # 快通道结果保留
    assert "nmap" not in kinds      # 卡住的通道被取消
