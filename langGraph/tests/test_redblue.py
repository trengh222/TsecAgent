"""红蓝裁决单测（P3）。

只测纯逻辑：run_tool 用桩函数，不碰网络/工具执行器。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deepagent import finding as F  # noqa: E402
from deepagent import redblue  # noqa: E402


def _confirmed(**over):
    base = {
        "ok": True,
        "verdict": "confirmed",
        "vuln_type": "file_read",
        "url": "http://t.local/admin.php?m=ui&f=downloadtheme",
        "param": "theme",
        "value": "/flag",
        "evidence": "命中目标物：NSSCTF{demo-flag}",
        "probe": "theme=L2ZsYWc=",
        "precondition": "session_missing",
        "rows": [{"url": "http://t.local/admin.php?m=ui&f=downloadtheme&theme=/flag",
                  "status": 200, "len": 45}],
    }
    base.update(over)
    return base


def _finding():
    fp = F.from_confirm(_confirmed(), round_no=1)
    assert fp is not None and fp.reportable()
    return fp


def _run_script(script):
    calls = []

    async def run_tool(tool, args):
        calls.append((tool, dict(args)))
        key = (tool, args.get("session", ""), args.get("value", ""), args.get("filename", ""))
        for pat, out in script.items():
            if pat(calls, tool, args):
                return out
        return {"ok": True, "verdict": "inconclusive"}

    return run_tool, calls


def test_red_failure_refutes():
    async def run_tool(tool, args):
        return {"ok": True, "verdict": "refuted"}

    fp = asyncio.run(redblue.adjudicate(_finding(), tool="confirm_file_read",
                                        arguments={"url": "http://t.local/x", "param": "theme",
                                                   "value": "/flag", "session": "auth"},
                                        run_tool=run_tool))
    assert fp.status == F.STATUS_REFUTED and fp.confidence == F.L4
    assert fp.verification[-1]["engine"] == "redblue.red"


def test_red_inconclusive_keeps_status():
    """环境问题（登录页/会话过期）不能当证伪。"""
    async def run_tool(tool, args):
        return {"ok": True, "verdict": "inconclusive"}

    fp = asyncio.run(redblue.adjudicate(_finding(), tool="confirm_file_read",
                                        arguments={"url": "http://t.local/x", "param": "theme",
                                                   "value": "/flag", "session": "auth"},
                                        run_tool=run_tool))
    assert fp.status == F.STATUS_CONFIRMED and fp.confidence == F.L1
    assert fp.provenance["redblue"]["verdict"] == "INCONCLUSIVE"


def test_decoy_confirmed_downgrades():
    run_tool, calls = _run_script({
        lambda c, t, a: len(c) == 1: _confirmed(),
        lambda c, t, a: str(a.get("value") or "").find(redblue.DECOY) >= 0: _confirmed(value="x"),
    })
    fp = asyncio.run(redblue.adjudicate(_finding(), tool="confirm_file_read",
                                        arguments={"url": "http://t.local/x", "param": "theme",
                                                   "value": "/flag", "session": "auth"},
                                        run_tool=run_tool))
    assert len(calls) == 2
    assert fp.status == F.STATUS_SURVIVED and fp.confidence == F.L2
    assert any(v.get("engine") == "redblue.decoy" and v.get("ok") for v in fp.verification)


def test_anon_confirmed_downgrades_session_claim():
    async def run_tool(tool, args):
        if str(args.get("value") or "").find(redblue.DECOY) >= 0:
            return {"ok": True, "verdict": "refuted"}
        if not args.get("session"):
            return _confirmed(precondition="")
        return _confirmed()

    fp = asyncio.run(redblue.adjudicate(_finding(), tool="confirm_file_read",
                                        arguments={"url": "http://t.local/x", "param": "theme",
                                                   "value": "/flag", "session": "auth"},
                                        run_tool=run_tool))
    assert fp.status == F.STATUS_SURVIVED and fp.confidence == F.L2
    assert any(v.get("engine") == "redblue.anon" and v.get("ok") for v in fp.verification)


def test_all_checks_pass_keeps_l1():
    async def run_tool(tool, args):
        if str(args.get("value") or "").find(redblue.DECOY) >= 0:
            return {"ok": True, "verdict": "refuted"}
        if not args.get("session"):
            return {"ok": True, "verdict": "inconclusive"}
        return _confirmed()

    fp = asyncio.run(redblue.adjudicate(_finding(), tool="confirm_file_read",
                                        arguments={"url": "http://t.local/x", "param": "theme",
                                                   "value": "/flag", "session": "auth"},
                                        run_tool=run_tool))
    assert fp.status == F.STATUS_CONFIRMED and fp.confidence == F.L1
    assert fp.provenance["redblue"]["verdict"] == "SURVIVED"


def test_unknown_tool_unchanged():
    fp = _finding()

    async def run_tool(tool, args):  # pragma: no cover - 不应被调用
        raise AssertionError("should not run")

    same = asyncio.run(redblue.adjudicate(fp, tool="http_request", arguments={},
                                          run_tool=run_tool))
    assert same is fp and same.status == F.STATUS_CONFIRMED


def test_rb_run_tool_unwraps_meta_output():
    """executor._rb_run_tool 要把 meta_executor 的 output 拆成工具原始返回。"""
    from deepagent.nodes.executor import ExecutorMixin

    class Dummy(ExecutorMixin):
        class meta_executor:  # noqa: N801
            @staticmethod
            async def execute(task):
                return {"success": True, "output": '{"verdict": "confirmed", "ok": true}'}

    got = asyncio.run(Dummy()._rb_run_tool("confirm_file_read", {"url": "x"}))
    assert got.get("verdict") == "confirmed" and got.get("ok") is True
