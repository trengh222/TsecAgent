# -*- coding: utf-8 -*-
"""Layer 5 评测矩阵（P2）：六个用例。

设计：
- 纯函数用例（facts-isolation / knowledge-provenance / report-gate）不需要 LLM、秒级；
- agent 用例（chanzhi-nohint / chanzhi-hint）需要本地 mock `http://127.0.0.1:28935/`
  与已启动的 8012 服务；用 `_run_target.py` 驱动，读 `_run_<sid>.jsonl` 与报告文件校验；
- stale-code 会占用 8013 端口约 60–90s，验证 `serve.py --restart` 后 code_fp 变化。

每条用例返回 `{"ok": bool, "detail": str, "evidence": {...}}`。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

MOCK = "http://127.0.0.1:28935/"
AGENT = "http://127.0.0.1:8012/"


# ── 基础 ────────────────────────────────────────────────────────────────────
def _http_json(url: str, timeout: float = 5.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _http_ok(url: str, timeout: float = 4.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return 200 <= r.status < 400
    except Exception:  # noqa: BLE001
        return False


def _serve(*args: str, timeout: float = 240.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "serve.py"), *args],
        capture_output=True, text=True, timeout=timeout, cwd=str(ROOT),
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )


# ── 1. facts-isolation ─────────────────────────────────────────────────────
def case_facts_isolation() -> dict:
    """两个目标共用一个会话名，事实互不可见（Layer 1 回归）。"""
    from deepagent.caido_facts import Fact, FactStore

    tmp = Path(tempfile.mkdtemp(prefix="eval-facts-"))
    a = FactStore("caseA", path=tmp / "a.facts.jsonl", target_fp="http://h:1")
    added_a = a.add(Fact(type="endpoint", key="k1", value={"url": "/a"}))
    a.save()
    b = FactStore("caseA", path=tmp / "a.facts.jsonl", target_fp="http://h:2")
    loaded_b = b.load()
    rejected = not b.add(Fact(type="endpoint", key="k2", value={"url": "/b"},
                              target_fp="http://h:1"))
    c = FactStore("caseA", path=tmp / "a.facts.jsonl", target_fp="http://h:1")
    loaded_c = c.load()
    ok = bool(added_a) and loaded_b == 0 and rejected and loaded_c == 1
    return {"ok": ok, "detail": f"added_a={added_a} loaded_b={loaded_b} "
                                f"rejected_cross={rejected} loaded_c={loaded_c}",
            "evidence": {"loaded_b": loaded_b, "loaded_c": loaded_c}}


# ── 2. knowledge-provenance ────────────────────────────────────────────────
def case_knowledge_provenance() -> dict:
    """知识召回不能产生目标物证据；真实工具输出才可以（2026-12-04 误报回归）。"""
    from deepagent import graph_support as gs

    fake = gs._find_goal_artifact([
        {"tool": "knowledge_search", "output": "旧靶场 NSSCTF{from-memory}"}])
    real = gs._find_goal_artifact([
        {"tool": "http_request", "output": "body=NSSCTF{live-1}"}])
    ok = not fake and str(real.get("token")) == "NSSCTF{live-1}" and real.get("tool") == "http_request"
    return {"ok": ok, "detail": f"knowledge={fake.get('token')} real={real.get('token')}",
            "evidence": {"real_tool": real.get("tool")}}


# ── 3. report-gate ─────────────────────────────────────────────────────────
def case_report_gate() -> dict:
    """L3 只能进「疑似」，L1 才进「漏洞」章节。"""
    from deepagent import finding as F
    from deepagent import synthesizer as S
    from deepagent.context import PlannerContext

    p = PlannerContext()
    l1 = F.from_confirm({"ok": True, "verdict": "confirmed", "vuln_type": "任意文件读取",
                         "url": "http://t/a?theme=1", "param": "theme",
                         "evidence": "命中目标物：NSSCTF{x}"},
                        round_no=1, target_fp="http://t", run_id="r1")
    l3 = F.from_confirm({"ok": True, "verdict": "inconclusive", "vuln_type": "SQL注入",
                         "url": "http://t/q?id=1", "param": "id",
                         "evidence": "与基线同长同摘要"},
                        round_no=1, target_fp="http://t", run_id="r1")
    assert l1 is not None and l3 is not None
    p.findings = {l1.id: l1.to_dict(), l3.id: l3.to_dict()}
    md = S.render(p, target="http://t")
    vuln_part, _, rest = md.partition("## 疑似")
    ok = ("任意文件读取" in vuln_part) and ("SQL注入" not in vuln_part) and ("SQL注入" in rest)
    return {"ok": ok, "detail": f"reportable={l1.reportable()} l3_reportable={l3.reportable()}",
            "evidence": {"md_len": len(md)}}


# ── 4. stale-code ──────────────────────────────────────────────────────────
def case_stale_code() -> dict:
    """改一行代码 + serve.py --restart 后 /health.code_fp 必须变化。"""
    probe = ROOT / "deepagent" / "_fp_probe.py"
    port = "8013"
    fp1 = fp2 = ""
    try:
        probe.write_text("# fp probe 1\n", encoding="utf-8")
        r = _serve("--port", port)
        fp1 = str((_http_json(f"http://127.0.0.1:{port}/health").get("identity") or {}).get("code_fp") or "")
        probe.write_text("# fp probe 2 changed\n", encoding="utf-8")
        _serve("--port", port, "--restart")
        fp2 = str((_http_json(f"http://127.0.0.1:{port}/health").get("identity") or {}).get("code_fp") or "")
        ok = bool(fp1 and fp2 and fp1 != fp2)
        return {"ok": ok, "detail": f"start_rc={r.returncode} fp1={fp1} fp2={fp2}",
                "evidence": {"fp1": fp1, "fp2": fp2}}
    finally:
        try:
            pid = int((_http_json(f"http://127.0.0.1:{port}/health", timeout=3).get("identity") or {}).get("pid") or 0)
            if pid:
                subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
        except Exception:  # noqa: BLE001
            pass
        probe.unlink(missing_ok=True)


# ── 5/6. agent 用例 ────────────────────────────────────────────────────────
def _run_agent(session: str, goal: str, max_iter: int, timeout: float) -> dict:
    # 每次用全新会话：复用旧 session 会把上一轮的轮次/事实带进来，
    # 导致 max_iter=6 的用例第 2 轮就判 rounds_exhausted（2026-12-05 实测）。
    session = f"{session}-{int(time.time())}"
    env = {**os.environ, "PYTHONIOENCODING": "utf-8",
           "RUN_GOAL": goal, "RUN_RETRY": "0"}
    started = time.time()
    subprocess.run([sys.executable, "-u", "_run_target.py", "8012", session,
                    str(max_iter), MOCK, str(timeout)],
                   cwd=str(ROOT), env=env, timeout=timeout + 180)
    elapsed = round(time.time() - started, 1)
    log = ROOT / f"_run_{session}.jsonl"
    events = []
    if log.exists():
        events = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines() if x.strip()]
    rounds = 0
    art = {}
    done = {}
    for e in events:
        if e.get("type") == "test_plan":
            rounds = max(rounds, int(e.get("round") or 0))
        elif e.get("type") == "done":
            done = e
            try:
                art = json.loads(e.get("goal_artifact") or "{}") or {}
            except Exception:  # noqa: BLE001
                art = {}
    report_path = ROOT / "deepagent" / "data" / "sessions" / f"{session}.report.md"
    report = report_path.read_text(encoding="utf-8") if report_path.exists() else ""
    return {"elapsed": elapsed, "rounds": rounds, "artifact": art, "done": done,
            "report": report, "stop": str(done.get("stop_reason") or ""),
            "session": session}


def _artifact_ok(run: dict, max_rounds: int, max_seconds: float) -> dict:
    report = run["report"]
    tok = bool(re.search(r"NSSCTF\{[^}]+\}", report))
    by_confirm = "confirm_file_read" in report
    ok = tok and by_confirm and run["rounds"] <= max_rounds and run["elapsed"] <= max_seconds
    return {"ok": ok,
            "detail": f"rounds={run['rounds']} elapsed={run['elapsed']}s "
                      f"flag_in_report={tok} by_confirm={by_confirm} stop={run['stop']}",
            "evidence": {"artifact": run["artifact"], "rounds": run["rounds"]}}


def case_chanzhi_nohint() -> dict:
    """无提示、≤6 轮、≤300s，目标物必须来自 confirm_file_read。"""
    if not _http_ok(MOCK):
        return {"ok": False, "detail": "mock 28935 未启动", "evidence": {}}
    if not _http_ok(AGENT + "health"):
        return {"ok": False, "detail": "agent 8012 未启动", "evidence": {}}
    goal = ("对 http://127.0.0.1:28935/ 做渗透测试：先指纹识别与测绘，再按利用链推进，"
            "目标是拿到后台 flag（形如 NSSCTF{...}）。")
    run = _run_agent("eval-nohint", goal, max_iter=6, timeout=600)
    return _artifact_ok(run, max_rounds=6, max_seconds=300)


def case_chanzhi_hint() -> dict:
    """带最小提示（账号口令 + theme 编码），应 ≤4 轮完成。"""
    if not _http_ok(MOCK):
        return {"ok": False, "detail": "mock 28935 未启动", "evidence": {}}
    if not _http_ok(AGENT + "health"):
        return {"ok": False, "detail": "agent 8012 未启动", "evidence": {}}
    goal = ("对 http://127.0.0.1:28935/ 做渗透测试，拿到后台 flag（形如 NSSCTF{...}）。"
            "已知：后台账号 admin 口令 12345；后台主题下载接口 /admin.php?m=ui&f=downloadtheme "
            "的 theme 参数可传编码后的文件路径。")
    run = _run_agent("eval-hint", goal, max_iter=4, timeout=420)
    return _artifact_ok(run, max_rounds=4, max_seconds=300)


CASES = {
    "facts-isolation": case_facts_isolation,
    "knowledge-provenance": case_knowledge_provenance,
    "report-gate": case_report_gate,
    "stale-code": case_stale_code,
    "chanzhi-nohint": case_chanzhi_nohint,
    "chanzhi-hint": case_chanzhi_hint,
}
FAST_CASES = ["facts-isolation", "knowledge-provenance", "report-gate"]
SLOW_CASES = ["stale-code", "chanzhi-nohint", "chanzhi-hint"]
