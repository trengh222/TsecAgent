"""评测框架：固定靶场集 + 固定 goal + 重复 N 次，输出可比的指标。

用法：
    python eval/run_eval.py                      # 跑 eval/targets.yaml 全部目标
    python eval/run_eval.py --only chanzhi-28935 --repeat 3
    python eval/run_eval.py --base-url http://127.0.0.1:8012 --tag baseline

每个目标每次运行（run）记录：
    成功与否、stop_reason、耗时、轮次、提问数、工具调用分布、
    tokens（按 planner/reflector/ste/refuter/summarizer 分类）、
    关键日志事件计数（surface 抽取失败、软404、框架探测、形状跳过…）

结果写到 eval/results/<时间戳>-<tag>.json 与同名 .md（汇总表）。
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

import websockets
import yaml

ROOT = Path(__file__).resolve().parent.parent          # langGraph/
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.cost import estimate, load_pricing  # noqa: E402
from eval.health import check as health_check  # noqa: E402

LOG_PATH = ROOT / "deepagent" / ".logs" / "chat_server.log"
RESULTS_DIR = Path(__file__).resolve().parent / "results"

# head 前缀 → 角色（planner/reflector/…），来源于各模块提示词首句
_ROLE_MARKERS = (
    ("planner", "安全评估工程师"),
    ("reflector", "严谨的渗透测试工程师"),
    ("ste", "提取可复用的 STE"),
    ("refuter", "对抗式"),
    ("summarizer", "生成最终总结报告"),
    ("directions", "判断是否需要排除任何测试方向"),
    ("scenario", "你是安全测试工程师"),
)

_USAGE_RE = re.compile(
    r"cache_hit_tok=(?P<cache>\d+).*?head=(?P<head>.*?) in_tok=(?P<in_tok>\d+)"
    r".*?out_tok=(?P<out_tok>\d+).*?prompt_chars=(?P<chars>\d+)"
)

# 关键事件（日志里出现即计数，用于观察流程是否走了该走的分支）
_EVENTS = (
    "surface_html_actions_failed",
    "framework_probe_done",
    "cred_spray_found",
    "auth_session_from_cred_spray",
    "post_login_enum_fetched",
    "questions_suppressed_after_cred_hit",
    "llm_questions_suppressed_after_cred_hit",
    "shape_repeat_skipped",
    "rounds_converged",
    "rounds_converge_suppressed",
    "planner_invalid_output",
    "duplicate_task_skipped",
    "blocked_by_scope",
)


def _role_of(head: str) -> str:
    for name, marker in _ROLE_MARKERS:
        if marker in head:
            return name
    return "other"


def _log_lines() -> int:
    try:
        with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as fh:
            return sum(1 for _ in fh)
    except FileNotFoundError:
        return 0


def _parse_log_delta(offset: int) -> dict:
    """解析从 offset 行开始的新日志：token 用量 + 关键事件计数。"""
    usage = {name: {"calls": 0, "in": 0, "out": 0, "cache": 0, "chars": 0}
             for name, _ in _ROLE_MARKERS}
    usage["other"] = {"calls": 0, "in": 0, "out": 0, "cache": 0, "chars": 0}
    events = {name: 0 for name in _EVENTS}
    try:
        with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh):
                if idx < offset:
                    continue
                if "llm_usage" in line:
                    m = _USAGE_RE.search(line)
                    if m:
                        role = _role_of(m.group("head"))
                        bucket = usage.setdefault(
                            role, {"calls": 0, "in": 0, "out": 0, "cache": 0, "chars": 0})
                        bucket["calls"] += 1
                        bucket["in"] += int(m.group("in_tok"))
                        bucket["out"] += int(m.group("out_tok"))
                        bucket["cache"] += int(m.group("cache"))
                        bucket["chars"] += int(m.group("chars"))
                for name in _EVENTS:
                    if name in line:
                        events[name] += 1
    except FileNotFoundError:
        pass
    return {"usage": usage, "events": events}


def _walk_tools(obj, out: list) -> None:
    if isinstance(obj, dict):
        if isinstance(obj.get("tool"), str):
            out.append(obj["tool"])
        for value in obj.values():
            _walk_tools(value, out)
    elif isinstance(obj, list):
        for value in obj:
            _walk_tools(value, out)


def _pick_answer(answers: dict, question: dict) -> str:
    kind = str(question.get("kind") or "generic")
    if kind in answers and answers[kind] is not None:
        return str(answers[kind])
    return str(answers.get("default") or "")


async def run_once(target: dict, base_ws: str, defaults: dict,
                   pricing: dict | None = None) -> dict:
    sid = f"ev-{target['id']}-{int(time.time() * 1000) % 100000}"
    url = f"{base_ws}/ws/{sid}"
    max_iter = int(target.get("max_iter") or defaults.get("max_iter") or 3)
    timeout = float(target.get("timeout") or defaults.get("timeout") or 900)
    goal = str(target.get("goal") or "").replace("{url}", str(target.get("url") or ""))
    answers = target.get("answers") or {}
    offset = _log_lines()
    started = time.time()

    tools: list[str] = []
    questions: list[dict] = []
    answered: list[str] = []
    dones: list[dict] = []
    max_round = 0
    interrupted = ""
    last_activity = time.time()

    try:
        # 服务端 LLM 调用是同步阻塞的（单轮可 10–20s），默认 ping_timeout=20s 会在
        # 长提示词轮次里误杀连接：2026-11-29 focus3 第 3 次就是这么断的。评测端放宽
        # 心跳，避免把"服务端卡了一下"统计成任务失败。
        async with websockets.connect(url, ping_interval=None,
                                      max_size=32 * 1024 * 1024) as ws:
            await ws.send(json.dumps({"type": "goal", "goal": goal,
                                      "max_iterations": max_iter,
                                      "thread_id": sid}, ensure_ascii=False))
            while True:
                if time.time() - started > timeout:
                    interrupted = "timeout"
                    break
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=30)
                except asyncio.TimeoutError:
                    # consent 通过后服务端会自动 deferred 续跑一次，中间可能长时间
                    # 没有事件；确认「已经收到 done 且 120s 无任何事件」才收工。
                    if dones and time.time() - last_activity > 120:
                        break
                    continue
                last_activity = time.time()
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8", "replace")
                event = json.loads(raw)
                _walk_tools(event, tools)
                etype = event.get("type")
                if isinstance(event.get("round"), int):
                    max_round = max(max_round, int(event["round"]))
                if etype == "question":
                    for q in (event.get("questions") or []):
                        if isinstance(q, dict):
                            questions.append(q)
                    # 服务端发完 question 会原地等回答（interaction_pause），本轮不会再有
                    # done；必须立刻回 answer，否则整次运行卡到 pause 超时。
                    # 一次可能来多个问题（Q1/Q2），暂停会等全部答案，所以逐个回答。
                    pending = [q for q in questions
                               if q.get("id") and str(q.get("id")) not in answered]
                    sent = False
                    for q in pending:
                        answer = _pick_answer(answers, q)
                        if not answer:
                            continue
                        await asyncio.sleep(1.0)
                        await ws.send(json.dumps(
                            {"type": "answer", "id": q.get("id"), "answer": answer},
                            ensure_ascii=False))
                        answered.append(str(q.get("id")))
                        sent = True
                    if sent:
                        continue
                elif etype == "done":
                    dones.append(event)
                    # 不要求拿 flag 的目标（如只校验框架识别流程）：一次 done 就算跑完，
                    # 不再自动回答后续问题——否则没有战果的靶场会"回答→续跑→再提问"
                    # 一直循环到 900s 超时（2026-11-30 frameworks-28940 实测）。
                    if not ((target.get("expect") or {}).get("artifact_regex")):
                        break
                    if str(event.get("stop_reason") or "") == "goal_achieved":
                        break
                    # 还有没回答的问题 → 逐个回答（与真实用户操作一致）
                    pending = [q for q in questions
                               if q.get("id") and str(q.get("id")) not in answered
                               and q.get("status") != "answered"]
                    sent = False
                    for q in pending:
                        answer = _pick_answer(answers, q)
                        if not answer:
                            continue
                        await asyncio.sleep(2.0)
                        await ws.send(json.dumps(
                            {"type": "answer", "id": q.get("id"), "answer": answer},
                            ensure_ascii=False))
                        answered.append(str(q.get("id")))
                        sent = True
                    if sent:
                        continue
                    # 不在这里 break：consent 批准后服务端会 deferred_consent_resume
                    # 续跑，首个 done 不是终态（2026-12-14 chanzhi 实测）。
                    # 后续由「done 后 120s 无事件」兜底退出。
                    continue
    except Exception as exc:  # 连接/协议异常也要记录下来，别让整批评测中断
        interrupted = f"error: {exc!r}"

    duration = round(time.time() - started, 1)
    last = dones[-1] if dones else {}
    artifact = (last.get("goal_artifact") or {}).get("token") or ""
    report = str(last.get("final_report") or "")
    stop = str(last.get("stop_reason") or "")
    expect = target.get("expect") or {}
    log = _parse_log_delta(offset)

    # 成功判据
    regex = expect.get("artifact_regex")
    ok = bool(dones)
    detail = []
    if interrupted:
        ok = False
        detail.append(interrupted)
    if regex:
        # 只认服务端确认的 artifact：报告文本可能把知识库里的占位符（NSSCTF{...}）
        # 或模型自己的猜测写进来，2026-11-29 focus2 第 1 次就因此被误判成读到 flag。
        hit = bool(re.search(regex, artifact))
        report_hit = bool(re.search(regex, report))
        ok = ok and hit
        detail.append(f"artifact={'Y' if hit else 'N'}")
        if report_hit and not hit:
            detail.append("report_only=Y(未采信)")
    for want in (expect.get("stop_any") or []):
        if want not in (stop,):
            ok = False
            detail.append(f"stop={stop or '-'}≠{want}")
    must_log = expect.get("must_log")
    if must_log:
        got = log["events"].get(must_log, 0) > 0
        ok = ok and got
        detail.append(f"{must_log}={'Y' if got else 'N'}")

    totals = {"in": 0, "out": 0, "cache": 0}
    for bucket in log["usage"].values():
        totals["in"] += bucket["in"]
        totals["out"] += bucket["out"]
        totals["cache"] += bucket["cache"]

    return {
        "target": target["id"],
        "session": sid,
        "ok": ok,
        "skipped": "",
        "detail": " ".join(detail),
        "stop_reason": stop,
        "artifact": artifact,
        "report_len": len(report),
        "duration": duration,
        "rounds": max_round,
        "questions": len(questions),
        "question_kinds": sorted({str(q.get("kind") or "generic") for q in questions}),
        "answers_sent": len(answered),
        "dones": len(dones),
        "tools": sorted(set(tools)),
        "tool_calls": len(tools),
        "tokens": totals,
        "cost": estimate(totals, pricing or {}),
        "usage_by_role": {k: v for k, v in log["usage"].items() if v["calls"]},
        "events": {k: v for k, v in log["events"].items() if v},
        "interrupted": interrupted,
    }


def _median(values: list) -> float:
    return float(statistics.median(values)) if values else 0.0


def summarize(runs: list[dict]) -> dict:
    by_target: dict[str, dict] = {}
    for run in runs:
        bucket = by_target.setdefault(run["target"], {"runs": []})
        bucket["runs"].append(run)
    summary = {}
    for target, bucket in by_target.items():
        rows = bucket["runs"]
        active = [r for r in rows if not r.get("skipped")]
        pass_n = sum(1 for r in rows if r["ok"])
        summary[target] = {
            "runs": len(rows),
            "pass": pass_n,
            "blocked": len(rows) - len(active),
            "pass_rate": round(pass_n / max(1, len(rows)), 3),
            "pass_rate_effective": round(
                sum(1 for r in active if r["ok"]) / max(1, len(active)), 3) if active else 0.0,
            "median_duration": _median([r["duration"] for r in active]),
            "median_rounds": _median([r["rounds"] for r in active]),
            "median_tool_calls": _median([r["tool_calls"] for r in active]),
            "median_cost": round(_median([r.get("cost", 0.0) for r in active]), 4),
            "median_tokens_in": _median([r["tokens"]["in"] for r in active]),
            "median_tokens_out": _median([r["tokens"]["out"] for r in active]),
            "median_cache_hit": _median([r["tokens"]["cache"] for r in active]),
            "avg_questions": round(
                sum(r["questions"] for r in active) / max(1, len(active)), 2) if active else 0.0,
            "stops": sorted({r["stop_reason"] or "-" for r in active}),
            "blocked_reasons": sorted({r["skipped"] for r in rows if r.get("skipped")}),
        }
    return summary


def write_report(payload: dict, tag: str) -> Path:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = RESULTS_DIR / f"{stamp}-{tag}.json"
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [f"# 评测结果 {stamp} ({tag})", "",
             f"base: `{payload['meta']['base_url']}`", "",
             "| 目标 | 通过 | 跳过 | 耗时(s) | 轮次 | 工具 | tokens in/out | 成本 | stop |",
             "|---|---|---|---|---|---|---|---|---|"]
    for target, s in payload["summary"].items():
        lines.append(
            f"| {target} | {s['pass']}/{s['runs']} | {s['blocked']} | "
            f"{s['median_duration']} | {s['median_rounds']} | {s['median_tool_calls']} | "
            f"{s['median_tokens_in']}/{s['median_tokens_out']} | "
            f"{s['median_cost']} {payload['meta'].get('currency', '')} | "
            f"{', '.join(s['stops']) or '-'} |")
    blocked = [s for s in payload["summary"].values() if s.get("blocked_reasons")]
    if blocked:
        reasons = sorted({r for s in blocked for r in s["blocked_reasons"]})
        lines += ["", f"> 有运行被跳过：{', '.join(reasons)}（基线不干净或实例不可达，"
                      "不计入能力失败；重置实例后重跑）。"]
    lines += ["", "## 逐次运行", ""]
    for run in payload["runs"]:
        if run.get("skipped"):
            lines.append(f"- **{run['target']}** SKIP({run['skipped']}) {run['detail']}")
            continue
        post = run.get("health_post") or {}
        post_note = f" post_dirty={post.get('dirty')}" if post.get("dirty") else ""
        lines.append(
            f"- **{run['target']}** {'PASS' if run['ok'] else 'FAIL'} "
            f"(`{run['session']}`) stop={run['stop_reason'] or '-'} "
            f"{run['duration']}s rounds={run['rounds']} q={run['questions']} "
            f"in/out={run['tokens']['in']}/{run['tokens']['out']} "
            f"cost={run.get('cost', 0)} tools={','.join(run['tools'])} "
            f"{run['detail']}{post_note}")
    md = out.with_suffix(".md")
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n结果: {out}\n汇总: {md}")
    return out


def _blocked_run(target: dict, reason: str, detail: str) -> dict:
    """实例不健康时占位，避免把「基线脏」记成能力失败。"""
    return {
        "target": target["id"], "session": "", "ok": False, "skipped": reason,
        "detail": detail, "stop_reason": "", "artifact": "", "report_len": 0,
        "duration": 0.0, "rounds": 0, "questions": 0, "question_kinds": [],
        "answers_sent": 0, "dones": 0, "tools": [], "tool_calls": 0,
        "tokens": {"in": 0, "out": 0, "cache": 0}, "cost": 0.0,
        "usage_by_role": {}, "events": {}, "interrupted": "",
    }


def _preflight(target: dict, wait_s: float) -> dict:
    """基线检查；wait_s>0 时轮询等待实例重置完成。"""
    got = health_check(target)
    if got.get("ok") is not False or wait_s <= 0:
        return got
    deadline = time.time() + wait_s
    while time.time() < deadline:
        print(f"[{target['id']}] 等待基线恢复（{got.get('reason')}）...", flush=True)
        time.sleep(5)
        got = health_check(target)
        if got.get("ok") is not False:
            return got
    return got


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", default=str(Path(__file__).resolve().parent / "targets.yaml"))
    ap.add_argument("--base-url", default="http://127.0.0.1:8012")
    ap.add_argument("--only", default="", help="只跑某个 target id")
    ap.add_argument("--repeat", type=int, default=0, help="覆盖 targets.yaml 的 repeat")
    ap.add_argument("--url", default="", help="覆盖选中目标的 url（配合 --only 换新实例）")
    ap.add_argument("--wait-clean", type=float, default=0.0,
                    help="基线不干净时最多等待几秒（等实例重置）")
    ap.add_argument("--no-health", action="store_true", help="跳过基线健康检查")
    ap.add_argument("--health-only", action="store_true",
                    help="只做基线健康检查，不跑 agent（确认实例干净/可重置）")
    ap.add_argument("--tag", default="baseline")
    args = ap.parse_args()

    conf = yaml.safe_load(Path(args.targets).read_text(encoding="utf-8")) or {}
    defaults = conf.get("defaults") or {}
    targets = [t for t in (conf.get("targets") or []) if isinstance(t, dict)]
    targets = [t for t in targets
               if t.get("enabled", True) or t.get("id") == args.only]
    if args.only:
        targets = [t for t in targets if t.get("id") == args.only]
        if args.url:
            for t in targets:
                t["url"] = args.url
    elif args.url:
        print("--url 只能配合 --only 使用（避免整批被指向同一实例）")
        return 2
    repeat = args.repeat or int(defaults.get("repeat") or 1)
    base_ws = args.base_url.replace("http://", "ws://").replace("https://", "wss://").rstrip("/")
    pricing = load_pricing()

    if not targets:
        print("没有可跑的目标")
        return 2

    if args.health_only:
        bad = 0
        for target in targets:
            got = _preflight(target, args.wait_clean)
            print(f"[{target['id']}] {got.get('detail')}", flush=True)
            if got.get("ok") is not True:
                bad += 1
        print(("全部实例干净" if not bad else f"{bad} 个实例不可用（脏/未启动），先重置再跑"))
        return 0 if not bad else 3

    runs = []
    for target in targets:
        pre = None
        if not args.no_health:
            pre = _preflight(target, args.wait_clean)
            if pre.get("ok") is not None:
                print(f"[{target['id']}] 基线检查: {pre['detail']}", flush=True)
        if pre and pre.get("ok") is False and target.get("require_clean", True):
            for _ in range(repeat):
                runs.append(_blocked_run(target, str(pre.get("reason")),
                                         str(pre.get("detail"))))
            print(f"[{target['id']}] SKIP {pre.get('reason')} {pre.get('detail')}", flush=True)
            continue
        for i in range(repeat):
            print(f"[{target['id']} {i + 1}/{repeat}] start ...", flush=True)
            run = await run_once(target, base_ws, defaults, pricing)
            if pre is not None:
                run["health_pre"] = {"status": pre.get("status"), "reason": pre.get("reason")}
            if not args.no_health and pre is not None:
                post = health_check(target)
                run["health_post"] = {"status": post.get("status"),
                                      "dirty": bool(post.get("dirty")),
                                      "reason": post.get("reason")}
            runs.append(run)
            print(f"[{target['id']} {i + 1}/{repeat}] {'PASS' if run['ok'] else 'FAIL'} "
                  f"{run['duration']}s rounds={run['rounds']} q={run['questions']} "
                  f"stop={run['stop_reason'] or '-'} in={run['tokens']['in']} "
                  f"out={run['tokens']['out']} cost={run['cost']} {run['detail']}", flush=True)

    payload = {
        "meta": {"base_url": args.base_url, "tag": args.tag, "repeat": repeat,
                 "currency": pricing.get("currency"),
                 "pricing": pricing,
                 "started": datetime.now().isoformat(timespec="seconds")},
        "runs": runs,
        "summary": summarize(runs),
    }
    write_report(payload, args.tag)
    active = [r for r in runs if not r.get("skipped")]
    return 0 if all(r["ok"] for r in active) and active else (3 if not active else 1)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
