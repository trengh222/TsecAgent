"""零提示实网测试客户端：只给 URL，观察 agent 的发现与利用过程。

用法：python live_client.py [goal] [max_iterations]
产物：live_client.jsonl（逐事件全量记录）、live_client.out（人类可读摘要）
"""
import asyncio
import json
import sys
import time

import websockets

GOAL = sys.argv[1] if len(sys.argv) > 1 else "http://node7.anna.nssnode.cn:20351/"
MAX_ITER = int(sys.argv[2]) if len(sys.argv) > 2 else 6
SESSION = sys.argv[3] if len(sys.argv) > 3 else "live-test"
THREAD = SESSION
URL = f"ws://127.0.0.1:8010/ws/{SESSION}"
LOG = "live_client.jsonl"
OUT = "live_client.out"
HARD_TIMEOUT = 2700.0


def brief(event: dict) -> str:
    t = event.get("type")
    if t == "scan_start":
        return f"scan_start target={event.get('target')}"
    if t == "scan_seeds":
        items = event.get("seeds") or event.get("items") or []
        return f"scan_seeds n={len(items)} " + " | ".join(
            f"{i.get('kind')}:{(i.get('desc') or '')[:70]}" for i in items[:6]
        )
    if t == "progress":
        parts = [f"node={event.get('node')}", f"round={event.get('round')}"]
        tasks = event.get("tasks") or []
        if tasks:
            parts.append("tasks=" + "; ".join(
                f"{x.get('tool')}({(x.get('description') or '')[:40]})" for x in tasks[:5]
            ))
        if event.get("finding_level"):
            parts.append(f"level={event.get('finding_level')}")
        if event.get("vuln_focus"):
            parts.append(f"focus={event.get('vuln_focus')}")
        if event.get("summary"):
            parts.append("sum=" + str(event.get("summary"))[:300].replace("\n", " "))
        if event.get("key_findings"):
            parts.append("findings=" + json.dumps(event["key_findings"], ensure_ascii=False)[:300])
        return " ".join(parts)
    if t == "test_plan":
        plan = event.get("plan") or {}
        dirs = plan.get("directions") or []
        return (f"test_plan round={event.get('round')}/{event.get('total_rounds')} "
                f"dirs={len(dirs)} " + "; ".join(str(d.get("direction")) for d in dirs[:6]))
    if t == "question":
        qs = event.get("questions") or []
        return "question " + " | ".join(
            f"{q.get('id')}: {(q.get('question') or '')[:80]}" for q in qs[:4])
    if t in ("answer_ack", "answer_saved"):
        return f"{t} id={event.get('id')}"
    if t == "done":
        return ("done stop_reason=" + str(event.get("stop_reason") or "") +
                " summary=" + str(event.get("summary"))[:400].replace("\n", " "))
    if t == "error":
        return "error " + str(event.get("message"))[:300]
    return t or "?"


async def main() -> None:
    t0 = time.time()
    out = open(OUT, "a", encoding="utf-8")
    log = open(LOG, "a", encoding="utf-8")

    def emit(line: str) -> None:
        stamped = f"[{time.time() - t0:7.1f}s] {line}"
        print(stamped, flush=True)
        out.write(stamped + "\n")
        out.flush()

    emit(f"connect {URL} goal={GOAL} max_iterations={MAX_ITER}")
    async with websockets.connect(URL, ping_interval=20, max_size=16 * 1024 * 1024) as ws:
        await ws.send(json.dumps({
            "type": "goal", "goal": GOAL,
            "max_iterations": MAX_ITER, "thread_id": THREAD,
        }, ensure_ascii=False))
        while True:
            raw = await asyncio.wait_for(ws.recv(), timeout=HARD_TIMEOUT)
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", "replace")
            event = json.loads(raw)
            log.write(json.dumps({"_t": round(time.time() - t0, 1), "evt": event},
                                 ensure_ascii=False) + "\n")
            log.flush()
            emit(brief(event))
            if event.get("type") in ("done",):
                emit("=== DONE ===")
                break
    out.close()
    log.close()


asyncio.run(main())
