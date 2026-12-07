# -*- coding: utf-8 -*-
"""Layer 5 评测矩阵命令行。

    python -m eval.run_cases --case all          # 全部（含 agent 用例，约 6–10 分钟）
    python -m eval.run_cases --case fast         # 三个纯函数用例（秒级）
    python -m eval.run_cases --case stale-code   # 只跑运行时契约（约 60–90s）
    python -m eval.run_cases --case chanzhi-nohint
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import cases  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", default="fast")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.case == "all":
        names = cases.FAST_CASES + cases.SLOW_CASES
    elif args.case == "fast":
        names = cases.FAST_CASES
    elif args.case == "slow":
        names = cases.SLOW_CASES
    else:
        names = [args.case]

    results = {}
    for name in names:
        fn = cases.CASES.get(name)
        if not fn:
            print(f"[skip] unknown case: {name}")
            continue
        t0 = time.time()
        print(f"[run ] {name} ...", flush=True)
        try:
            r = fn()
        except Exception as exc:  # noqa: BLE001
            r = {"ok": False, "detail": f"exception: {type(exc).__name__}: {exc}",
                 "evidence": {}}
        r["seconds"] = round(time.time() - t0, 1)
        results[name] = r
        print(f"[{'PASS' if r['ok'] else 'FAIL'}] {name} ({r['seconds']}s): {r['detail']}")

    ok = all(r["ok"] for r in results.values())
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    print(f"\n{'ALL GREEN' if ok else 'FAILED'}: {sum(r['ok'] for r in results.values())}/{len(results)}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
