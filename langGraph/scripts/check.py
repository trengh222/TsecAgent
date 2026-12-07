# -*- coding: utf-8 -*-
"""CI 入口：pytest 快速回归 + Layer 5 评测冒烟。

    python scripts/check.py              # pytest（全量）+ 评测纯函数用例
    python scripts/check.py --slow       # 额外跑 stale-code / 两个 agent 用例（需要 28935/8012）
    python scripts/check.py --pytest-only
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(cmd: list[str], **kw) -> int:
    print("$", " ".join(cmd), flush=True)
    return subprocess.call(cmd, cwd=str(ROOT), **kw)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slow", action="store_true")
    ap.add_argument("--pytest-only", action="store_true")
    args = ap.parse_args()

    rc = _run([sys.executable, "-m", "pytest", "tests", "-q", "--no-header"])
    if rc != 0:
        print(f"[FAIL] pytest rc={rc}")
        return rc
    if args.pytest_only:
        return 0

    case = "all" if args.slow else "fast"
    rc = _run([sys.executable, "-m", "eval.run_cases", "--case", case])
    print(f"[{'PASS' if rc == 0 else 'FAIL'}] eval --case {case} rc={rc}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
