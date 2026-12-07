"""对比两份评测结果：通过率 / 耗时 / tokens / 提问数 / 轮次的差值。

用法：
    python eval/compare.py eval/results/<old>.json eval/results/<new>.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def load(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def fmt(value, digits: int = 1) -> str:
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    old, new = load(sys.argv[1]), load(sys.argv[2])
    o_sum, n_sum = old.get("summary") or {}, new.get("summary") or {}
    targets = sorted(set(o_sum) | set(n_sum))
    print(f"baseline: {sys.argv[1]}  ({old.get('meta', {}).get('tag')})")
    print(f"candidate: {sys.argv[2]}  ({new.get('meta', {}).get('tag')})\n")
    print("| 目标 | 通过率 old→new | 耗时(s) | tokens in | tokens out | cache | 提问 | 轮次 |")
    print("|---|---|---|---|---|---|---|---|")
    for target in targets:
        o = o_sum.get(target, {})
        n = n_sum.get(target, {})
        def pair(key):
            return f"{fmt(o.get(key, 0))} → {fmt(n.get(key, 0))}"
        print(f"| {target} | {o.get('pass_rate', 0)} → {n.get('pass_rate', 0)} | "
              f"{pair('median_duration')} | {pair('median_tokens_in')} | "
              f"{pair('median_tokens_out')} | {pair('median_cache_hit')} | "
              f"{pair('avg_questions')} | {pair('median_rounds')} |")
    print()
    for target in targets:
        o, n = o_sum.get(target, {}), n_sum.get(target, {})
        if o.get("pass_rate", 0) < n.get("pass_rate", 0):
            print(f"[+] {target}: 通过率提升 {o.get('pass_rate')} → {n.get('pass_rate')}")
        elif o.get("pass_rate", 0) > n.get("pass_rate", 0):
            print(f"[-] {target}: 通过率下降 {o.get('pass_rate')} → {n.get('pass_rate')}")
        else:
            print(f"[=] {target}: 通过率持平 {n.get('pass_rate')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
