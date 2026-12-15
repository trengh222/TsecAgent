# -*- coding: utf-8 -*-
"""对本地 PHP 存储型反序列化靶场的端到端验证：写脏上报 → 冻结写链。

用法：python scripts/verify_store_guard.py
前置：php -S 127.0.0.1:28960 _labs/php_deser_28960/router.php
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from deepagent import confirm, gadget  # noqa: E402
from deepagent.mcp.executors.http_client import HttpClient  # noqa: E402

BASE = "http://127.0.0.1:28960"
LAB = ROOT / "_labs" / "php_deser_28960"
DATA = LAB / "datas.json"
USER = "jlkasdjljlkdaj"
PWD = "kljewjklq123"


def reset() -> None:
    subprocess.run(["php", "seed.php"], cwd=str(LAB), check=True,
                   stdout=subprocess.DEVNULL)


def digest() -> str:
    return hashlib.sha256(DATA.read_bytes()).hexdigest()[:16]


def main() -> int:
    fails = []
    reset()
    client = HttpClient()
    login = client.request("POST", BASE + "/api/login", session="auth",
                           json_body={"username": USER, "password": PWD},
                           timeout=10)
    print("login:", login.get("status"), login.get("ok"))
    base = client.request("GET", BASE + "/api/list", session="auth", timeout=10)
    print("baseline:", base.get("status"), len(base.get("text") or ""))
    row = json.loads(base["text"])["data"][0]

    # 1) 干净基线 + 合法 payload：应 confirmed，且不报写脏
    marker = "MKguard01"
    props = dict(row)
    props["name"] = "姓名" + marker
    payload = gadget.php_serialize_object("stdClass", props)
    r1 = confirm.confirm_deser(client, BASE + "/api/list", session="auth",
                               write_url=BASE + "/api/update", write_param="data",
                               payload=payload, marker=marker, timeout=10)
    print("clean-confirm:", r1.get("verdict"), "store_damaged=", r1.get("store_damaged"),
          "evidence=", str(r1.get("evidence"))[:80])
    if r1.get("verdict") != confirm.CONFIRMED:
        fails.append("干净基线的合法写入未 confirmed")
    if r1.get("store_damaged"):
        fails.append("干净基线被误判写脏")
    after = client.request("GET", BASE + "/api/list", session="auth", timeout=10)
    if marker not in (after.get("text") or ""):
        fails.append("回读响应里没有标记（确证证据不成立）")

    # 2) 故意写坏：garbage 入库 → 读取 500 → 必须上报 store_damaged
    reset()
    bad = confirm.confirm_deser(client, BASE + "/api/list", session="auth",
                                write_url=BASE + "/api/update", write_param="data",
                                payload="garbage", marker="MKbroken", timeout=10)
    print("broken-confirm:", bad.get("verdict"), "store_damaged=", bad.get("store_damaged"),
          "precondition=", bad.get("precondition"))
    if not bad.get("store_damaged"):
        fails.append("写坏基线后未上报 store_damaged")
    broken = client.request("GET", BASE + "/api/list", session="auth", timeout=10)
    print("after-broken:", broken.get("status"), str(broken.get("text"))[:60])
    if broken.get("status") != 500:
        fails.append("目标没有被写坏（靶场前置不成立）")

    # 3) 冻结：store_dirty 后 confirm 必须零写入
    before = digest()
    frozen = confirm.confirm_deser(client, BASE + "/api/list", session="auth",
                                   write_url=BASE + "/api/update", write_param="data",
                                   payload=payload, marker="MKfrozen", freeze=True,
                                   timeout=10)
    print("frozen:", frozen.get("verdict"), "precondition=", frozen.get("precondition"))
    if frozen.get("precondition") != "store_dirty_frozen":
        fails.append("冻结态没有返回 store_dirty_frozen")
    if digest() != before:
        fails.append("冻结态仍然写了数据表")

    # 4) 执行层钩子：把 damaged 结果喂给 _note_store_health 应置 store_dirty 且预算归零
    from types import SimpleNamespace
    from deepagent.nodes import executor as ex
    planner = SimpleNamespace(store_dirty=False, deser_write_budget=3, store_writes=0,
                              deser_confirmed=False)
    ex._note_store_health(planner, "confirm_deser", bad)
    if not planner.store_dirty or planner.deser_write_budget != 0:
        fails.append("_note_store_health 未熔断")
    guard = ex._stored_sink_write_guard(
        {"tool": "http_request", "arguments": {"method": "POST", "url": BASE + "/api/update"}},
        planner)
    if not guard:
        fails.append("写守卫在 store_dirty 后未拦截")

    print("\nRESULT:", "PASS" if not fails else "FAIL")
    for f in fails:
        print(" -", f)
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
