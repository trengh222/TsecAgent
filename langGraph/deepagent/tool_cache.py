# -*- coding: utf-8 -*-
"""只读工具的跨轮结果缓存（运行时性能优化）。

为什么需要：
    executor 每轮都会重新跑 `verify_session` / `http_surface` / 同一批 GET 请求，
    实测 3 轮跑测里 `http_request` 19 次、`verify_session` 4 次、`http_surface` 3 次，
    大量请求只是重复确认同一状态。缓存能把这些重复打掉。

安全边界：
    - 只缓存"只读"工具（GET/HEAD，无写副作用）。
    - 只缓存成功结果；失败不缓存（失败可能瞬时，缓存会把错误放大）。
    - TTL 120s；登录/会话变化（`auth_session` 变化）时由 executor 整体清空。
    - 带 payload / 写方法的请求一律不缓存。
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, Optional, Tuple

TTL_SECONDS = 120.0

_READONLY_TOOLS = {
    "http_request", "http_surface", "verify_session", "enumerate_actions",
    "known_chain", "probe_param", "filter_profile", "http_history",
    "http_history_detail",
}
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

_STORE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_STATS = {"hit": 0, "miss": 0, "evicted": 0}


def _args_method(args: Dict[str, Any]) -> str:
    m = str((args or {}).get("method") or "GET").upper()
    return m


def cacheable(tool: str, task: Dict[str, Any]) -> bool:
    """判断一次工具调用是否可缓存（只读 + 无参数字载荷）。"""
    if str(tool) not in _READONLY_TOOLS:
        return False
    args = task.get("arguments") if isinstance(task.get("arguments"), dict) else {}
    if _args_method(args) in _WRITE_METHODS:
        return False
    # 带数据体的调用可能触发服务端写入，不缓存
    if any(k in args for k in ("payload", "body", "data", "post_data")):
        return False
    return True


def key(tool: str, task: Dict[str, Any]) -> str:
    args = task.get("arguments") if isinstance(task.get("arguments"), dict) else {}
    try:
        canon = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:  # noqa: BLE001
        canon = str(sorted(args.items()))
    return f"{tool}|{canon}"


def get(cache_key: str) -> Optional[Dict[str, Any]]:
    item = _STORE.get(cache_key)
    if not item:
        _STATS["miss"] += 1
        return None
    ts, payload = item
    if time.monotonic() - ts > TTL_SECONDS:
        _STORE.pop(cache_key, None)
        _STATS["evicted"] += 1
        _STATS["miss"] += 1
        return None
    _STATS["hit"] += 1
    return dict(payload)


def put(cache_key: str, result: Dict[str, Any], allow_failure: bool = False) -> None:
    if not isinstance(result, dict):
        return
    if not result.get("success") and not allow_failure:
        return
    # 结果体积过大（附件/文件内容）不缓存，避免内存膨胀
    try:
        size = len(json.dumps(result, ensure_ascii=False, default=str))
    except Exception:  # noqa: BLE001
        return
    if size > 200_000:
        return
    _STORE[cache_key] = (time.monotonic(), dict(result))


def invalidate() -> None:
    _STORE.clear()


def stats() -> Dict[str, int]:
    return dict(_STATS)


def reset_stats() -> None:
    for k in _STATS:
        _STATS[k] = 0
