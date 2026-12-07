# -*- coding: utf-8 -*-
"""事件流落盘：把 WS 事件按会话追加到 <sid>.events.jsonl，供刷新/重启后回放。

设计要点：
- 只落"可重放"的事件（跳过 pong/delta——delta 只是流式打字效果，最终文本在 done 里）；
- 每行一条 {"seq": n, "ts": 1723..., "event": {...}}，seq 单调递增，前端按 since 增量拉取；
- 读取时容错：坏行跳过；文件超过 _MAX_BYTES 时由 rotate 收缩（保留末尾一半）。
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_SKIP_TYPES = {"pong", "delta"}
_MAX_BYTES = 8 * 1024 * 1024  # 单会话事件文件上限，超出后保留末尾一半
_LOCK = threading.Lock()
_SEQ: Dict[str, int] = {}


def _dir() -> Path:
    d = Path(__file__).resolve().parent / "data" / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _safe(session_id: str) -> str:
    keep = [c for c in str(session_id or "") if c.isalnum() or c in "-_."]
    return ("".join(keep) or "default")[:80]


def path_for(session_id: str) -> Path:
    return _dir() / f"{_safe(session_id)}.events.jsonl"


def _next_seq(session_id: str) -> int:
    cur = _SEQ.get(session_id)
    if cur is None:
        cur = last_seq(session_id)
    cur += 1
    _SEQ[session_id] = cur
    return cur


def append(session_id: str, event: Dict[str, Any]) -> Optional[int]:
    """追加一条事件，返回 seq；被跳过或失败返回 None。"""
    if not isinstance(event, dict):
        return None
    if str(event.get("type") or "") in _SKIP_TYPES:
        return None
    p = path_for(session_id)
    try:
        with _LOCK:
            seq = _next_seq(session_id)
            rec = {"seq": seq, "ts": round(time.time(), 3), "event": event}
            line = json.dumps(rec, ensure_ascii=False) + "\n"
            with open(p, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
            _maybe_rotate(p)
        return seq
    except Exception as e:  # noqa: BLE001
        logger.warning("event_log_append_failed session=%s error=%s", session_id, str(e)[:120])
        return None


def _maybe_rotate(p: Path) -> None:
    try:
        if p.stat().st_size <= _MAX_BYTES:
            return
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        keep = lines[len(lines) // 2:]
        p.write_text("\n".join(keep) + "\n", encoding="utf-8", newline="\n")
    except Exception:  # noqa: BLE001
        pass


def read(session_id: str, since: int = 0, limit: int = 4000) -> List[Dict[str, Any]]:
    """读回事件（seq > since），返回 event 列表；坏行跳过。"""
    p = path_for(session_id)
    if not p.exists():
        return []
    out: List[Dict[str, Any]] = []
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:  # noqa: BLE001
                    continue
                if int(rec.get("seq") or 0) <= since:
                    continue
                ev = rec.get("event")
                if isinstance(ev, dict):
                    ev.setdefault("_seq", rec.get("seq"))
                    out.append(ev)
                if len(out) >= limit:
                    break
    except Exception as e:  # noqa: BLE001
        logger.warning("event_log_read_failed session=%s error=%s", session_id, str(e)[:120])
    return out


def last_seq(session_id: str) -> int:
    p = path_for(session_id)
    if not p.exists():
        return 0
    try:
        with open(p, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            back = min(size, 8192)
            fh.seek(size - back)
            chunk = fh.read().decode("utf-8", errors="replace")
        for line in reversed(chunk.splitlines()):
            line = line.strip()
            if not line:
                continue
            try:
                return int(json.loads(line).get("seq") or 0)
            except Exception:  # noqa: BLE001
                continue
    except Exception:  # noqa: BLE001
        pass
    return 0


def clear(session_id: str) -> None:
    try:
        path_for(session_id).unlink(missing_ok=True)
        _SEQ.pop(session_id, None)
    except Exception:  # noqa: BLE001
        pass


def stats(session_id: str) -> Dict[str, Any]:
    p = path_for(session_id)
    return {"exists": p.exists(), "bytes": p.stat().st_size if p.exists() else 0,
            "last_seq": last_seq(session_id)}
