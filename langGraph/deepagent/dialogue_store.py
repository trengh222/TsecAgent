# -*- coding: utf-8 -*-
"""对话事实落盘：用户回答（answers）与敏感动作授权（consents）。

`_SESSION_ANSWERS` / `_SESSION_CONSENTS` 原本只在进程内存里，服务一重启就丢，
于是同一件事会被重复问、已授权的爆破又要重新申请。这里把它们按会话落盘：

- ``<sid>.answers.jsonl``：每行 {"ts","id","question","answer"}，追加写；
- ``<sid>.consents.json``：{klass: {status, cap, round, ts}}，覆盖写。

读取全部容错，坏行/坏文件一律降级为空，不影响主流程。
"""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

_LOCK = threading.Lock()


def _dir() -> Path:
    d = Path(__file__).resolve().parent / "data" / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _safe(session_id: str) -> str:
    keep = [c for c in str(session_id or "") if c.isalnum() or c in "-_."]
    return ("".join(keep) or "default")[:80]


def answers_path(session_id: str) -> Path:
    return _dir() / f"{_safe(session_id)}.answers.jsonl"


def consents_path(session_id: str) -> Path:
    return _dir() / f"{_safe(session_id)}.consents.json"


# ── 回答 ────────────────────────────────────────────────────────────────────
def add_answer(session_id: str, rec: Dict[str, Any]) -> None:
    if not isinstance(rec, dict):
        return
    try:
        line = json.dumps(rec, ensure_ascii=False) + "\n"
        with _LOCK:
            with open(answers_path(session_id), "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
    except Exception as e:  # noqa: BLE001
        logger.warning("dialogue_add_answer_failed session=%s error=%s", session_id, str(e)[:120])


def load_answers(session_id: str, limit: int = 60) -> List[Dict[str, Any]]:
    p = answers_path(session_id)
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
                if isinstance(rec, dict):
                    out.append(rec)
    except Exception as e:  # noqa: BLE001
        logger.warning("dialogue_load_answers_failed session=%s error=%s", session_id, str(e)[:120])
        return []
    return out[-limit:]


# ── 授权 ────────────────────────────────────────────────────────────────────
def save_consents(session_id: str, consents: Dict[str, Dict[str, Any]]) -> None:
    try:
        with _LOCK:
            consents_path(session_id).write_text(
                json.dumps(consents or {}, ensure_ascii=False, indent=1),
                encoding="utf-8", newline="\n",
            )
    except Exception as e:  # noqa: BLE001
        logger.warning("dialogue_save_consents_failed session=%s error=%s", session_id, str(e)[:120])


def load_consents(session_id: str) -> Dict[str, Dict[str, Any]]:
    p = consents_path(session_id)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except Exception as e:  # noqa: BLE001
        logger.warning("dialogue_load_consents_failed session=%s error=%s", session_id, str(e)[:120])
        return {}


def add_consent(session_id: str, klass: str, grant: Dict[str, Any]) -> None:
    if not klass:
        return
    cur = load_consents(session_id)
    cur[klass] = grant if isinstance(grant, dict) else {}
    save_consents(session_id, cur)


def clear(session_id: str) -> None:
    """删除该会话的所有对话事实（用户点「清记忆」时调用）。"""
    for p in (answers_path(session_id), consents_path(session_id)):
        try:
            p.unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass
