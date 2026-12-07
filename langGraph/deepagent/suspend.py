"""会话挂起状态：把"等用户回答"的现场落盘，回答后还能接着跑。

为什么需要：卡点提问发出后本轮就收尾了（服务端故意不边问边打），但用户可能
过很久才回答——页面刷新、服务重启都会丢内存里的 `_QUESTION_META`，回答就没有
上下文可续。这里把目标、停止原因、待答问题、挂起的链写进
`deepagent/data/sessions/suspend.json`，服务端启动/重连时恢复。

约定：**一条会话最多一份挂起现场**；回答并跑完后由调用方 `drop()` 清掉。
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional

_DEFAULT_DIR = Path(__file__).resolve().parent / "data" / "sessions"


def _file() -> Path:
    """挂起现场文件路径（测试可用 SESSIONS_DIR 环境变量换目录）。"""
    d = Path(os.environ.get("SESSIONS_DIR") or _DEFAULT_DIR)
    return d / "suspend.json"


def _load_all() -> Dict[str, dict]:
    p = _file()
    try:
        raw = p.read_text(encoding="utf-8")
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _write_all(data: Dict[str, dict]) -> None:
    p = _file()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(p)
    except Exception:  # noqa: BLE001
        # 落盘失败不影响主流程：内存里的提问仍然可用，只是重启后丢
        pass


def save(session_id: str, payload: Dict[str, Any]) -> bool:
    """保存一份挂起现场（同会话覆盖）。payload 至少含 goal/questions。"""
    sid = str(session_id or "").strip()
    if not sid or not isinstance(payload, dict):
        return False
    questions = [q for q in (payload.get("questions") or []) if isinstance(q, dict)]
    if not questions:
        return False
    data = _load_all()
    data[sid] = {
        "goal": str(payload.get("goal") or "")[:2000],
        "stop_reason": str(payload.get("stop_reason") or "")[:40],
        "questions": questions[:12],
        "chains": [c for c in (payload.get("chains") or []) if isinstance(c, dict)][:6],
        "updated_at": time.time(),
    }
    _write_all(data)
    return True


def load(session_id: str) -> Optional[dict]:
    rec = _load_all().get(str(session_id or "").strip())
    return rec if isinstance(rec, dict) and rec.get("questions") else None


def drop(session_id: str) -> None:
    data = _load_all()
    if data.pop(str(session_id or "").strip(), None) is not None:
        _write_all(data)


def pending_sessions() -> Dict[str, dict]:
    return _load_all()
