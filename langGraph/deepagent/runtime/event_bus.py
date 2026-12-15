# -*- coding: utf-8 -*-
"""P0 事件总线：子代理/工具网关发出的事件在这里汇聚。

与现有 WebSocket `_broadcast` 解耦：P0 只提供进程内发布/订阅与环形历史，
不改变任何现有事件路径；P1 起由编排器统一从这里转发到前端。
"""
from __future__ import annotations

import itertools
import logging
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional

from .contracts import Event

logger = logging.getLogger(__name__)


class EventBus:
    def __init__(self, *, history: int = 500, run_id: str = ""):
        self.run_id = run_id
        self._subs: List[Callable[[Event], None]] = []
        self._history: Deque[Event] = deque(maxlen=max(1, int(history)))
        self._seq = itertools.count(1)

    def subscribe(self, fn: Callable[[Event], None]) -> Callable[[], None]:
        self._subs.append(fn)

        def _unsubscribe() -> None:
            try:
                self._subs.remove(fn)
            except ValueError:
                pass

        return _unsubscribe

    def emit(self, event_type: str, **payload: Any) -> Event:
        ev = Event(
            type=str(event_type),
            payload=dict(payload),
            seq=next(self._seq),
            run_id=self.run_id,
        )
        self._history.append(ev)
        for fn in list(self._subs):
            try:
                fn(ev)
            except Exception as exc:  # 订阅者异常不能影响主流程
                logger.warning("event_subscriber_failed: %s", exc)
        return ev

    def history(self, limit: int = 50, *, event_type: str = "") -> List[Dict[str, Any]]:
        items = list(self._history)
        if event_type:
            items = [e for e in items if e.type == event_type]
        return [e.to_dict() for e in items[-max(1, int(limit)):]]

    def clear(self) -> None:
        self._history.clear()

    def stats(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        for ev in self._history:
            counts[ev.type] = counts.get(ev.type, 0) + 1
        return {"events": len(self._history), "types": counts, "subscribers": len(self._subs)}
