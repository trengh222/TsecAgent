"""历史会话脱敏：LLM 规划时只应看到“发生过什么”，不应看到可复用的旧 payload。

动机（flow-n29314b）：planner 从历史确认结果里抄了一个
``O:8:"stdClass":1:{s:2:"id";s:4:"test";}`` 探针，换个端点继续用，
既没按目标字段构造、又把数据表写坏。payload 必须每轮按源码/响应重新构造，
历史里只保留“验证过什么、结果如何”。
"""
from __future__ import annotations

import re

_SERIAL_START = re.compile(r'(?:O:\d+:"[^"]*":\d+:|a:\d+:)\{')
_JSON_PAYLOAD = re.compile(r'("payload"\s*:\s*")[^"]{6,}(")')
_KV_PAYLOAD = re.compile(r"\bpayload=([^&\s\"']{6,})")
_REDACTED = "[已隐藏：payload 需按本轮源码/响应重新构造]"


def _serialized_blob_end(text: str, start: int) -> int:
    """从 ``O:8:{`` 起点按花括号配对找结束位置；配不上返回 -1。"""
    depth = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def scrub_payloads(text: str) -> str:
    """隐藏序列化攻击载荷与显式 payload 字段，保留其余历史上下文。"""
    s = str(text or "")
    s = _JSON_PAYLOAD.sub(r"\1" + _REDACTED + r"\2", s)
    s = _KV_PAYLOAD.sub("payload=" + _REDACTED, s)

    out = []
    pos = 0
    while True:
        m = _SERIAL_START.search(s, pos)
        if not m:
            out.append(s[pos:])
            break
        end = _serialized_blob_end(s, m.start())
        if end < 0:
            out.append(s[pos:])
            break
        out.append(s[pos:m.start()])
        out.append("[序列化 payload 已隐藏]")
        pos = end
    return "".join(out)


def has_payload(text: str) -> bool:
    s = str(text or "")
    return bool(_SERIAL_START.search(s) or _JSON_PAYLOAD.search(s) or _KV_PAYLOAD.search(s))
