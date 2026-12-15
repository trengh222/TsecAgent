"""P0-3 观测层：把工具原始结果压成 changed / signal / implication 三行。

规则优先，确定性；planner/reflector 读观测，原文仍可追溯（output/文件）。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

_FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,16}\{[^{}\s]{4,120}\}|flag\{[^{}\s]{4,120}\}", re.IGNORECASE)
_SIGNALS = (
    ("目标物", _FLAG_RE),
    ("命令执行", re.compile(r"uid=\d+\(|uid=0|root@|www-data@", re.I)),
    ("源码泄露", re.compile(r"<\?php|class\s+\w+|function\s+\w+", re.I)),
    ("认证跳转", re.compile(r"\b(301|302|303|307)\b")),
    ("拒绝访问", re.compile(r"\b(401|403)\b")),
    ("服务异常", re.compile(r"\b(500|502|503)\b|Traceback|Fatal error|Warning:", re.I)),
    ("未找到", re.compile(r"\b404\b")),
)


def _s(v: Any, cap: int = 120) -> str:
    return re.sub(r"\s+", " ", str(v or "")).strip()[:cap]


def observe(task: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
    tool = str((task or {}).get("tool") or (result or {}).get("tool") or "unknown")
    ok = bool((result or {}).get("success"))
    status = (result or {}).get("status_code") or (result or {}).get("status") or ""
    text = ""
    for k in ("stdout", "content", "text", "data", "output"):
        v = (result or {}).get(k)
        if isinstance(v, dict):
            v = v.get("content") or v.get("stdout") or v.get("text")
        if isinstance(v, str) and v:
            text = v
            break
    elapsed = (result or {}).get("elapsed_ms")
    changed = f"{tool} 返回 {status or ('成功' if ok else '失败')}，输出 {len(text)} 字符"
    if elapsed:
        changed += f"，耗时 {round(float(elapsed) / 1000, 2)}s"
    signal = ""
    hay = (str(status) + " " + text) if status else text
    for label, pat in _SIGNALS:
        if hay and pat.search(hay):
            signal = label
            break
    if not signal:
        signal = "无新信号" if ok else "执行失败"
    implication = {
        "目标物": "目标物在工具原文中出现，应记录并停止横向扩展",
        "命令执行": "出现命令回显特征，优先确认是否为真实执行并固化证据",
        "源码泄露": "拿到源码/代码片段，下一步做静态审计（sink/source/POP 链）",
        "认证跳转": "可能发生认证跳转，需回访验证会话是否真的建立",
        "拒绝访问": "被拒绝，判断是权限边界还是 payload 被过滤",
        "服务异常": "服务端异常，检查是否触发错误/注入回显",
        "未找到": "路径不存在或软 404，换路径/入口，不要重复同一 URL",
    }.get(signal, "记录观测，供下一轮假设更新")
    return {"tool": tool, "changed": changed, "signal": signal, "implication": implication}


def render(observations: List[Dict[str, Any]], limit: int = 6) -> str:
    items = [o for o in (observations or []) if isinstance(o, dict)][-limit:]
    if not items:
        return ""
    lines = ["【最近观测】"]
    for o in items:
        lines.append(f"- {_s(o.get('tool'), 24)}：{_s(o.get('changed'), 90)}"
                     f"｜{_s(o.get('signal'), 40)}｜{_s(o.get('implication'), 70)}")
    return "\n".join(lines)
