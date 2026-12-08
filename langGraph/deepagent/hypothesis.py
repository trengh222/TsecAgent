"""P0-1 假设账本。

显式记录"待验证的判断"：每条假设带 claim/test/expected_signal/status/evidence。
planner 每轮只带"开放假设 + 已否证摘要"，reflector 负责更新状态。
确定性、可测试；不依赖 LLM。
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional

MAX_OPEN = 6
MAX_REFUTED = 8
_STATUSES = ("open", "confirmed", "refuted", "blocked")
_HID_RE = re.compile(r"\bH(\d{1,3})\b")


def empty() -> List[Dict[str, Any]]:
    return []


def _clean(text: Any, cap: int = 160) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    return s[:cap]


def next_id(ledger: List[Dict[str, Any]]) -> str:
    nums = [0]
    for h in ledger or []:
        m = _HID_RE.search(str(h.get("id") or ""))
        if m:
            nums.append(int(m.group(1)))
    return f"H{max(nums) + 1}"


def normalize(updates: Any) -> List[Dict[str, Any]]:
    """把反射器给的 hypothesis_updates 规整成统一结构（只接受 dict 列表）。"""
    out: List[Dict[str, Any]] = []
    if not isinstance(updates, list):
        return out
    for raw in updates[:20]:
        if not isinstance(raw, dict):
            continue
        claim = _clean(raw.get("claim"), 200)
        if not claim and not str(raw.get("id") or "").strip():
            continue
        item = {
            "id": str(raw.get("id") or "").strip(),
            "claim": claim,
            "test": _clean(raw.get("test"), 200),
            "expected_signal": _clean(raw.get("expected_signal"), 160),
            "status": str(raw.get("status") or "open").strip().lower(),
            "evidence": _clean(raw.get("evidence"), 200),
            "note": _clean(raw.get("note"), 160),
            "round": int(raw.get("round") or 0) or None,
        }
        if item["status"] not in _STATUSES:
            item["status"] = "open"
        out.append(item)
    return out


def merge(ledger: Any, updates: Any) -> List[Dict[str, Any]]:
    """按 id 更新，新条目自动编号；状态迁移记录时间。"""
    cur: List[Dict[str, Any]] = [dict(h) for h in (ledger or []) if isinstance(h, dict)]
    by_id = {str(h.get("id") or ""): h for h in cur if h.get("id")}
    by_claim = {_clean(h.get("claim")).lower(): h for h in cur if h.get("claim")}
    now = time.time()
    for u in normalize(updates):
        hid = u.get("id") or ""
        if hid and hid in by_id:
            h = by_id[hid]
            for k in ("claim", "test", "expected_signal", "evidence", "note"):
                if u.get(k):
                    h[k] = u[k]
            if u["status"] != (h.get("status") or "open"):
                h["status"] = u["status"]
                h["status_at"] = now
            if u.get("round"):
                h["round"] = u["round"]
            continue
        key = _clean(u.get("claim")).lower()
        if key and key in by_claim:
            h = by_claim[key]
            for k in ("test", "expected_signal", "evidence", "note"):
                if u.get(k):
                    h[k] = u[k]
            if u["status"] != (h.get("status") or "open"):
                h["status"] = u["status"]
                h["status_at"] = now
            continue
        item = dict(u)
        if not item.get("id") or item.get("id") not in by_id:
            item["id"] = next_id(cur)
        item.setdefault("created_at", now)
        item["status_at"] = now
        cur.append(item)
        by_id[item["id"]] = item
        if key:
            by_claim[key] = item
    # 同 claim 去重（保留最早一条）
    seen: set = set()
    dedup: List[Dict[str, Any]] = []
    for h in cur:
        key = _clean(h.get("claim")).lower()
        if key and key in seen:
            continue
        seen.add(key)
        dedup.append(h)
    return dedup


def open_items(ledger: Any, limit: int = MAX_OPEN) -> List[Dict[str, Any]]:
    items = [h for h in (ledger or []) if isinstance(h, dict) and h.get("status") == "open"]
    items.sort(key=lambda h: str(h.get("id") or ""))
    return items[:limit]


def refuted_items(ledger: Any, limit: int = MAX_REFUTED) -> List[Dict[str, Any]]:
    items = [h for h in (ledger or []) if isinstance(h, dict)
             and h.get("status") in ("refuted", "blocked")]
    items.sort(key=lambda h: str(h.get("id") or ""))
    return items[-limit:]


def counts(ledger: Any) -> Dict[str, int]:
    out = {s: 0 for s in _STATUSES}
    for h in ledger or []:
        if isinstance(h, dict) and h.get("status") in out:
            out[h["status"]] += 1
    return out


def render(ledger: Any, limit_open: int = 5, limit_refuted: int = 6) -> str:
    """渲染给 planner 的固定格式账本（控制长度）。"""
    opens = open_items(ledger, limit_open)
    refs = refuted_items(ledger, limit_refuted)
    if not opens and not refs:
        return ""
    lines: List[str] = ["【假设账本】验证靶子（本轮任务必须绑定其中一条，或用 H? 说明为何开新假设）"]
    for h in opens:
        lines.append(
            f"- {h['id']} {_clean(h.get('claim'), 90)}｜检验：{_clean(h.get('test'), 60) or '未写'}"
            f"｜期望：{_clean(h.get('expected_signal'), 50) or '未写'}"
        )
    if refs:
        lines.append("已否证（别再重复测同一形状）：")
        for h in refs:
            note = _clean(h.get("note") or h.get("evidence"), 60)
            lines.append(f"- {h['id']} {_clean(h.get('claim'), 70)}" + (f"（{note}）" if note else ""))
    c = counts(ledger)
    lines.append(f"统计：开放 {c['open']} / 确认 {c['confirmed']} / 否证 {c['refuted']} / 阻塞 {c['blocked']}")
    return "\n".join(lines)


def from_reflection(reflection: Any) -> List[Dict[str, Any]]:
    """LLM 没给 hypothesis_updates 时的确定性兜底：从反思字段推导假设。"""
    if not isinstance(reflection, dict):
        return []
    out: List[Dict[str, Any]] = []
    cv = reflection.get("confirmed_vuln")
    if isinstance(cv, dict) and cv.get("vuln_type"):
        out.append({
            "claim": f"{_clean(cv.get('vuln_type'), 60)} 已确认",
            "test": "已由工具/确证引擎给出证据",
            "expected_signal": _clean(cv.get("proof_brief"), 140),
            "status": "confirmed",
            "evidence": _clean(cv.get("proof_brief"), 200),
        })
    nd = _clean(reflection.get("next_direction"), 200)
    if nd:
        out.append({
            "claim": nd,
            "test": "按 next_direction 安排任务",
            "expected_signal": "状态码/长度/回显出现可区分变化",
            "status": "open",
        })
    for b in (reflection.get("blocker_updates") or [])[:3]:
        if isinstance(b, dict) and b.get("desc"):
            out.append({
                "claim": _clean(b.get("desc"), 160),
                "status": "blocked",
                "note": _clean(b.get("evidence"), 160),
            })
    return out


def bind_task(task: Any) -> str:
    """任务声明的假设 id（task.hypothesis 或描述中出现 Hn）。"""
    if not isinstance(task, dict):
        return ""
    explicit = str(task.get("hypothesis") or "").strip()
    if explicit:
        return explicit
    m = _HID_RE.search(str(task.get("description") or ""))
    return f"H{m.group(1)}" if m else ""


def validate_tasks(tasks: Any, ledger: Any) -> List[str]:
    """返回未绑定开放假设的任务描述（软门禁：只记录，不阻塞执行）。"""
    opens = open_items(ledger)
    if not opens:
        return []
    ids = {str(h.get("id")) for h in opens}
    missing: List[str] = []
    for t in tasks or []:
        if not isinstance(t, dict):
            continue
        hid = bind_task(t)
        if hid and hid in ids:
            continue
        missing.append(_clean(t.get("description") or t.get("tool"), 60))
    return missing
