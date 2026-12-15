# -*- coding: utf-8 -*-
"""把子代理的 AgentResult.findings / coverage 写进会话账本（P6+）。

设计原则：
- 账本以旧 executor 的结果为主，代理结果只做「补充」：已有 reported/ruled_out
  的键不会被 no_issue_found 覆盖；
- 代理给出的 finding 缺字段时按 Finding 默认值补齐，不直接当成「已确认」；
- 任何异常都吞掉，绝不让入账失败打断扫描。
"""
from __future__ import annotations

import uuid
from typing import Any, Dict

import structlog

from ..runtime.contracts import COVERAGE_STATES

logger = structlog.get_logger(__name__)

_STRONG = ("reported", "ruled_out")


def _planner_of(state: Any) -> Any:
    if state is None:
        return None
    if isinstance(state, dict):
        return state.get("planner")
    return getattr(state, "planner", None)


def apply_result(state: Any, payload: Dict[str, Any], *, round_no: int = 0) -> Dict[str, int]:
    """把一条 AgentResult 的 coverage/findings 入账；返回计数。"""
    pl = _planner_of(state)
    if pl is None or not isinstance(payload, dict):
        return {"coverage": 0, "findings": 0}
    cov = _apply_coverage(pl, payload.get("coverage") or [], payload.get("agent") or "", round_no)
    fin = _apply_findings(pl, payload.get("findings") or [], payload.get("agent") or "", round_no)
    if cov or fin:
        logger.info("subagent_ingest", agent=payload.get("agent"), coverage=cov, findings=fin)
    return {"coverage": cov, "findings": fin}


def _key_of(url: str, param: str = "") -> str:
    from .. import coverage_ledger as _cov
    key = _cov.route_param_key({"arguments": {"url": url, "param": param}})
    if key:
        return key
    # 没有 query 参数也没有 param 时，route_param_key 返回空串；
    # 退化为 path-only 键，否则「探测一个无参入口」这类覆盖记录会丢。
    try:
        from urllib.parse import urlsplit
        return urlsplit(url).path or "/"
    except Exception:  # noqa: BLE001
        return ""


def _apply_coverage(pl: Any, rows: Any, agent: str, round_no: int) -> int:
    if not isinstance(rows, list):
        return 0
    states = getattr(pl, "coverage_states", None)
    if not isinstance(states, dict):
        states = {}
    n = 0
    for c in rows:
        if not isinstance(c, dict):
            continue
        url = str(c.get("url") or "")
        st = str(c.get("state") or "")
        if not url or st not in COVERAGE_STATES:
            continue
        key = _key_of(url, str(c.get("param") or ""))
        if not key:
            continue
        old = states.get(key) if isinstance(states.get(key), dict) else {}
        if old.get("state") in _STRONG and st not in _STRONG:
            continue  # 不用弱结论覆盖强结论
        states[key] = {
            "state": st,
            "evidence": str(c.get("evidence") or "")[:200],
            "round": int(round_no or 0),
            "agent": str(c.get("agent") or agent),
            "source": "subagent",
        }
        n += 1
    try:
        pl.coverage_states = states
    except Exception:  # noqa: BLE001
        pass
    return n


def _normalize_finding(row: Dict[str, Any], agent: str, round_no: int) -> Dict[str, Any]:
    from .. import finding as _finding

    if row.get("id") and row.get("evidence") is not None:
        out = dict(row)
        out.setdefault("provenance", {})
        out["provenance"].setdefault("finder", agent or "subagent")
        return out
    f = _finding.from_vuln_dict(row, round_no=round_no)
    data = f.to_dict() if f is not None else {}
    if not data:
        data = {
            "id": f"F-{uuid.uuid4().hex[:8]}",
            "vuln_type": str(row.get("vuln_type") or "unknown"),
            "title": str(row.get("title") or "子代理上报"),
            "severity": "Medium", "cwe": "", "status": "CANDIDATE", "confidence": "L3",
            "evidence": {}, "verification": [], "poc": "", "fix": "",
            "round": int(round_no or 0),
        }
    data.setdefault("provenance", {})
    data["provenance"].setdefault("finder", agent or "subagent")
    return data


def _apply_findings(pl: Any, rows: Any, agent: str, round_no: int) -> int:
    if not isinstance(rows, list) or not rows:
        return 0
    cur = getattr(pl, "findings", None)
    if isinstance(cur, dict):
        store = dict(cur)
    elif isinstance(cur, list):
        store = {str(x.get("id") or f"F-{uuid.uuid4().hex[:8]}"): x
                 for x in cur if isinstance(x, dict)}
    else:
        store = {}
    n = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        data = _normalize_finding(row, agent, round_no)
        fid = str(data.get("id") or f"F-{uuid.uuid4().hex[:8]}")
        data["id"] = fid
        if fid in store:
            continue
        store[fid] = data
        n += 1
    if n:
        try:
            pl.findings = store
        except Exception:  # noqa: BLE001
            pass
    return n
