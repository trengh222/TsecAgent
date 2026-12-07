# -*- coding: utf-8 -*-
"""报告导出：SARIF 2.1.0 与扁平 CSV（Strix P0-9 / 输出层 #2）。

只做“把已有 Finding 转成标准格式”，不做判定：
- SARIF：给 CI / GitHub Code Scanning / DefectDojo 消费；
- CSV：一行一条 finding，给漏洞管理平台 / Excel 汇总。

接受 `Finding` 实例或 `Finding.to_dict()` 出来的 dict（会话落盘里存的是 dict）。
"""
from __future__ import annotations

import csv
import io
from typing import Any, Dict, List

_LVL = {"critical": "error", "high": "error", "medium": "warning",
        "low": "note", "info": "note"}

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _get(x: Any, key: str, default: Any = None) -> Any:
    if isinstance(x, dict):
        return x.get(key, default)
    return getattr(x, key, default)


def _ev(x: Any) -> Dict[str, Any]:
    ev = _get(x, "evidence", {}) or {}
    return ev if isinstance(ev, dict) else {}


def _url_of(x: Any) -> str:
    return str((_ev(x).get("entry") or {}).get("url") or "")


def _param_of(x: Any) -> str:
    for r in (_ev(x).get("requests") or []):
        if isinstance(r, dict) and r.get("param"):
            return str(r["param"])
    return ""


def _rule_id(x: Any) -> str:
    cwe = str(_get(x, "cwe", "") or "")
    if cwe:
        return cwe
    return "SEC-" + str(_get(x, "vuln_type", "") or "unknown").upper()


def _reportable(x: Any) -> bool:
    st = str(_get(x, "status", "") or "")
    cf = str(_get(x, "confidence", "") or "")
    return st in ("CONFIRMED", "SURVIVED") and cf in ("L1", "L2")


def to_sarif(findings: List[Any], *, target: str = "",
             tool_name: str = "TsecAgent", version: str = "1.0") -> Dict[str, Any]:
    """SARIF 2.1.0：一条 finding 一个 result，ruleId 优先用 CWE 编号。"""
    rows = [f for f in (findings or []) if _get(f, "id", "")]
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in rows:
        rid = _rule_id(f)
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": str(_get(f, "title", "") or rid)[:120],
                "shortDescription": {"text": str(_get(f, "title", "") or rid)[:200]},
                "properties": {"cwe": str(_get(f, "cwe", "") or ""),
                               "vulnType": str(_get(f, "vuln_type", "") or "")},
            }
        sev = str(_get(f, "severity", "medium") or "medium").lower()
        url = _url_of(f)
        res: Dict[str, Any] = {
            "ruleId": rid,
            "level": _LVL.get(sev, "warning"),
            "message": {"text": str(_get(f, "title", "") or rid)[:300]},
            "properties": {
                "id": str(_get(f, "id", "")),
                "status": str(_get(f, "status", "")),
                "confidence": str(_get(f, "confidence", "")),
                "severity": sev,
                "reportable": _reportable(f),
                "param": _param_of(f),
                "artifact": str(_ev(f).get("artifact") or "")[:300],
                "assumptions": [str(a)[:200] for a in (_get(f, "assumptions", []) or [])[:6]],
                "pocScriptCode": str(_get(f, "poc_script_code", "") or "")[:600],
                "exchangeIds": [str(x)[:40] for x in (_get(f, "exchange_ids", []) or [])[:6]],
            },
            "partialFingerprints": {"tsecFindingId": str(_get(f, "id", ""))},
        }
        if url:
            res["locations"] = [{
                "physicalLocation": {"artifactLocation": {"uri": url[:1500]}},
                "logicalLocations": [{"name": _param_of(f) or "endpoint"}],
            }]
        results.append(res)
    results.sort(key=lambda r: _LRANK.get(r.get("level"), 1), reverse=True)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": tool_name,
                "version": version,
                "rules": list(rules.values()),
            }},
            "properties": {"target": target},
            "results": results,
        }],
    }


_LRANK = {"error": 3, "warning": 2, "note": 1}


_CSV_COLS = ["id", "vuln_type", "title", "severity", "cwe", "confidence",
             "status", "reportable", "url", "param", "artifact",
             "assumptions", "poc_script_code", "exchange_ids", "round"]


def to_csv_flat(findings: List[Any]) -> str:
    """CSV：一行一条 finding（reportable 字段标出是否进入漏洞节）。"""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_CSV_COLS)
    w.writeheader()
    for f in (findings or []):
        if not _get(f, "id", ""):
            continue
        w.writerow({
            "id": _get(f, "id", ""),
            "vuln_type": _get(f, "vuln_type", ""),
            "title": _get(f, "title", ""),
            "severity": _get(f, "severity", ""),
            "cwe": _get(f, "cwe", ""),
            "confidence": _get(f, "confidence", ""),
            "status": _get(f, "status", ""),
            "reportable": "1" if _reportable(f) else "0",
            "url": _url_of(f),
            "param": _param_of(f),
            "artifact": str(_ev(f).get("artifact") or "")[:500],
            "assumptions": " | ".join(str(a) for a in (_get(f, "assumptions", []) or [])[:6]),
            "poc_script_code": str(_get(f, "poc_script_code", "") or "")[:800],
            "exchange_ids": ",".join(str(x) for x in (_get(f, "exchange_ids", []) or [])[:6]),
            "round": _get(f, "round", 0),
        })
    return buf.getvalue()
