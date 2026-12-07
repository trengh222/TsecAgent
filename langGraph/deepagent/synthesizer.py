# -*- coding: utf-8 -*-
"""Synthesizer：把执行期收集的 Finding 合成报告结论（P1 / Layer 3）。

职责只有三件事（不调用 LLM，纯确定性）：
  1) 把 planner.findings（dict）与旧路径 planner.confirmed_vulns（dict）
     统一重建成 Finding，去重、按置信度排序；
  2) 给出报告的「漏洞 / 疑似 / 排除」三档文本；
  3) 给报告提示词提供一段机器判定事实，模型只能引用、不能改写结论。

规范里 Synthesizer 还负责 severity 与去重；这里 severity 在 finding.severity_for
里按漏洞类型映射（与证伪票数无关，避免"被质疑得多所以降级"的误判）。
"""
from __future__ import annotations

from typing import Any, Dict, List

from . import finding as _f


def _rehydrate(d: Dict[str, Any]) -> _f.Finding:
    ev = d.get("evidence") or {}
    card = _f.EvidenceCard(**{k: ev.get(k) for k in (
        "entry", "primitive", "requests", "baselines", "artifact",
        "reachability", "refute", "raw_rows", "exchange_ids") if k in ev})
    kwargs = {k: d.get(k) for k in (
        "id", "vuln_type", "title", "severity", "cwe", "status", "confidence",
        "verification", "poc", "poc_script_code", "assumptions", "exchange_ids",
        "fix", "provenance", "round") if k in d}
    kwargs.setdefault("id", "F-unknown")
    kwargs.setdefault("vuln_type", "unknown")
    kwargs.setdefault("title", _f.title_for(kwargs["vuln_type"]))
    kwargs.setdefault("severity", _f.severity_for(kwargs["vuln_type"]))
    kwargs.setdefault("cwe", _f.cwe_for(kwargs["vuln_type"]))
    kwargs.setdefault("status", _f.STATUS_CANDIDATE)
    kwargs.setdefault("confidence", _f.L3)
    return _f.Finding(evidence=card, **kwargs)


def collect(planner: Any) -> List[_f.Finding]:
    """planner.findings + planner.confirmed_vulns → 去重后的 Finding 列表。

    `findings` 在运行态是 dict（id → dict），在测试/旧状态里可能是 list，
    两种都要能吃；否则报告会拿不到任何确证，直接退回"零发现"。
    """
    out: List[_f.Finding] = []
    raw = getattr(planner, "findings", None) or []
    items = raw.values() if isinstance(raw, dict) else raw
    for d in items:
        if isinstance(d, _f.Finding):
            out.append(d)
        elif isinstance(d, dict):
            try:
                out.append(_rehydrate(d))
            except Exception:  # noqa: BLE001
                continue
    known = {f.id for f in out}
    for v in getattr(planner, "confirmed_vulns", None) or []:
        if not isinstance(v, dict):
            continue
        try:
            f = _f.from_vuln_dict(v, round_no=int(v.get("round") or 0))
        except Exception:  # noqa: BLE001
            continue
        if f is None or f.id in known:
            continue
        # 旧路径只有 weak/非 weak 两档，若同 id 已有更强证据则跳过
        out.append(f)
        known.add(f.id)
    return _f.dedupe(out)


def render(planner: Any, target: str = "") -> str:
    return _f.render_md(collect(planner), target=target)


def counts(planner: Any) -> Dict[str, int]:
    return _f.counts(collect(planner))


def has_reportable(planner: Any) -> bool:
    return any(f.reportable() for f in collect(planner))


def machine_facts_text(planner: Any, limit: int = 6) -> str:
    """给报告提示词的「机器判定事实」段：模型只能照抄，不能升级/降级。"""
    fs = collect(planner)
    if not fs:
        return "（执行期没有任何确证记录：报告只能写探测与否定结果，不得声称已确认漏洞。）"
    lines: List[str] = []
    for f in fs[:limit]:
        icon = {"CONFIRMED": "✅", "SURVIVED": "✅", "CANDIDATE": "❔",
                "REFUTED": "❌"}.get(f.status, "·")
        lines.append("%s [%s/%s] %s → %s（%s）" % (
            icon, f.status, f.confidence, f.title,
            f.evidence.entry.get("url") or "-", (f.evidence.primitive or "")[:120]))
        try:
            from . import finding as _finding
            lines.append("    对抗验证：%s" % _finding.render_verification(f))
        except Exception:  # noqa: BLE001
            pass
        ev = f.evidence
        ent = ev.entry or {}
        lines.append("    证据：entry=%s %s%s；artifact=%s" % (
            str(ent.get("method") or "GET"), str(ent.get("url") or "-"),
            ("（需认证）" if ent.get("auth") else ""),
            (str(ev.artifact)[:60] if ev.artifact else "-")))
        reach = ev.reachability or {}
        lines.append("    前提：auth_required=%s；默认可达=%s；复现=%s" % (
            str(reach.get("auth_required", "?")), str(reach.get("default_on", "?")),
            (str(f.poc.get("request") or "")[:100] if isinstance(f.poc, dict) else "")))
        if isinstance(f.poc, dict) and f.poc.get("payload"):
            lines.append("    payload：%s" % str(f.poc["payload"])[:120])
        if getattr(f, "poc_script_code", ""):
            lines.append("    复现命令：%s" % f.poc_script_code[:200])
        if getattr(f, "assumptions", None):
            lines.append("    成立前提：%s" % "；".join(f.assumptions)[:200])
        if getattr(f, "exchange_ids", None):
            lines.append("    证据编号：%s" % "、".join(f.exchange_ids)[:120])
    if len(fs) > limit:
        lines.append("… 另有 %d 条记录" % (len(fs) - limit))
    return "\n".join(lines)
