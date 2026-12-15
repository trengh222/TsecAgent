# -*- coding: utf-8 -*-
"""Finding schema：把「证据 → 结论」固化成一张卡（P1 / Layer 3）。

规范要求：上报的漏洞必须是“证明过的结论”。本项目里最容易出错的地方是
把「响应有差异 / 工具成功 / 知识库里的旧结论」当成漏洞，所以在数据模型上
把 **证据卡（EvidenceCard）** 与 **结论（Finding）** 分开，并给出四档置信度：

    L1  可复现的利用（拿到目标物/文件原文/命令回显）→ CONFIRMED
    L2  控制流证据充分（差分、越权读他人数据、注入报错+布尔差异）→ SURVIVED
    L3  只有异常（弱证据、上传被接受但未解析、无定论）→ CANDIDATE（不进漏洞节）
    L4  已排除（refuted）或纯加固建议 → REFUTED / note

只有 status ∈ {CONFIRMED, SURVIVED} 且 confidence ∈ {L1, L2} 才允许写进
报告的「漏洞」章节；其余降档到「疑似/待验证」或「测试记录」。
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

L1 = "L1"
L2 = "L2"
L3 = "L3"
L4 = "L4"
CONFIDENCE_LEVELS = (L1, L2, L3, L4)

STATUS_CANDIDATE = "CANDIDATE"
STATUS_SURVIVED = "SURVIVED"
STATUS_CONFIRMED = "CONFIRMED"
STATUS_REFUTED = "REFUTED"
STATUS_DUPLICATE = "DUPLICATE"

#: 验证票来源（P3.1 合并两类对抗结论）
KIND_LLM_REFUTE = "llm_refute"   # VerifierAgent 四轴证伪（LLM，多路投票）
KIND_REPLAY = "replay"           # redblue 请求级重放/诱饵/匿名（确定性）

_ARTIFACT_RE = re.compile(
    r"(?i)\b(flag|[a-z0-9_]{2,16}ctf)\s*\{[^{}\s\"'<>]{4,120}\}"
)

_SEVERITY_BY_TYPE = {
    "rce": "critical",
    "command_injection": "critical",
    "file_upload": "high",
    "file_read": "high",
    "path_traversal": "high",
    "sqli": "high",
    "sql_injection": "high",
    "idor": "medium",
    "ssrf": "medium",
    "xxe": "medium",
    "auth_bypass": "high",
    "weak_credential": "medium",
}

_CWE_BY_TYPE = {
    "rce": "CWE-94",
    "command_injection": "CWE-78",
    "file_upload": "CWE-434",
    "file_read": "CWE-22",
    "path_traversal": "CWE-22",
    "sqli": "CWE-89",
    "sql_injection": "CWE-89",
    "idor": "CWE-639",
    "ssrf": "CWE-918",
    "auth_bypass": "CWE-287",
    "weak_credential": "CWE-521",
}

_TITLE_BY_TYPE = {
    "file_read": "任意文件读取",
    "path_traversal": "路径穿越",
    "sqli": "SQL 注入",
    "sql_injection": "SQL 注入",
    "idor": "越权访问（IDOR）",
    "file_upload": "任意文件上传",
    "rce": "远程命令执行",
    "weak_credential": "弱口令",
    "auth_bypass": "认证绕过",
}


def _digest(text: str) -> str:
    return hashlib.sha1(str(text or "").encode("utf-8", "ignore")).hexdigest()[:8]


def _origin(url: str) -> str:
    m = re.match(r"^([a-z]+://[^/]+)", str(url or ""), re.I)
    return m.group(1).lower() if m else ""


def _path_of(url: str) -> str:
    m = re.match(r"^[a-z]+://[^/]+(/[^?#]*)", str(url or ""), re.I)
    return (m.group(1) if m else str(url or "")) or "/"


def _first_param(url: str) -> str:
    """从 URL 的 query 里取第一个参数名（旧路径没有 param 字段时兜底）。"""
    m = re.search(r"[?&]([a-zA-Z0-9_\-]+)=", str(url or ""))
    return m.group(1) if m else ""


def has_artifact(text: str) -> bool:
    return bool(_ARTIFACT_RE.search(str(text or "")))


def severity_for(vuln_type: str) -> str:
    return _SEVERITY_BY_TYPE.get(str(vuln_type or "").lower(), "medium")


def cwe_for(vuln_type: str) -> str:
    return _CWE_BY_TYPE.get(str(vuln_type or "").lower(), "")


def title_for(vuln_type: str) -> str:
    t = str(vuln_type or "").lower()
    return _TITLE_BY_TYPE.get(t, t.upper() or "安全缺陷")


@dataclass
class EvidenceCard:
    """证据卡：这一条结论“凭什么成立”。"""

    entry: Dict[str, Any] = field(default_factory=dict)   # {url,method,auth}
    primitive: str = ""                                    # 利用原语，如 “参数 theme 直接读文件”
    requests: List[Dict[str, Any]] = field(default_factory=list)
    baselines: List[Dict[str, Any]] = field(default_factory=list)
    artifact: str = ""                                     # 取到的目标物/文件原文
    reachability: Dict[str, Any] = field(default_factory=dict)
    refute: Dict[str, Any] = field(default_factory=dict)   # {verdict,votes,rebuttal}
    raw_rows: List[Dict[str, Any]] = field(default_factory=list)
    exchange_ids: List[str] = field(default_factory=list)

    def complete(self) -> bool:
        return bool(self.entry.get("url")) and bool(self.requests)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    id: str
    vuln_type: str
    title: str
    severity: str
    cwe: str
    status: str
    confidence: str
    evidence: EvidenceCard
    verification: List[Dict[str, Any]] = field(default_factory=list)
    poc: str = ""
    poc_script_code: str = ""   # 可直接执行的复现脚本（curl）
    assumptions: List[str] = field(default_factory=list)  # 成立前提
    exchange_ids: List[str] = field(default_factory=list)  # 证据条目编号
    fix: str = ""
    provenance: Dict[str, Any] = field(default_factory=dict)
    round: int = 0

    def reportable(self) -> bool:
        # P3.1：任一证伪票为 REFUTED 即不可上报（票可能来自 LLM 证伪或请求重放）
        if combined_verdict(self) == "REFUTED":
            return False
        return self.status in (STATUS_CONFIRMED, STATUS_SURVIVED) and \
            self.confidence in (L1, L2)

    def combined_verdict(self) -> str:
        return combined_verdict(self)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d


def _request_of(result: Dict[str, Any]) -> Dict[str, Any]:
    url = str(result.get("url") or "")
    method = "GET"
    for row in result.get("rows") or []:
        if isinstance(row, dict) and row.get("url") == url:
            method = str(row.get("method") or method)
            break
    return {"url": url, "method": method, "auth": "session" if "admin" in url else ""}


def from_confirm(result: Dict[str, Any], *, round_no: int = 0,
                 target_fp: str = "", run_id: str = "",
                 evidence_struct: Optional[Dict[str, Any]] = None) -> Optional[Finding]:
    """把 confirm_* 的三态结论映射成 Finding；inconclusive/blocked 返回 L3。"""
    if not isinstance(result, dict) or not result.get("ok"):
        return None
    verdict = str(result.get("verdict") or "").strip().lower()
    if verdict == "survived":
        verdict = "confirmed"
    vuln_type = str(result.get("vuln_type") or "unknown")
    url = str(result.get("url") or "")
    param = str(result.get("param") or "")
    evidence_text = str(result.get("evidence") or "")
    rows = [r for r in (result.get("rows") or []) if isinstance(r, dict)]
    weak = bool(result.get("weak"))
    precondition = str(result.get("precondition") or "")

    _ev = evidence_struct if isinstance(evidence_struct, dict) else {}
    if not _ev:
        try:
            from . import evidence as _ev_mod
            _ev = _ev_mod.build(result, {"arguments": {"method": "GET", "url": url,
                                                      "param": param}}, round_no)
        except Exception:  # noqa: BLE001
            _ev = {}
    _ex_ids = [str(_ev.get("exchange_id"))] if _ev.get("exchange_id") else []
    _poc_code = _curl_for(url, "GET", param,
                          (rows[0].get("value") if rows else ""))
    _asms = _assumptions_from(precondition, weak)
    card = EvidenceCard(
        entry={"url": url, "method": "GET", "auth": "session" if param else ""},
        primitive=str(result.get("probe") or "")[:300],
        requests=[{"url": url, "param": param, "value": str((r.get("value") if isinstance(r, dict) else "") or "")}
                  for r in rows[:6]],
        baselines=[r for r in rows[:6] if isinstance(r, dict)],
        artifact=evidence_text if (has_artifact(evidence_text) or re.search(r"标记.{0,40}出现", evidence_text or "")) else "",
        reachability={"default_on": True, "auth_required": bool(precondition == "session_missing"),
                      "precondition": precondition},
        refute={"verdict": verdict, "votes": [], "rebuttal": ""},
        raw_rows=rows[:12],
        exchange_ids=_ex_ids,
    )

    status = STATUS_REFUTED
    confidence = L4
    # 标记回显也是“目标物”：写入的标记被服务端存储并在读取时反序列化回显，
    # 等价于拿到一次可复现的利用产物（flow-n29314b 实测 deser8226a0dc64）。
    marker_echo = bool(re.search(r"标记.{0,40}出现", evidence_text or ""))
    if verdict == "confirmed":
        if (has_artifact(evidence_text) or marker_echo) and not weak:
            status, confidence = STATUS_CONFIRMED, L1
        elif not weak:
            status, confidence = STATUS_SURVIVED, L2
        else:
            status, confidence = STATUS_CANDIDATE, L3
    elif verdict == "inconclusive":
        status, confidence = STATUS_CANDIDATE, L3

    return Finding(
        id="F-" + _digest("%s|%s|%s|%s" % (vuln_type, _origin(url), _path_of(url), param)),
        vuln_type=vuln_type,
        title=title_for(vuln_type),
        severity=severity_for(vuln_type),
        cwe=cwe_for(vuln_type),
        status=status,
        confidence=confidence,
        evidence=card,
        verification=[{"engine": "confirm", "verdict": verdict, "round": round_no}],
        poc=str(result.get("probe") or "")[:400],
        poc_script_code=_poc_code,
        assumptions=_asms,
        exchange_ids=_ex_ids,
        fix=str(result.get("next_step") or "")[:400],
        provenance={"finder": "confirm_engine", "target_fp": target_fp,
                    "run_id": run_id, "round": round_no},
        round=round_no,
    )


def from_vuln_dict(vuln: Dict[str, Any], *, round_no: int = 0,
                   target_fp: str = "", run_id: str = "") -> Optional[Finding]:
    """兼容旧路径：executor 的 confirmed_vulns 条目（as_vuln 的产物）。"""
    if not isinstance(vuln, dict):
        return None
    vuln_type = str(vuln.get("vuln_type") or "unknown")
    url = str(vuln.get("url") or "")
    evidence_text = str(vuln.get("evidence") or "")
    proof = str(vuln.get("proof_brief") or "")
    weak = bool(vuln.get("weak"))
    _ev2: Dict[str, Any] = {}
    try:
        from . import evidence as _ev_mod2
        _ev2 = _ev_mod2.build(vuln, {"arguments": {"url": url,
                                                  "param": vuln.get("param") or ""}}, round_no)
    except Exception:  # noqa: BLE001
        _ev2 = {}
    _ex2 = [str(_ev2.get("exchange_id"))] if _ev2.get("exchange_id") else []
    card = EvidenceCard(
        entry={"url": url, "method": "GET", "auth": "session"},
        primitive=proof[:300],
        requests=[{"url": url, "param": str(vuln.get("param") or "")}],
        baselines=[],
        artifact=evidence_text if has_artifact(evidence_text) else "",
        reachability={"default_on": True, "auth_required": False, "precondition": ""},
        refute={"verdict": "survived", "votes": [], "rebuttal": "confirm 引擎已确认"},
        exchange_ids=_ex2,
    )
    if weak:
        status, confidence = STATUS_CANDIDATE, L3
    elif has_artifact(evidence_text) or has_artifact(proof):
        status, confidence = STATUS_CONFIRMED, L1
    else:
        status, confidence = STATUS_SURVIVED, L2
    return Finding(
        id="F-" + _digest("%s|%s|%s" % (vuln_type, _origin(url), _path_of(url))),
        vuln_type=vuln_type,
        title=title_for(vuln_type),
        severity=severity_for(vuln_type),
        cwe=cwe_for(vuln_type),
        status=status, confidence=confidence, evidence=card,
        verification=[{"engine": "executor", "verdict": status, "round": round_no}],
        poc=proof[:400],
        poc_script_code=_curl_for(url, "GET", str(vuln.get("param") or ""),
                                  str(vuln.get("payload") or "")),
        assumptions=_assumptions_from(str(vuln.get("precondition") or ""), weak),
        exchange_ids=_ex2,
        fix="", provenance={"finder": "executor",
                                             "target_fp": target_fp, "run_id": run_id,
                                             "round": round_no},
        round=round_no,
    )


def _curl_for(url: str, method: str = "GET", param: str = "", value: Any = "") -> str:
    """把一次请求固化成可直接执行的 curl（不含密钥：提示用已有会话）。"""
    u = str(url or "").replace("'", "%27").strip()
    if not u:
        return ""
    m = str(method or "GET").upper()
    if m == "POST" and param:
        return ("curl -s -X POST '%s' --data-urlencode '%s=%s' "
                "-b 'SESSION=<cookie>'") % (u, param, str(value)[:200])
    return "curl -s -b 'SESSION=<cookie>' '%s'" % u


def _assumptions_from(precondition: str, weak: bool = False) -> List[str]:
    p = str(precondition or "").strip().lower()
    if weak:
        return ["证据强度不足，结论不作为已确认漏洞"]
    if p in ("session", "session_missing", "login"):
        return ["需要有效登录会话（本次运行已通过前置步骤取得）"]
    if p in ("unreachable", "http_error"):
        return ["前置条件未满足：目标不可达/请求异常"]
    return ["未声明额外前置条件（工具参数中无会话/认证要求）"]


GATE_FIELDS = ("evidence", "poc_script_code", "assumptions", "exchange_ids")


def gate_missing(f: "Finding") -> List[str]:
    """报告门禁：L1/L2 必须齐的字段（缺一降档，不许“证据不全却写进漏洞节”）。"""
    miss: List[str] = []
    try:
        if not (f.evidence and f.evidence.complete()):
            miss.append("evidence")
    except Exception:  # noqa: BLE001
        miss.append("evidence")
    if not str(getattr(f, "poc_script_code", "") or "").strip():
        miss.append("poc_script_code")
    if not (getattr(f, "assumptions", None) or []):
        miss.append("assumptions")
    if not (getattr(f, "exchange_ids", None) or []):
        miss.append("exchange_ids")
    return miss


def ensure_gate(f: "Finding") -> "Finding":
    """尽量用已有证据补齐字段；补不出来的留给 apply_gate 降档。"""
    if not isinstance(f, Finding):
        return f
    card = f.evidence
    if not (card.requests or []) and str((card.entry or {}).get("url") or ""):
        card.requests = [{"url": str(card.entry.get("url")),
                          "param": _first_param(str(card.entry.get("url")))}]
    if not f.poc_script_code:
        ent = dict(card.entry or {})
        req = dict((card.requests or [{}])[0] or {})
        f.poc_script_code = _curl_for(ent.get("url") or req.get("url") or "",
                                      ent.get("method") or "GET",
                                      str(req.get("param") or ""),
                                      str((card.baselines or [{}])[0].get("value") or "")
                                      if card.baselines else "")
    if not f.exchange_ids and card.exchange_ids:
        f.exchange_ids = list(card.exchange_ids)
    if not f.assumptions:
        f.assumptions = _assumptions_from(
            str((card.reachability or {}).get("precondition") or ""),
            str(f.confidence) == L3 and f.status == STATUS_CANDIDATE)
    return f


def apply_gate(f: "Finding") -> "Finding":
    """字段不全的 L1/L2 → 降 L3（疑似），并记录降档原因。"""
    if not isinstance(f, Finding):
        return f
    miss = gate_missing(f)
    if miss and f.reportable():
        f.status, f.confidence = STATUS_CANDIDATE, L3
        note = "报告门禁降档：缺少 " + "/".join(miss)
        f.fix = (f.fix + "；" + note) if f.fix else note
        f.verification = list(f.verification or []) + [
            {"engine": "report_gate", "verdict": "DOWNGRADED", "missing": miss}]
    return f


def _param_of(f: "Finding") -> str:
    for r in (f.evidence.requests or []):
        p = str(r.get("param") or "")
        if p:
            return p
    return ""


def dedupe(findings: List[Finding]) -> List[Finding]:
    """同一 (类型, 路径) 去重：同参数只留最强；无参数的旧记录并入最强的那条。

    加参数维度是为了避免把「同一路径上不同参数的注入」压成一条；
    但旧路径（Executor 的 confirmed_vulns）常常没有 param 字段，
    这类记录按 (类型, 路径) 直接并入有参数的记录。
    """
    rank = {STATUS_CONFIRMED: 0, STATUS_SURVIVED: 1, STATUS_CANDIDATE: 2,
            STATUS_REFUTED: 3, STATUS_DUPLICATE: 4}

    def strength(f: Finding):
        return (rank.get(f.status, 9), f.confidence)

    groups = {}
    order = []
    for f in findings or []:
        url = f.evidence.entry.get("url", "")
        base = (f.vuln_type, _origin(url), _path_of(url))
        groups.setdefault(base, []).append(f)
        if base not in order:
            order.append(base)

    out = []
    for base in order:
        items = groups[base]
        concrete = {}
        wildcard = []
        for f in items:
            p = _param_of(f)
            if p:
                if p not in concrete or strength(f) < strength(concrete[p]):
                    concrete[p] = f
            else:
                wildcard.append(f)
        if concrete:
            picks = list(concrete.values())
            if wildcard:
                best = min(wildcard, key=strength)
                if strength(best) < strength(min(picks, key=strength)):
                    picks[0] = best
            out.extend(picks)
        else:
            out.append(min(items, key=strength))
    return out


_CANON_VERDICT = {
    "survived": "SURVIVED", "passed": "SURVIVED", "confirmed": "SURVIVED",
    "refuted": "REFUTED", "inconclusive": "INCONCLUSIVE",
    "weak": "WEAK", "error": "INCONCLUSIVE", "": "INCONCLUSIVE",
}


def _canon(verdict: Any) -> str:
    return _CANON_VERDICT.get(str(verdict or "").strip().lower(), "INCONCLUSIVE")


def _votes(f: "Finding", kind: str) -> List[Dict[str, Any]]:
    return [v for v in (f.verification or [])
            if isinstance(v, dict) and str(v.get("kind") or "") == kind]


def combined_verdict(f: "Finding") -> str:
    """合并 LLM 证伪票与请求级重放票。

    - 任一票 REFUTED → REFUTED（任一方证伪即不成立）
    - 两类票都存在、且全部 SURVIVED → SURVIVED（才允许 L1）
    - 其余 → WEAK（缺票/无定论/诱饵弱化，最多 L2）
    """
    votes = [v for v in (f.verification or []) if isinstance(v, dict)]
    verdicts = [_canon(v.get("verdict")) for v in votes]
    if "REFUTED" in verdicts:
        return "REFUTED"
    llm = [_canon(v.get("verdict")) for v in _votes(f, KIND_LLM_REFUTE)]
    replay = [_canon(v.get("verdict")) for v in _votes(f, KIND_REPLAY)]
    if not llm or not replay:
        return "WEAK"
    if all(x == "SURVIVED" for x in llm) and all(x == "SURVIVED" for x in replay):
        return "SURVIVED"
    return "WEAK"


def add_llm_verdict(f: "Finding", verdict: Any, *, rebuttal: str = "",
                    source: str = "verifier") -> "Finding":
    """追加一票 LLM 证伪结论（VerifierAgent 四轴）。"""
    f.verification = list(f.verification or []) + [{
        "kind": KIND_LLM_REFUTE, "engine": source,
        "verdict": _canon(verdict), "rebuttal": str(rebuttal or "")[:200],
    }]
    if isinstance(f.provenance, dict):
        sources = f.provenance.setdefault("verification_sources", [])
        if source not in sources:
            sources.append(source)
    return f


def apply_bundle(f: "Finding") -> "Finding":
    """按合并结论归一 status/confidence（报告门禁以此为准）。"""
    cv = combined_verdict(f)
    if cv == "REFUTED":
        f.status, f.confidence = STATUS_REFUTED, L4
        f.fix = (f.fix + "；合并裁决：任一方证伪") if f.fix else "合并裁决：任一方证伪"
    elif cv == "SURVIVED":
        if f.status not in (STATUS_CONFIRMED, STATUS_SURVIVED):
            f.status = STATUS_SURVIVED
    else:  # WEAK：两类票未齐或有一方无定论 → 最多 L2，仍可上报
        if f.status == STATUS_CONFIRMED or f.status == STATUS_SURVIVED:
            f.status = STATUS_SURVIVED
            if f.confidence == L1:
                f.confidence = L2
        f.fix = (f.fix + "；合并裁决：证据强度降为 L2（缺证伪票或有无定论）") \
            if f.fix else "合并裁决：证据强度降为 L2（缺证伪票或有无定论）"
    return f


def render_verification(f: "Finding") -> str:
    """一行人类可读的验证票摘要（写进报告/日志）。"""
    llm = [_canon(v.get("verdict")) for v in _votes(f, KIND_LLM_REFUTE)]
    replay = [_canon(v.get("verdict")) for v in _votes(f, KIND_REPLAY)]
    detail = []
    for v in _votes(f, KIND_REPLAY):
        eng = str(v.get("engine") or "").split(".")[-1]
        if eng:
            detail.append("%s=%s" % (eng, "✓" if _canon(v.get("verdict")) == "SURVIVED"
                                     else _canon(v.get("verdict")).lower()))
    return "LLM 证伪: %s · 重放: %s → **%s**" % (
        "/".join(llm) or "无票",
        "、".join(detail) or ("/".join(replay) or "无票"),
        combined_verdict(f))


def to_verifier_vuln(f: "Finding", task: Dict[str, Any] | None = None,
                     result: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """把 Finding 转成 VerifierAgent.evaluate() 需要的候选结构。

    result 传入时优先用「工具原始回读」作为 proof_detail——证伪者应该审证据，
    而不是审已经带上红蓝结论的 finding JSON（否则诱饵 WEAK 会被误读为证据不成立）。
    """
    task = task or {}
    if isinstance(result, dict) and result:
        detail = json.dumps(result, ensure_ascii=False, default=str)[:3000]
        brief = str(result.get("probe") or result.get("evidence")
                    or f.evidence.primitive or f.title or "")[:300]
    else:
        detail = json.dumps(f.to_dict(), ensure_ascii=False, default=str)[:3000]
        brief = str(f.evidence.primitive or f.title or "")[:300]
    return {
        "vuln_type": f.vuln_type,
        "proof_brief": brief,
        "proof_detail": detail,
        "payload": json.dumps(task.get("arguments") or {}, ensure_ascii=False)[:600],
        "url": str(f.evidence.entry.get("url") or ""),
        "round": f.round,
    }


def reportable(findings: List[Finding]) -> List[Finding]:
    return [f for f in dedupe(findings) if f.reportable()]


def suspected(findings: List[Finding]) -> List[Finding]:
    return [f for f in dedupe(findings) if f.status == STATUS_CANDIDATE]


def rejected(findings: List[Finding]) -> List[Finding]:
    return [f for f in dedupe(findings) if f.status == STATUS_REFUTED]


def _evidence_lines(f: Finding, limit: int = 4) -> List[str]:
    lines: List[str] = []
    card = f.evidence
    if card.artifact:
        lines.append("目标物：`%s`" % card.artifact.strip()[:160])
    for r in (card.baselines or [])[:limit]:
        got = r.get("got") or {}
        parts = []
        for k in ("status", "len", "digest"):
            if isinstance(got, dict) and got.get(k) not in (None, ""):
                parts.append("%s=%s" % (k, got.get(k)))
        val = r.get("value")
        if isinstance(val, (int, float)) or (isinstance(val, str) and len(str(val)) < 40):
            values = str(val)
        else:
            values = ""
        line = "请求 %s" % (values or r.get("url") or card.entry.get("url") or "")
        if parts:
            line += " → " + " ".join(parts)
        if line.strip():
            lines.append(line)
    return lines


def render_md(findings: List[Finding], target: str = "") -> str:
    """报告用三档分节：已确认 / 疑似待验证 / 已排除。"""
    findings = dedupe(findings or [])
    confirmed = [f for f in findings if f.reportable()]
    sus = [f for f in findings if f.status == STATUS_CANDIDATE]
    refuted = [f for f in findings if f.status == STATUS_REFUTED]
    out: List[str] = []
    if confirmed:
        out.append("## 漏洞（已确认，证据充分）")
        for i, f in enumerate(confirmed, 1):
            out.append("### %d. %s（%s · %s · %s）" % (
                i, f.title, f.severity.upper(), f.confidence,
                f.cwe or f.vuln_type))
            out.append("- 入口：`%s`" % (f.evidence.entry.get("url") or "-"))
            if f.evidence.primitive:
                out.append("- 原语：%s" % f.evidence.primitive[:220])
            for line in _evidence_lines(f):
                out.append("- " + line)
            out.append("- 对抗验证：%s" % render_verification(f))
            if f.poc:
                out.append("- 复现说明：%s" % f.poc[:300])
            if f.poc_script_code:
                out.append("- 复现命令：`%s`" % f.poc_script_code[:300])
            if f.assumptions:
                out.append("- 成立前提：%s" % "；".join(f.assumptions)[:300])
            if f.exchange_ids:
                out.append("- 证据编号：%s" % "、".join(f.exchange_ids)[:200])
            if f.fix:
                out.append("- 修复：%s" % f.fix[:300])
            out.append("")
    if sus:
        out.append("## 疑似（待验证，不计入漏洞）")
        for f in sus:
            out.append("- %s → `%s`（%s：%s）" % (
                f.title, f.evidence.entry.get("url") or "-", f.confidence,
                (f.evidence.primitive or "证据不足")[:160]))
        out.append("")
    if refuted:
        out.append("## 已验证不成立（排除记录）")
        for f in refuted:
            note = (f.evidence.refute or {}).get("rebuttal") or "差分无差异/前置条件不满足"
            out.append("- %s → `%s`：%s" % (
                f.title, f.evidence.entry.get("url") or "-", str(note)[:140]))
        out.append("")
    if not out and target:
        out.append("## 漏洞（已确认，证据充分）")
        out.append("（本次测试未拿到可复现证据。）")
    return "\n".join(out)


def counts(findings: List[Finding]) -> Dict[str, int]:
    fs = dedupe(findings or [])
    return {
        "total": len(fs),
        "confirmed": len([f for f in fs if f.reportable()]),
        "suspected": len([f for f in fs if f.status == STATUS_CANDIDATE]),
        "refuted": len([f for f in fs if f.status == STATUS_REFUTED]),
        "l1": len([f for f in fs if f.confidence == L1]),
        "l2": len([f for f in fs if f.confidence == L2]),
    }
