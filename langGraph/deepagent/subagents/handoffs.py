# -*- coding: utf-8 -*-
"""子代理间交接单（handoff）：源码审计/代理发现把线索交给另一类代理继续确证。

一条 handoff 是结构化线索，不是结论：

    {"id", "from_agent", "to", "vuln_class", "target", "url", "method", "param",
     "file", "line", "sink", "source", "evidence", "payload_hint", "status",
     "created_at"}

- ``to`` 是目标代理名（rce/sqli/ssrf/xxe/deser/file...）；注意 cmdi 不是目标代理，
  命令执行升级统一交给独立的 ``rce``（``escalate()`` 是给 rce 写线索的便捷入口）；
- 无 ``url/param`` 的源码线索仍会保留给 root 与对应代理读（不会直接排请求）；
- 消费后 ``mark(status="consumed")``，避免链每轮重复下发。

设计目的：code_audit 在源码里找到命令执行/反序列化入口时，不再只写一句自由文本，
而是发出可被 rce/deser 代理直接读取、被 chain 转成 confirm_* 任务的结构化线索。
其它漏洞（上传 webshell、SSTI、SQLi、XXE、SSRF 等）confirmed 后也可以用
``escalate()`` 把入口交给 rce 继续升级。
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

import structlog

logger = structlog.get_logger(__name__)

_MAX_ROWS = 80

# 源码 sink 关键词 → (vuln_class, 目标代理)
_SINK_MAP: Tuple[Tuple[Tuple[str, ...], str, str], ...] = (
    (("command_exec", "system", "exec", "shell_exec", "passthru", "proc_open", "popen",
      "eval", "assert", "subprocess", "os.system", "os.popen", "runtime.getruntime",
      "processbuilder", "cmd.exe", "/bin/sh"), "cmdi", "rce"),
    (("unserialize", "pickle_load", "pickle.loads", "pickle.load", "yaml.load",
      "readobject", "objectinputstream", "marshal.loads"), "deser", "deser"),
    (("sql", "mysqli_query", "mysql_query", "->query(", "cursor.execute", "raw(",
      "execute("), "sqli", "sqli"),
    (("ssrf", "curl_exec", "curl", "requests.get", "requests.post", "urlopen", "httpx.",
      "urllib.request"), "ssrf", "ssrf"),
    (("template", "render_template_string", "template(", "renderstring", "freemarker"),
     "ssti", "ssti"),
    (("xxe", "simplexml_load", "etree.parse", "xmlparser", "saxparser"), "xxe", "xxe"),
    (("file_write", "move_uploaded_file", "savefile", ".save(", "filename"), "upload", "file"),
    (("file_read", "readfile", "file_get_contents", "fopen", "include", "require", "open("),
     "file_read", "file"),
)


def class_from_sink(sink: str) -> Tuple[str, str]:
    """按 sink 文本推断 (vuln_class, 目标代理)；认不出返回 ("", "")。"""
    blob = str(sink or "").lower()
    for keys, cls, agent in _SINK_MAP:
        if any(k in blob for k in keys):
            return cls, agent
    return "", ""


def _ensure(planner: Any) -> List[Dict[str, Any]]:
    rows = getattr(planner, "handoffs", None)
    if not isinstance(rows, list):
        rows = []
        try:
            planner.handoffs = rows
        except Exception:  # noqa: BLE001
            pass
    return rows


def _next_id(planner: Any, rows: List[Dict[str, Any]]) -> str:
    seq = int(getattr(planner, "handoff_seq", 0) or 0)
    while True:
        seq += 1
        hid = f"H{seq}"
        if not any(str(r.get("id") or "") == hid for r in rows if isinstance(r, dict)):
            break
    try:
        planner.handoff_seq = seq
    except Exception:  # noqa: BLE001
        pass
    return hid


def _key(row: Dict[str, Any]) -> str:
    return "|".join([
        str(row.get("vuln_class") or ""),
        str(row.get("url") or ""),
        str(row.get("param") or ""),
        str(row.get("file") or ""),
        str(row.get("line") or ""),
        str(row.get("sink") or ""),
    ])


def add(planner: Any, *, from_agent: str = "", vuln_class: str = "", to: str = "",
        target: str = "", url: str = "", method: str = "GET", param: str = "",
        file: str = "", line: int = 0, sink: str = "", source: str = "",
        evidence: str = "", payload_hint: str = "", confidence: str = "") -> Dict[str, Any]:
    """写一条 handoff（去重：同 class/url/param/file/line/sink 只留一条）。"""
    rows = _ensure(planner)
    cls = str(vuln_class or "").strip().lower()
    if not cls and sink:
        cls, to2 = class_from_sink(sink)
        to = to or to2
    row = {
        "id": "",
        "from_agent": str(from_agent or "")[:40],
        "to": str(to or "")[:40],
        "vuln_class": cls[:40],
        "target": str(target or "")[:300],
        "url": str(url or "")[:400],
        "method": str(method or "GET").upper()[:10],
        "param": str(param or "")[:120],
        "file": str(file or "")[:300],
        "line": int(line or 0),
        "sink": str(sink or "")[:120],
        "source": str(source or "")[:80],
        "evidence": str(evidence or "")[:300],
        "payload_hint": str(payload_hint or "")[:300],
        "confidence": str(confidence or "")[:40],
        "status": "pending",
        "created_at": time.time(),
    }
    key = _key(row)
    for old in rows:
        if isinstance(old, dict) and _key(old) == key:
            return old
    row["id"] = _next_id(planner, rows)
    rows.append(row)
    if len(rows) > _MAX_ROWS:
        del rows[: len(rows) - _MAX_ROWS]
    logger.info("handoff_added", id=row["id"], to=row["to"], vuln_class=row["vuln_class"],
                url=row["url"][:80], file=row["file"][-60:], line=row["line"])
    return row


def escalate(planner: Any, *, from_agent: str = "", vuln_class: str = "",
             url: str = "", param: str = "", method: str = "GET", sink: str = "",
             target: str = "", file: str = "", line: int = 0,
             source: str = "", evidence: str = "", payload_hint: str = "",
             confidence: str = "medium") -> Dict[str, Any]:
    """任何漏洞 confirmed 后发给独立 rce 代理的升级线索（to="rce"）。"""
    return add(
        planner, from_agent=from_agent, vuln_class=vuln_class, to="rce",
        target=target, url=url, method=method, param=param, file=file, line=line,
        sink=sink, source=source, evidence=evidence,
        payload_hint=payload_hint, confidence=confidence,
    )


def _text_param(text: str) -> str:
    """从证据/片段里推参数名（PHP 复用 source_audit；Python 用本地正则）。"""
    blob = str(text or "")
    if not blob:
        return ""
    try:
        from ..source_audit import _sink_param
        p = _sink_param(blob)
        if p:
            return p
    except Exception:  # noqa: BLE001
        pass
    m = re.search(
        r"request\.(?:args|form|json|values)(?:\.get\s*\(\s*|\[\s*)['\"]([A-Za-z_]\w{0,30})['\"]",
        blob)
    return m.group(1) if m else ""


def _same_file(a: str, b: str) -> bool:
    a = str(a or "").replace("\\", "/")
    b = str(b or "").replace("\\", "/")
    if not a or not b:
        return False
    if a == b:
        return True
    return a.rsplit("/", 1)[-1] == b.rsplit("/", 1)[-1]


def derive_endpoint(planner: Any, row: Dict[str, Any]) -> Dict[str, Any]:
    """补全 source-only handoff 的 url/method/param（就地写回行，返回该行）。

    依据 ``planner.source_audit``（sinks 里有 ``param``；actions 里有
    ``file/line/path/method``；deser 里有 writes/triggers）与行内证据片段。
    只做确定性推导，推不出就保持原样（不猜）。
    """
    if not isinstance(row, dict):
        return row
    if row.get("url") and row.get("param"):
        return row
    sa = getattr(planner, "source_audit", None)
    sa = sa if isinstance(sa, dict) else {}
    file_ = str(row.get("file") or "").replace("\\", "/")
    line = int(row.get("line") or 0)
    cls = str(row.get("vuln_class") or "").strip().lower()
    url = str(row.get("url") or "")
    param = str(row.get("param") or "")
    method = str(row.get("method") or "").upper()
    if not param:
        hits = []
        for h in (sa.get("sinks") or []):
            if not isinstance(h, dict):
                continue
            hf = str(h.get("file") or "").split(":")[0]
            if _same_file(hf, file_):
                hits.append(h)
        if line:
            hits.sort(key=lambda h: 0 if int(h.get("line") or 0) == line else 1)
        if hits:
            param = str(hits[0].get("param") or "")
            if not param:
                param = _text_param(str(hits[0].get("snippet") or ""))
        if not param:
            param = _text_param(str(row.get("evidence") or ""))
    if not url:
        acts = []
        for a in (sa.get("actions") or []):
            if isinstance(a, dict) and _same_file(str(a.get("file") or ""), file_):
                acts.append(a)
        pick = None
        if acts and line:
            before = [a for a in acts if int(a.get("line") or 0) <= line]
            if before:
                pick = max(before, key=lambda a: int(a.get("line") or 0))
        if pick is None and acts:
            if cls in ("deser", "java_deser", "upload", "cmdi") or method == "POST":
                pick = sorted(acts, key=lambda a: (0 if str(a.get("method") or "").upper() == "POST" else 1,
                                                   int(a.get("line") or 0)))[0]
            else:
                pick = sorted(acts, key=lambda a: int(a.get("line") or 0))[0]
        if pick and pick.get("path"):
            url = str(pick.get("path") or "")
            pm = str(pick.get("method") or "").upper()
            if pm == "POST":
                method = "POST"
        if not url:
            for d in (sa.get("deser") or []):
                if not isinstance(d, dict) or not _same_file(str(d.get("file") or ""), file_):
                    continue
                writes = d.get("writes") or []
                trigs = d.get("triggers") or []
                if cls in ("deser", "java_deser") and writes:
                    url = str(writes[0].get("path") or "")
                    method = str(writes[0].get("method") or "POST").upper()
                elif trigs:
                    url = str(trigs[0].get("path") or "")
                    method = str(trigs[0].get("method") or "GET").upper()
                break
    if param and not row.get("param"):
        row["param"] = param
    if url and not row.get("url"):
        row["url"] = url
    if method and (not row.get("method") or str(row.get("method")).upper() == "GET"):
        if method == "POST" or not row.get("method"):
            row["method"] = method
    return row


def pending(planner: Any, *, to: str = "", vuln_class: str = "") -> List[Dict[str, Any]]:
    rows = _ensure(planner)
    out = []
    for r in rows:
        if not isinstance(r, dict) or str(r.get("status") or "") != "pending":
            continue
        if to and str(r.get("to") or "") != to:
            continue
        if vuln_class and str(r.get("vuln_class") or "") != vuln_class:
            continue
        out.append(r)
    return out


def mark(planner: Any, hid: str, status: str = "consumed") -> Optional[Dict[str, Any]]:
    for r in _ensure(planner):
        if isinstance(r, dict) and str(r.get("id") or "") == str(hid):
            r["status"] = str(status or "consumed")
            r["updated_at"] = time.time()
            return r
    return None


def render(planner: Any, limit: int = 5) -> str:
    rows = pending(planner)[: max(1, int(limit))]
    if not rows:
        return ""
    lines = []
    for r in rows:
        where = r.get("url") or f"{r.get('file')}:{r.get('line')}"
        lines.append(f"{r.get('id')} {r.get('vuln_class')}→{r.get('to')} "
                     f"{r.get('method')} {where} param={r.get('param') or '-'} "
                     f"sink={r.get('sink') or '-'}")
    return "\n".join(lines)
