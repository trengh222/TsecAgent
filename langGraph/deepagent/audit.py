# -*- coding: utf-8 -*-
"""code_audit_scan：对本地源码（zip 或目录）做 PHP+Python 审计，产出结构化线索。

不做结论：每个候选只是「哪一行有危险 sink、附近有没有用户输入来源、是否看到
过滤函数」，交给 CodeAuditAgent 转成 handoff，再由对应代理确证。

输入来源检测（简化）：
- PHP：``$_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES``、``$this->xxx``（请求对象）；
- Python：``request.args/form/json/data``、``input(``、``sys.stdin``、``os.environ``。
"""
from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .gadget import _iter_files, _resolve_root
from .subagents.handoffs import class_from_sink

_SKIP_PARTS = ("/vendor/", "/node_modules/", "/.git/", "/venv/", "/dist/", "/build/")

_PHP_SINKS: Tuple[Tuple[str, str], ...] = (
    ("unserialize", r"\bunserialize\s*\("),
    ("command_exec", r"\b(system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\("),
    ("eval", r"\beval\s*\("),
    ("include", r"\b(include|require)(_once)?\s*[\(\s'\"]"),
    ("call_user_func", r"\bcall_user_func\s*\("),
    ("sql", r"(mysqli_query|mysql_query|->query\s*\(|->exec\s*\(|prepare\s*\()"),
    ("file_write", r"\b(file_put_contents|fwrite|fopen)\s*\("),
    ("file_read", r"\b(file_get_contents|readfile|fopen|file)\s*\("),
    ("curl", r"\bcurl_exec\s*\("),
    ("template", r"\b(eval|assert)\s*\(|\$.*render"),
)
_PY_SINKS: Tuple[Tuple[str, str], ...] = (
    ("pickle_load", r"\b(pickle\.load|pickle\.loads|yaml\.load|marshal\.loads)\s*\("),
    ("command_exec", r"\b(os\.system|os\.popen|subprocess\.(run|call|Popen|check_output))\s*\("),
    ("eval", r"\beval\s*\(|\bexec\s*\("),
    ("sql", r"(cursor\.execute|\.execute\s*\(|\.raw\s*\()"),
    ("ssrf", r"\b(requests\.(get|post|put)|httpx\.|urllib\.request\.urlopen|urlopen)\s*\("),
    ("template", r"\brender_template_string\s*\(|\bTemplate\s*\("),
    ("xxe", r"\b(etree\.parse|ElementTree\.parse|xml\.sax|saxparser|simplexml_load)\b"),
    ("file_read", r"\b(open|readfile|send_file)\s*\("),
)
_PHP_SOURCE = re.compile(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$this->\w+")
_PY_SOURCE = re.compile(
    r"request\.(args|form|json|data|values|files|headers|cookies)\b"
    r"|input\s*\(|sys\.stdin|os\.environ|flask\.request")
_SANITIZERS = (
    "escapeshellarg", "escapeshellcmd", "intval", "(int)", "htmlspecialchars",
    "mysqli_real_escape_string", "prepare(", "shell=True", "safe_load",
    "shlex.quote", "markupsafe",
)
_PHP_PARAM_RE = re.compile(
    r"\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*['\"]([A-Za-z_]\w{0,30})['\"]\s*\]")
_PY_PARAM_RE = re.compile(
    r"request\.(args|form|json|values)(?:\.get\s*\(\s*|\[\s*)['\"]([A-Za-z_]\w{0,30})['\"]")


def _source_param(window: str, language: str) -> Tuple[str, str]:
    """从 sink 附近窗口里推参数名与 HTTP 方法（推不出返回空）。"""
    rx = _PHP_PARAM_RE if language == "php" else _PY_PARAM_RE
    m = rx.search(window or "")
    if not m:
        return "", ""
    container, name = m.group(1), m.group(2)
    if language == "php":
        method = "POST" if container.upper() == "POST" else "GET"
    else:
        method = "POST" if container in ("form", "json") else "GET"
    return name, method


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet(lines: List[str], line: int, before: int = 2, after: int = 2) -> str:
    lo = max(0, line - 1 - before)
    hi = min(len(lines), line + after)
    return "\n".join(lines[lo:hi])[:400]


def _analyze(text: str, language: str, limit: int = 12) -> List[Dict[str, Any]]:
    sink_rows = _PHP_SINKS if language == "php" else _PY_SINKS
    source_re = _PHP_SOURCE if language == "php" else _PY_SOURCE
    lines = text.splitlines()
    out: List[Dict[str, Any]] = []
    for name, pattern in sink_rows:
        rx = re.compile(pattern, re.I)
        for m in rx.finditer(text):
            line = _line_of(text, m.start())
            lo = max(0, line - 4)
            hi = min(len(lines), line + 3)
            window = "\n".join(lines[lo:hi])
            has_source = bool(source_re.search(window))
            sanitized = any(s.lower() in window.lower() for s in _SANITIZERS)
            if name == "template" and not has_source:
                continue
            cls, to = class_from_sink(name)
            if not cls:
                continue
            param, method = _source_param(window, language)
            score = 5 + (3 if has_source else 0) - (2 if sanitized else 0)
            out.append({
                "vuln_class": cls,
                "to": to,
                "sink": name,
                "file": "",
                "line": line,
                "evidence": _snippet(lines, line)[:300],
                "source": has_source,
                "sanitized": sanitized,
                "score": score,
                "language": language,
                "param": param,
                "method": method or "GET",
            })
            if len(out) >= limit * 4:
                break
    return out


def scan(root: str, *, limit: int = 12, paths: Optional[Iterable[str]] = None,
         languages: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """扫描本地 zip/目录里的 PHP/Python 源码，返回候选线索（不写目标）。"""
    resolved = _resolve_root(str(root or ""))
    if not str(root or "").strip() or not os.path.exists(resolved):
        return {"ok": False, "error": f"源码路径不存在: {root}", "root": resolved,
                "candidates": [], "total": 0, "next": "先下载源码包或提供本地路径"}
    langs = {str(x).strip().lower() for x in (languages or ("php", "python")) if str(x).strip()}
    exts: Tuple[str, ...] = ()
    if "php" in langs:
        exts += (".php", ".inc", ".phtml")
    if "python" in langs:
        exts += (".py",)
    if not exts:
        return {"ok": False, "error": "languages 需包含 php 或 python", "root": resolved,
                "candidates": [], "total": 0}
    want_paths = [str(p).replace("\\", "/").lower() for p in (paths or []) if str(p).strip()]
    php_files = 0
    py_files = 0
    candidates: List[Dict[str, Any]] = []
    seen: set = set()
    for rel, text in _iter_files(resolved, exts):
        low = "/" + rel.replace("\\", "/").lower()
        if any(part in low for part in _SKIP_PARTS):
            continue
        if want_paths and not any(w in low for w in want_paths):
            continue
        language = "php" if rel.lower().endswith((".php", ".inc", ".phtml")) else "python"
        if language == "php":
            php_files += 1
        else:
            py_files += 1
        for cand in _analyze(text, language, limit=limit):
            cand["file"] = rel.replace("\\", "/")
            key = (cand["file"], cand["line"], cand["sink"], cand["vuln_class"])
            if key in seen:
                continue
            seen.add(key)
            raw = "|".join(str(x) for x in key)
            cand["id"] = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]
            candidates.append(cand)
    candidates.sort(key=lambda c: (-int(c.get("score") or 0), str(c.get("file") or ""),
                                   int(c.get("line") or 0)))
    candidates = candidates[: max(1, int(limit))]
    return {
        "ok": bool(candidates) or (php_files + py_files) > 0,
        "root": resolved,
        "language": "+".join(sorted(x for x in ("php" if php_files else "",
                                                "python" if py_files else "") if x)),
        "php_files": php_files,
        "python_files": py_files,
        "files": php_files + py_files,
        "total": len(candidates),
        "candidates": candidates,
        "next": ("按候选的 vuln_class/to 发 handoff 给对应代理；"
                 "有 url+param 的线索由 chain 转成 confirm_*，无入口的留给 root 读"),
    }
