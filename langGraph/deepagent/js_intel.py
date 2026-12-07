"""前端情报抽取：把 HTML/JS 里"看得见但没进上下文"的事实整理成结构化清单。

背景（用户 2026-12-01 提出）：JS 里经常直接写着接口路径、参数名、版本号、
硬编码 token、sourceMappingURL —— 这些是**确定性线索**，比模型瞎猜路径便宜得多。
预扫虽然抽了 ``endpoint``/``js-info`` 种子，但种子只进"待办清单"，模型看到的是
一行行摘要，拿不到"参数名 → 哪个接口"这种可以直接用的结构。

本模块：
- ``extract(text, base)``：从一段 JS/HTML 文本里抽
  ``endpoints / params / versions / secrets / maps / comments``；
- ``merge(a, b)``：同一目标多次抽取去重合并；
- ``render(intel, max_chars)``：渲染成给 Planner 的提示段（T1）；
- ``record(url, intel) / latest(url) / reset()``：按 origin 记住最近一次结果，
  预扫写完、Planner 每轮读（避免 chat_server ↔ nodes 互相 import 成环）。

设计约束：只做正则抽取，不执行 JS、不猜语义；抽到什么写什么，抽不到就空。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

_TAG_RE = re.compile(r"<[^>]+>")
_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|open|\.ajax|\$\.(?:get|post|ajax))\s*\(\s*["'`]([^"'`\s]{2,200})["'`]""",
    re.I,
)
_PATH_RE = re.compile(r"""["'](/(?:api|ajax|admin|index\.php|user|upload|rest|v\d)[^"'\s]{0,120})["']""")
_ABS_RE = re.compile(r"""https?://[^\s"'<>()]{4,200}""")
_PARAM_RE = re.compile(r"""[?&]([A-Za-z_][A-Za-z0-9_]{0,30})=""")
_OBJ_KEY_RE = re.compile(r"""(?:params|data|query|body)\s*[:=]\s*\{([^{}]{2,300})\}""", re.I)
_KEY_IN_OBJ_RE = re.compile(r"""([A-Za-z_][A-Za-z0-9_]{1,30})\s*:""")
_SECRET_RE = re.compile(
    r"""(?i)(?:api[_-]?key|secret|token|passwd|password|access[_-]?key|appkey|app_secret)"""
    r"""["'\s:=]{1,6}([A-Za-z0-9_\-]{8,64})"""
)
_VERSION_RE = re.compile(
    r"""(?i)\b(jquery|bootstrap|layui|vue|react|angular|element(?:-ui)?|axios|tinymce|ckeditor|"""
    r"swiper|echarts|moment|php|chanzhi|wordpress|thinkphp|laravel|spring)\b"""
    r"""[^\d\n]{0,6}v?(\d+\.\d+(?:\.\d+)?)"""
)
_MAP_RE = re.compile(r"""sourceMappingURL=([^\s"'*>]+)""", re.I)
_COMMENT_RE = re.compile(r"""(?://|/\*)\s*(?:TODO|FIXME|NOTE|test|debug|接口|api)?[^\n]{0,80}""", re.I)
_COMMENT_HINT_RE = re.compile(r"""(/[A-Za-z0-9_./-]{3,120})""")

_MAX_ENDPOINTS = 120
_MAX_PARAMS = 40
_MAX_SECRETS = 20
_MAX_VERSIONS = 12

_IGNORE_PARAMS = {
    "callback", "jsonp", "v", "t", "_", "r", "lang", "time", "timestamp", "rand",
    "width", "height", "size", "page", "pagesize", "limit", "offset",
}

_RECORDS: Dict[str, Dict[str, Any]] = {}
_MAX_RECORDS = 8


def _origin(url: str) -> str:
    try:
        p = urlsplit(str(url))
        return f"{p.scheme}://{p.netloc}".lower()
    except Exception:  # noqa: BLE001
        return ""


def _norm_endpoint(value: str, base: str) -> str:
    v = str(value or "").strip().strip("'\"` ")
    if not v or v.startswith("data:") or v.startswith("javascript:"):
        return ""
    if v.startswith("http://") or v.startswith("https://"):
        u = v
        # 绝对外链不是"页面自己暴露的接口"，除非与 base 同源
        if base and _origin(u) != _origin(base):
            return ""
    elif v.startswith("/"):
        u = urljoin(base or "/", v)
    else:
        return ""
    if len(u) > 200:
        return ""
    return u


def _dedupe(items: List[str], limit: int) -> List[str]:
    out: List[str] = []
    for it in items:
        if it and it not in out:
            out.append(it)
        if len(out) >= limit:
            break
    return out


def extract(text: str, base: str = "") -> Dict[str, Any]:
    """从一段 JS/HTML 文本里抽确定性线索。"""
    raw = str(text or "")
    plain = _TAG_RE.sub(" ", raw)
    endpoints: List[str] = []
    for m in _CALL_RE.findall(raw):
        u = _norm_endpoint(m, base)
        if u:
            endpoints.append(u)
    for m in _PATH_RE.findall(raw):
        u = _norm_endpoint(m, base)
        if u:
            endpoints.append(u)
    for m in _ABS_RE.findall(raw):
        u = _norm_endpoint(m, base)
        if u and _origin(u) == _origin(base):
            endpoints.append(u)
    endpoints = _dedupe(endpoints, _MAX_ENDPOINTS)

    params: List[str] = []
    for src in (raw, " ".join(endpoints)):
        for name in _PARAM_RE.findall(src):
            low = name.lower()
            if low in _IGNORE_PARAMS:
                continue
            params.append(name)
    for blob in _OBJ_KEY_RE.findall(raw):
        for name in _KEY_IN_OBJ_RE.findall(blob):
            if name.lower() not in _IGNORE_PARAMS:
                params.append(name)
    params = _dedupe(params, _MAX_PARAMS)

    versions: List[str] = []
    # 版本号常出现在 <script src=".../jquery-1.12.4.min.js"> 里，去标签会把它删掉，
    # 所以 raw 与去标签文本都扫一遍。
    for src in (raw, plain):
        for name, ver in _VERSION_RE.findall(src):
            versions.append(f"{name} {ver}")
    versions = _dedupe(versions, _MAX_VERSIONS)

    secrets: List[Dict[str, str]] = []
    for val in _SECRET_RE.findall(raw):
        secrets.append({"kind": "secret", "value": val[:64]})
        if len(secrets) >= _MAX_SECRETS:
            break

    maps = _dedupe([_norm_endpoint(m, base) or m for m in _MAP_RE.findall(raw)], 8)
    comments: List[str] = []
    for line in _COMMENT_RE.findall(raw):
        for cand in _COMMENT_HINT_RE.findall(line):
            if len(cand) > 4 and not cand.lower().endswith((".js", ".css", ".png", ".jpg")):
                comments.append(cand)
    comments = _dedupe(comments, 12)
    notes: List[str] = []
    for line in _COMMENT_RE.findall(raw):
        low = line.lower()
        if not any(k in low for k in ("api", "接口", "参数", "upload", "token", "admin", "地址")):
            continue
        if len(line.strip()) > 8:
            notes.append(line.strip()[:120])
    notes = _dedupe(notes, 8)

    return {"base": base, "endpoints": endpoints, "params": params,
            "versions": versions, "secrets": secrets, "maps": maps,
            "comments": comments, "notes": notes}


def merge(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """合并两份抽取结果（按 key 去重，保持出现顺序）。"""
    out = {"base": (a or {}).get("base") or (b or {}).get("base") or ""}
    for key, limit in (("endpoints", _MAX_ENDPOINTS), ("params", _MAX_PARAMS),
                       ("versions", _MAX_VERSIONS), ("maps", 8), ("comments", 12),
                       ("notes", 8)):
        out[key] = _dedupe(list((a or {}).get(key) or []) + list((b or {}).get(key) or []), limit)
    seen = set()
    secrets: List[Dict[str, str]] = []
    for item in list((a or {}).get("secrets") or []) + list((b or {}).get("secrets") or []):
        val = str((item or {}).get("value") or "")
        if val and val not in seen:
            seen.add(val)
            secrets.append({"kind": "secret", "value": val})
    out["secrets"] = secrets[:_MAX_SECRETS]
    return out


def render(intel: Dict[str, Any], max_chars: int = 1200) -> str:
    """渲染成给 Planner 的提示段（没有内容时返回空串）。"""
    if not intel:
        return ""
    parts: List[str] = []
    eps = list(intel.get("endpoints") or [])
    if eps:
        parts.append("接口/路径: " + "; ".join(e.split("://", 1)[-1][:70] for e in eps[:18]))
    params = list(intel.get("params") or [])
    if params:
        parts.append("参数名: " + ", ".join(params[:20]))
    versions = list(intel.get("versions") or [])
    if versions:
        parts.append("组件版本: " + ", ".join(versions[:8]))
    secrets = list(intel.get("secrets") or [])
    if secrets:
        parts.append("硬编码凭据: " + ", ".join(str(s.get("value"))[:24] for s in secrets[:6]))
    maps = list(intel.get("maps") or [])
    if maps:
        parts.append("sourceMap: " + ", ".join(m[:60] for m in maps[:3]))
    comments = list(intel.get("comments") or [])
    if comments:
        parts.append("注释里的路径: " + ", ".join(comments[:8]))
    notes = list(intel.get("notes") or [])
    if notes:
        parts.append("注释里的接口提示: " + "; ".join(n[:80] for n in notes[:4]))
    if not parts:
        return ""
    body = "\n".join(f"- {p}" for p in parts)
    text = ("━━━ 前端情报（从 HTML/JS 抽取，确定性事实，优先用这些路径与参数名）━━━\n"
            + body
            + "\n（这些是页面自己暴露的接口和参数，别把同名参数换到别的接口上瞎试）")
    return text[:max_chars]


def record(url: str, intel: Dict[str, Any]) -> None:
    """按 origin 记住最近一次抽取结果（预扫写、Planner 读）。"""
    key = _origin(url)
    if not key or not intel:
        return
    old = _RECORDS.get(key) or {}
    _RECORDS[key] = merge(old, intel) if old else intel
    while len(_RECORDS) > _MAX_RECORDS:
        _RECORDS.pop(next(iter(_RECORDS)))


def latest(url: str) -> Dict[str, Any]:
    """取该 origin 最近一次抽取结果（没有则空字典）。"""
    return dict(_RECORDS.get(_origin(url)) or {})


def get_record(url: str) -> Dict[str, Any]:
    return latest(url)


def reset() -> None:
    _RECORDS.clear()
