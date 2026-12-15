"""技能库：把"什么时候该用哪个工具、按什么顺序"从提示词搬到可检索、可展开的技能里。

设计参考 Anthropic Agent Skills 的三层渐进披露：
1. catalog（id + 标题 + 何时用）——每轮只占几行；
2. 正文（``skill_get``）——模型需要时才读；
3. 步骤（``steps``）——可直接展开成工具调用序列，供服务端确定性执行。

与 `skills/` 目录的关系：一个技能 = 一个目录 + ``SKILL.md``（YAML front-matter + 正文）。
front-matter 字段：id / title / when{gaps,kinds,texts} / inputs / tools / success /
fallback / cost / consent / steps[{tool,args,optional}]。
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

try:
    import structlog

    logger = structlog.get_logger(__name__)
except Exception:  # pragma: no cover
    logger = logging.getLogger(__name__)

SKILLS_DIR = Path(__file__).resolve().parent / "skills"
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_PLACEHOLDER_RE = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
_CACHE: Dict[str, Any] = {"mtime": 0.0, "items": []}

# 缺口码 → 中文说明（渲染与报告共用）
GAP_LABEL = {
    "session_unverified": "有凭据但会话未确认",
    "auth_missing": "链卡在后台会话/凭据",
    "param_unknown": "参数形态未知（编码/路径）",
    "action_unknown": "不知道该打哪个动作入口",
    "soft404_noise": "软404 噪声多、缺少基线",
    "sqli_suspect": "疑似注入点待判定",
    "idor_suspect": "疑似越权待判定",
    "upload_suspect": "上传点未确认",
    "deser_confirmed": "反序列化已确认、缺 gadget",
    "replay_needed": "需要用原文重放复现",
    "proxy_error": "响应像代理/网关错误页",
    "no_facts": "还没有任何流量事实",
    "no_evidence": "还没有可确认的证据",
}


# ── 加载与校验 ──────────────────────────────────────────────────────────────
def _split_front_matter(text: str) -> Tuple[Dict[str, Any], str]:
    raw = str(text or "").lstrip("\ufeff")
    if not raw.startswith("---"):
        return {}, raw
    parts = raw.split("---", 2)
    if len(parts) < 3:
        return {}, raw
    try:
        meta = yaml.safe_load(parts[1]) or {}
    except Exception as e:  # noqa: BLE001
        logger.warning("skill_front_matter_invalid", error=str(e)[:120])
        return {}, parts[2]
    return (meta if isinstance(meta, dict) else {}), parts[2].lstrip("\n")


def _normalize(sid: str, meta: Dict[str, Any], body: str, path: Path) -> Dict[str, Any]:
    when = meta.get("when") if isinstance(meta.get("when"), dict) else {}
    steps = meta.get("steps") if isinstance(meta.get("steps"), list) else []
    clean_steps: List[Dict[str, Any]] = []
    for st in steps:
        if not isinstance(st, dict) or not st.get("tool"):
            continue
        args = st.get("args") if isinstance(st.get("args"), dict) else {}
        clean_steps.append({"tool": str(st["tool"]),
                            "arguments": {str(k): v for k, v in args.items()},
                            "optional": bool(st.get("optional"))})
    return {
        "id": sid,
        "title": str(meta.get("title") or sid),
        "when": {
            "gaps": [str(g) for g in (when.get("gaps") or [])],
            "kinds": [str(k) for k in (when.get("kinds") or [])],
            "texts": [str(t) for t in (when.get("texts") or [])],
        },
        "inputs": [str(i) for i in (meta.get("inputs") or [])],
        "tools": [str(t) for t in (meta.get("tools") or [])],
        "success": str(meta.get("success") or ""),
        "fallback": [str(f) for f in (meta.get("fallback") or [])],
        "cost": str(meta.get("cost") or ""),
        "consent": str(meta.get("consent") or "none"),
        "steps": clean_steps,
        "body": body.strip(),
        "path": str(path),
    }


def load_all(force: bool = False) -> List[Dict[str, Any]]:
    """加载全部技能（按目录 mtime 缓存）；坏技能跳过并记 warning。"""
    try:
        mtimes = [p.stat().st_mtime for p in SKILLS_DIR.glob("*/SKILL.md")]
    except Exception:  # noqa: BLE001
        return []
    latest = max(mtimes) if mtimes else 0.0
    if not force and _CACHE["items"] and latest <= _CACHE["mtime"]:
        return _CACHE["items"]
    items: List[Dict[str, Any]] = []
    for path in sorted(SKILLS_DIR.glob("*/SKILL.md")):
        sid = path.parent.name
        if not _ID_RE.match(sid):
            logger.warning("skill_id_invalid", id=sid)
            continue
        try:
            meta, body = _split_front_matter(path.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            logger.warning("skill_read_failed", id=sid, error=str(e)[:120])
            continue
        if str(meta.get("id") or sid) != sid:
            logger.warning("skill_id_mismatch", dir_id=sid, meta_id=meta.get("id"))
        item = _normalize(sid, meta, body, path)
        if not item["title"] or not item["steps"]:
            logger.warning("skill_incomplete", id=sid, steps=len(item["steps"]))
            continue
        items.append(item)
    _CACHE["items"] = items
    _CACHE["mtime"] = latest
    return items


def get(sid: str) -> Optional[Dict[str, Any]]:
    for item in load_all():
        if item["id"] == sid:
            return item
    return None


def catalog(max_chars: int = 900) -> str:
    items = load_all()
    if not items:
        return ""
    lines = []
    for it in items:
        hint = "/".join(it["when"]["gaps"][:2] or it["when"]["texts"][:2] or it["when"]["kinds"][:2])
        lines.append(f"- {it['id']}: {it['title']}" + (f"（用于：{hint}）" if hint else ""))
    return "\n".join(lines)[:max_chars]


# ── 缺口识别 ────────────────────────────────────────────────────────────────
def _has_surface_facts(planner: Any) -> bool:
    surface = getattr(planner, "surface", None) or {}
    try:
        routes = (surface.get("routes") or []) if isinstance(surface, dict) else []
        forms = (surface.get("forms") or []) if isinstance(surface, dict) else []
    except Exception:  # noqa: BLE001
        routes, forms = [], []
    return bool(routes or forms or getattr(planner, "scan_seeds", None))


def _blocked_text(planner: Any) -> str:
    chunks: List[str] = []
    for chain in (getattr(planner, "chains", None) or []):
        if isinstance(chain, dict):
            chunks.append(str(chain.get("blocked_at") or ""))
            chunks.append(str(chain.get("next") or ""))
    focus = getattr(planner, "focus", None) or {}
    if isinstance(focus, dict):
        chunks.extend([str(focus.get("blocked_at") or ""), str(focus.get("next_node") or "")])
    return " ".join(chunks)


def gap_codes(planner: Any, store: Any = None, round_no: int = 0) -> List[str]:
    """从"当前状态"推导缺口码；越靠前越紧急。"""
    gaps: List[str] = []
    try:
        creds = [c for c in (getattr(planner, "credentials", None) or []) if isinstance(c, dict)]
    except Exception:  # noqa: BLE001
        creds = []
    auth = str(getattr(planner, "auth_session", "") or "")
    facts = store.all() if store is not None else []
    blocked = _blocked_text(planner)
    focus = getattr(planner, "focus", None) or {}
    kind = str((focus or {}).get("next_kind") or "")

    if creds and not auth:
        gaps.append("session_unverified")
    if not creds and re.search(r"(后台|登录|凭据|会话|session|admin)", blocked, re.I):
        gaps.append("auth_missing")
    if any(f.type == "param" for f in facts) and kind in ("file_read", "file_write", "db", "sink"):
        gaps.append("param_unknown")
    if _has_surface_facts(planner) and not any(f.type == "param" for f in facts):
        gaps.append("action_unknown")
    soft = 0
    try:
        surface = getattr(planner, "surface", None) or {}
        soft = int(((surface.get("stats") or {}) if isinstance(surface, dict) else {}).get("soft") or 0)
    except Exception:  # noqa: BLE001
        soft = 0
    if soft >= 8 and not any(f.type == "baseline" for f in facts):
        gaps.append("soft404_noise")
    if any(f.type == "error" and str((f.value or {}).get("kind")) in ("sql", "stack") for f in facts):
        gaps.append("sqli_suspect")
    if auth and any(f.type == "param" and any(str(p).lower() in ("id", "uid", "aid", "order", "oid")
                                            for p in ((f.value or {}).get("params") or []))
                   for f in facts):
        gaps.append("idor_suspect")
    surfaces_forms = []
    try:
        surface = getattr(planner, "surface", None) or {}
        surfaces_forms = (surface.get("forms") or []) if isinstance(surface, dict) else []
    except Exception:  # noqa: BLE001
        surfaces_forms = []
    if any("file" in str(f).lower() or "upload" in str(f).lower() for f in surfaces_forms):
        gaps.append("upload_suspect")
    # 反序列化已确认但还没找到 gadget：这是"从 confirmed 到 RCE"的唯一缺口
    try:
        _findings = getattr(planner, "findings", None) or {}
        _items = _findings.values() if isinstance(_findings, dict) else _findings
        _has_deser = False
        for f in _items or []:
            _vt = str((f.get("vuln_type") if isinstance(f, dict)
                       else getattr(f, "vuln_type", "")) or "")
            _st = str((f.get("status") if isinstance(f, dict)
                       else getattr(f, "status", "")) or "").upper()
            if ("deser" in _vt.lower() or "反序列化" in _vt) and _st == "CONFIRMED":
                _has_deser = True
                break
        if _has_deser and not (getattr(planner, "gadget_scan", None) or {}).get("candidates"):
            gaps.insert(0, "deser_confirmed")
    except Exception:  # noqa: BLE001
        pass
    if not facts and round_no >= 1:
        gaps.append("no_facts")
    return gaps[:6]


# ── 打分 ────────────────────────────────────────────────────────────────────
def _text_blob(planner: Any) -> str:
    focus = getattr(planner, "focus", None) or {}
    parts = [
        str(getattr(planner, "current_goal", "") or ""),
        str((focus or {}).get("next_node") or ""),
        str((focus or {}).get("blocked_at") or ""),
        _blocked_text(planner),
    ]
    return " ".join(parts).lower()


def match(planner: Any, store: Any = None, limit: int = 3) -> List[Dict[str, Any]]:
    """按缺口/焦点/文本命中给技能打分，返回 top-N。"""
    gaps = set(gap_codes(planner, store))
    focus = getattr(planner, "focus", None) or {}
    kind = str((focus or {}).get("next_kind") or "")
    blob = _text_blob(planner)
    out: List[Dict[str, Any]] = []
    for it in load_all():
        score, reasons = 0.0, []
        hits = [g for g in it["when"]["gaps"] if g in gaps]
        if hits:
            score += 3.0 * len(hits)
            reasons.append("缺口:" + ",".join(hits))
        if kind and kind in it["when"]["kinds"]:
            score += 2.0
            reasons.append(f"焦点类型:{kind}")
        text_hits = [t for t in it["when"]["texts"] if t.lower() in blob]
        if text_hits:
            score += 1.0 * len(text_hits)
            reasons.append("线索:" + ",".join(text_hits[:3]))
        if score <= 0:
            continue
        out.append({"id": it["id"], "title": it["title"], "score": round(score, 2),
                    "reasons": reasons, "cost": it["cost"], "tools": it["tools"]})
    out.sort(key=lambda x: (-x["score"], x["id"]))
    return out[:max(1, limit)]


def render_hint(planner: Any, store: Any = None, limit: int = 3, max_chars: int = 900) -> str:
    try:
        hits = match(planner, store, limit)
        gaps = gap_codes(planner, store)
    except Exception as e:  # noqa: BLE001
        logger.warning("skill_hint_failed", error=str(e)[:120])
        return ""
    if not hits:
        return ""
    lines = ["━━━ 技能库（当前处境匹配的处置手册；按需 skill_get(id) 看步骤）━━━"]
    if gaps:
        lines.append("当前缺口：" + "、".join(GAP_LABEL.get(g, g) for g in gaps[:4]))
    for h in hits:
        lines.append(f"- {h['id']}（{h['title']}）匹配：{'；'.join(h['reasons'])}；成本 {h['cost']}")
    lines.append("用法：先用 skill_get(id) 读步骤，再按步骤调工具；不要跳过判据直接下结论。")
    return "\n".join(lines)[:max_chars]


# ── 展开 ────────────────────────────────────────────────────────────────────
def _fill(value: Any, ctx: Dict[str, Any]) -> Tuple[Any, List[str]]:
    """把 ``{url}`` 这类占位符替换成 ctx 里的值；返回 (新值, 缺失占位符列表)。"""
    if isinstance(value, str):
        missing: List[str] = []

        def _sub(m: "re.Match[str]") -> str:
            name = m.group(1)
            if name in ctx and ctx[name] not in (None, ""):
                return str(ctx[name])
            missing.append(name)
            return m.group(0)

        return _PLACEHOLDER_RE.sub(_sub, value), missing
    if isinstance(value, dict):
        out, missing = {}, []
        for k, v in value.items():
            nv, miss = _fill(v, ctx)
            out[k] = nv
            missing.extend(miss)
        return out, missing
    if isinstance(value, list):
        out, missing = [], []
        for v in value:
            nv, miss = _fill(v, ctx)
            out.append(nv)
            missing.extend(miss)
        return out, missing
    return value, []


def expand(sid: str, ctx: Dict[str, Any], *, skip_missing: bool = True) -> List[Dict[str, Any]]:
    """把技能展开成工具调用列表；占位符缺值的步骤默认跳过。"""
    item = get(sid)
    if not item:
        return []
    out: List[Dict[str, Any]] = []
    for idx, st in enumerate(item["steps"], start=1):
        args, missing = _fill(dict(st["arguments"]), ctx)
        if missing and skip_missing:
            logger.info("skill_step_skipped_missing", skill=sid, step=idx, missing=missing[:4])
            continue
        out.append({"tool": st["tool"], "arguments": args, "optional": st["optional"],
                    "skill_id": sid, "step": idx,
                    "description": f"【技能 {sid} 第 {idx}/{len(item['steps'])} 步】{st['tool']}"})
    return out


def describe(sid: str, max_chars: int = 2400) -> Dict[str, Any]:
    """给 skill_get 工具用的完整描述。"""
    item = get(sid)
    if not item:
        return {"ok": False, "error": f"没有 id={sid} 的技能", "available": [i["id"] for i in load_all()]}
    return {
        "ok": True,
        "id": item["id"],
        "title": item["title"],
        "when": item["when"],
        "inputs": item["inputs"],
        "tools": item["tools"],
        "success": item["success"],
        "fallback": item["fallback"],
        "cost": item["cost"],
        "consent": item["consent"],
        "steps": item["steps"],
        "body": item["body"][:max_chars],
    }
