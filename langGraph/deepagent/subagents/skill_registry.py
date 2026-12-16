# -*- coding: utf-8 -*-
"""动态子代理技能库：``deepagent/subagent_skills/<category>/<name>.md``。

每个技能是一个 Markdown 文件，头部 frontmatter 声明：

    ---
    name: path-traversal
    description: 一句话说明
    tools: http_request, confirm_file_read
    keywords: 关键词1, 关键词2
    ---

LLM 规划时把技能正文作为方法与判据提示；``tools`` 是技能可用的工具子集，
最终仍受全局工具表与各工具自身约束。所有技能在加载时做名字去重与白名单校验，
一个会话最多挂 ``MAX_SKILLS`` 个技能（root 的 spawn_agent 传 ``skills``）。
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

import structlog

logger = structlog.get_logger(__name__)

_MAX_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS_DIR = os.path.join(_MAX_DIR, "subagent_skills")
SKILLS_ENV = "AGENT_SUBAGENT_SKILLS_DIR"
MAX_SKILLS = 5
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")

_cache: Dict[str, Dict[str, Any]] = {}
_cache_sig: Tuple[str, int] = ("", 0)


def _root() -> str:
    return os.environ.get(SKILLS_ENV) or SKILLS_DIR


def _parse(text: str) -> Tuple[Dict[str, str], str]:
    meta: Dict[str, str] = {}
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            front = parts[1]
            body = parts[2]
            for line in front.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                meta[k.strip().lower()] = v.strip().strip('"\'')
    return meta, body.strip()


def _tools(raw: str) -> List[str]:
    out: List[str] = []
    for tok in re.split(r"[,\s]+", str(raw or "")):
        tok = tok.strip()
        if tok and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", tok) and tok not in out:
            out.append(tok)
    return out


def _keywords(raw: str) -> List[str]:
    out: List[str] = []
    for tok in re.split(r"[,，\s]+", str(raw or "")):
        tok = tok.strip().lower()
        if tok and tok not in out:
            out.append(tok)
    return out


def _signature(root: str) -> Tuple[str, int]:
    try:
        return (root, int(os.path.getmtime(root) * 1000))
    except Exception:  # noqa: BLE001
        return (root, 0)


def load_all(force: bool = False) -> Dict[str, Dict[str, Any]]:
    """扫描技能目录，返回 ``name -> skill``；目录变化或 force 时重建缓存。"""
    global _cache, _cache_sig
    root = _root()
    sig = _signature(root)
    if not force and _cache and sig == _cache_sig:
        return _cache
    found: Dict[str, Dict[str, Any]] = {}
    if os.path.isdir(root):
        for base, _, files in os.walk(root):
            for fn in sorted(files):
                if not fn.endswith(".md"):
                    continue
                path = os.path.join(base, fn)
                try:
                    with open(path, encoding="utf-8") as fh:
                        meta, body = _parse(fh.read())
                except Exception as exc:  # noqa: BLE001
                    logger.warning("subagent_skill_unreadable", path=path, error=str(exc)[:120])
                    continue
                name = str(meta.get("name") or os.path.splitext(fn)[0]).strip().lower()
                if not _NAME_RE.match(name):
                    logger.warning("subagent_skill_bad_name", path=path, name=name)
                    continue
                if name in found:
                    logger.warning("subagent_skill_duplicate", name=name, path=path)
                    continue
                found[name] = {
                    "name": name,
                    "description": str(meta.get("description") or "")[:300],
                    "tools": _tools(meta.get("tools") or ""),
                    "keywords": _keywords(meta.get("keywords") or ""),
                    "category": os.path.basename(base),
                    "body": body[:4000],
                    "path": path,
                }
    _cache = found
    _cache_sig = sig
    return _cache


def get(name: str) -> Optional[Dict[str, Any]]:
    return load_all().get(str(name or "").strip().lower())


def names() -> List[str]:
    return sorted(load_all())


def validate(skills: Any) -> Tuple[List[str], List[str]]:
    """校验 root 传来的技能列表，返回 (合法名字, 错误列表)。"""
    if isinstance(skills, str):
        raw: List[Any] = re.split(r"[,\s]+", skills)
    elif isinstance(skills, (list, tuple, set)):
        raw = list(skills)
    else:
        raw = []
    known = load_all()
    valid: List[str] = []
    errors: List[str] = []
    for item in raw:
        name = str(item or "").strip().lower()
        if not name:
            continue
        if name not in known:
            errors.append(f"未知技能: {name}")
            continue
        if name in valid:
            continue
        valid.append(name)
        if len(valid) > MAX_SKILLS:
            errors.append(f"技能最多 {MAX_SKILLS} 个")
            break
    return valid[:MAX_SKILLS], errors


def tools_for(skills: Iterable[str]) -> List[str]:
    out: List[str] = []
    for name in skills or []:
        skill = get(name)
        if not skill:
            continue
        for tool in skill.get("tools") or []:
            if tool not in out:
                out.append(tool)
    return out


def prompt_for(names_: Iterable[str], max_chars: int = 6000) -> str:
    """把所选技能正文拼成 LLM 规划提示。"""
    parts: List[str] = []
    used = 0
    for name in names_ or []:
        skill = get(name)
        if not skill:
            continue
        block = f"## 技能 {skill['name']}\n{skill['description']}\n\n{skill['body']}\n"
        if used + len(block) > max_chars:
            break
        parts.append(block)
        used += len(block)
    return "\n".join(parts)


def match_skills(text: Any, max_n: int = 2) -> List[str]:
    """按技能名/关键词在文本里命中技能，返回按命中次数排序的技能名。"""
    blob = str(text or "").lower()
    if not blob:
        return []
    hits: List[Tuple[int, str]] = []
    for name, skill in load_all().items():
        score = 0
        if name in blob:
            score += 3
        for term in skill.get("keywords") or []:
            if term and term.lower() in blob:
                score += 1
        if score:
            hits.append((score, name))
    hits.sort(key=lambda x: (-x[0], x[1]))
    limit = max(1, int(max_n or 1))
    return [name for _, name in hits[:limit]]


def catalog(max_chars: int = 1600) -> str:
    """给 root 看的技能目录（名称 + 描述），按整行截断。"""
    lines: List[str] = []
    used = 0
    for name in names():
        skill = load_all()[name]
        line = f"- {name}: {skill['description']}"
        if lines and used + len(line) + 1 > max_chars:
            break
        lines.append(line)
        used += len(line) + 1
    return "\n".join(lines)
