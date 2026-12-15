# -*- coding: utf-8 -*-
"""AuthAgent（P2）：建立会话 + JWT 弱校验确证。

- 凭据来源：``planner.credentials``（cred_spray/泄露口令登记）与
  ``planner.leaked_creds``，没有会话时排一次 ``login_session``。
- JWT：从工具输出/证据库里提取到的 token（``planner.jwt_tokens`` 为主，辅以
  evidence_vault/chain_notes/pending_verifications 兜底），排 ``confirm_jwt``
  用 alg=none 重签后访问受保护页——原 token/匿名访问不通而伪造通才算确认。
  确证请求不带会话 cookie，否则匿名基线也会被会话放行、无法区分签名校验。
"""
from __future__ import annotations

import json
import re
from typing import Any, List, Optional

from ..runtime.contracts import TaskSpec
from .base import BaseAgent, planner_of, target_of

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}")
_PROTECTED_SKIP = ("logout", "login", "signin", "signup", "register",
                   "static", ".css", ".js", "favicon")
_PROTECTED_HINTS = ("admin", "manage", "dashboard", "console", "flag",
                    "home", "index", "user", "account", "profile", "api/")


def _jwt_from_text(text: str) -> List[str]:
    if not text:
        return []
    out: List[str] = []
    for m in _JWT_RE.finditer(str(text)):
        tok = m.group(0)
        if tok.count(".") == 2 and tok not in out:
            out.append(tok)
    return out


def _jwt_candidates(state: Any, pl: Any, limit: int = 3) -> List[dict]:
    """收集候选 JWT（token + 出现时的 URL），按 token 去重，最多 limit 条。"""
    rows: List[dict] = []
    seen: set = set()

    def _add(tok: str, url: str = "") -> None:
        tok = str(tok or "").strip()
        if not tok or tok in seen or tok.count(".") != 2:
            return
        if not _JWT_RE.fullmatch(tok):
            return
        seen.add(tok)
        rows.append({"token": tok, "url": str(url or "")})

    for row in (getattr(pl, "jwt_tokens", None) or []):
        if len(rows) >= limit:
            break
        if isinstance(row, dict):
            _add(str(row.get("token") or ""), str(row.get("url") or ""))
        else:
            _add(str(row), "")

    for p in (getattr(pl, "pending_verifications", None) or []):
        if len(rows) >= limit:
            break
        if isinstance(p, dict):
            for tok in _jwt_from_text(str(p.get("token") or "")):
                _add(tok, "")

    blobs: List[str] = []
    for e in (getattr(pl, "evidence_vault", None) or []):
        if isinstance(e, dict):
            blobs.append(str(e.get("content") or e.get("evidence") or ""))
        else:
            blobs.append(str(e))
    blobs.extend(str(x) for x in (getattr(pl, "chain_notes", None) or []))
    for a in (getattr(pl, "assets", None) or []):
        if isinstance(a, dict):
            blobs.append(f"{a.get('desc') or ''} {a.get('evidence') or ''}")
    for r in list(getattr(pl, "subagent_results", None) or [])[-8:]:
        try:
            blobs.append(json.dumps(r, ensure_ascii=False, default=str)[:8000])
        except Exception:  # noqa: BLE001
            continue
    for r in list(getattr(state, "current_results", None) or [])[-5:]:
        try:
            blobs.append(json.dumps(r.get("output") if isinstance(r, dict) else r,
                                    ensure_ascii=False, default=str)[:8000])
        except Exception:  # noqa: BLE001
            continue
    for blob in blobs:
        if len(rows) >= limit:
            break
        for tok in _jwt_from_text(blob):
            if len(rows) >= limit:
                break
            _add(tok, "")
    return rows[:limit]


def _goal_url(state: Any) -> str:
    goal = str(getattr(state, "current_goal", "") or getattr(state, "goal", "") or "")
    m = re.search(r"https?://[^\s'\"<>)\]]+", goal)
    if m:
        return m.group(0).rstrip(".,;)/")
    return ""


def _protected_url(state: Any, pl: Any, fallback: str = "") -> str:
    """挑一个受保护页（优先后台/首页类 real 路由），没有就用目标 URL。"""
    routes = ((getattr(pl, "surface", None) or {}).get("routes") or []) \
        if isinstance(getattr(pl, "surface", None), dict) else []
    scored: List[tuple] = []
    for r in routes:
        if not isinstance(r, dict):
            continue
        u = str(r.get("url") or "")
        if not u.startswith("http"):
            continue
        low = u.lower()
        if any(x in low for x in _PROTECTED_SKIP):
            continue
        if str(r.get("existence") or "") == "soft":
            continue
        score = 0
        if any(k in low for k in _PROTECTED_HINTS):
            score += 2
        if str(r.get("existence") or "") == "real":
            score += 1
        scored.append((score, u))
    if scored:
        scored.sort(key=lambda x: -x[0])
        return scored[0][1]
    return target_of(state) or _goal_url(state) or fallback or ""


class AuthAgent(BaseAgent):
    name = "auth"
    tools = ["login_session", "http_request", "confirm_jwt"]

    def plan(self, state: Any, *, limit: int = 1) -> List[TaskSpec]:
        pl = planner_of(state)
        if pl is None:
            return []
        max_tasks = max(1, int(limit or 1))
        out: List[TaskSpec] = []
        session = str(getattr(pl, "auth_session", "") or "")

        if not session:
            creds = list(getattr(pl, "credentials", None) or [])
            # 泄露口令走 leaked_creds（{"username","password","url"}），与 cred_spray
            # 登记的 credentials（{"user","password","session"}）字段不同，合并后再挑一条能用的。
            leaked = [c for c in (getattr(pl, "leaked_creds", None) or []) if isinstance(c, dict)]
            pool = leaked + [c for c in creds if isinstance(c, dict)]
            picked = {}
            for c in pool[::-1]:
                url = str(c.get("url") or c.get("login_url") or "")
                user = str(c.get("user") or c.get("username") or "")
                if url and user:
                    picked = c
                    break
            last = picked or (pool[-1] if pool and isinstance(pool[-1], dict) else {})
            user = str(last.get("user") or last.get("username") or "")
            pwd = str(last.get("password") or last.get("pass") or "")
            url = str(last.get("url") or last.get("login_url") or "")
            session_name = str(last.get("session") or "auth")
            if user and url:
                out.append(TaskSpec(
                    goal=f"用已获得的凭据登录 {url}（用户 {user}），建立会话 {session_name}",
                    agent=self.name,
                    tool="login_session",
                    arguments={"login_url": url, "user": user, "password": pwd,
                               "session": session_name},
                    hypothesis="凭据可能有效；会话建立后后台端点才可访问",
                    expected="login_ok=True 且回访受保护页 200；否则记录失败原因",
                    target=target_of(state),
                    source="subagent",
                ))

        if len(out) < max_tasks:
            try:
                protected = _protected_url(state, pl)
                for cand in _jwt_candidates(state, pl,
                                            limit=max(1, max_tasks - len(out))):
                    tok = cand["token"]
                    target_url = protected or cand.get("url") or ""
                    if not target_url:
                        continue
                    out.append(TaskSpec(
                        goal=f"JWT 弱校验确证：alg=none 重签 token 访问 {target_url}",
                        agent=self.name,
                        tool="confirm_jwt",
                        arguments={
                            "url": target_url,
                            "token": tok,
                            "header": "Authorization",
                            "scheme": "Bearer ",
                            "protected_url": target_url,
                            "session": "",
                        },
                        hypothesis="服务端未校验 JWT 签名（alg=none 被接受）",
                        expected=("alg=none 重签后访问受保护页返回 <400 且非登录页，"
                                  "原 token 或匿名访问不通过 → confirmed"),
                        target=target_of(state),
                        source="subagent",
                    ))
                    if len(out) >= max_tasks:
                        break
            except Exception:  # noqa: BLE001
                pass

        return out[:max_tasks]
