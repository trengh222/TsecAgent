"""登录会话状态机（Strix 方案 P0-2）。

历史问题（2026-12-06 跑测 strixp0c）：`cred_spray` 在前台 `/index.php?m=user&f=login`
命中了 admin/12345，服务端把它们当成“已获取会话”，但实际拿到的是前台 `frontsid`；
后台 `/admin.php` 仍是 301 登录跳转，后续 `confirm_file_read` 全部落空。
根因不是“口令不对”，而是**没有判定“会话是否真的建立”**：
一次 POST 200 可能只是登录页回显，302 也可能跳回登录页。

本模块把判定收敛成三步：登录请求 → 出现新 Cookie → 回访受保护页 200 且非登录页。
三步都成立才返回 `ok=True`；否则给出可读的 `reason`（landing_is_login_page /
no_set_cookie / session_not_verified），让上层与报告都不再误写“口令可用”。
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

try:
    import structlog

    logger = structlog.get_logger(__name__)
except Exception:  # pragma: no cover
    logger = logging.getLogger(__name__)

_USER_RE = re.compile(r"^(account|username|user|name|email|login)$", re.I)
_PASS_RE = re.compile(r"^(password|pass|passwd|pwd)$", re.I)
_ADMIN_PATHS = ("/admin.php?m=admin&f=index", "/admin.php", "/admin/", "/wp-admin/")


def _login_fields(html: str) -> Tuple[str, str]:
    names = re.findall(r"""<input[^>]+name=["']([^"']+)["']""", html or "", re.I)
    uf = next((n for n in names if _USER_RE.match(n)), "")
    pf = next((n for n in names if _PASS_RE.match(n)), "")
    return uf or "account", pf or "password"


def _origin(url: str) -> str:
    try:
        p = urlsplit(url if "//" in url else "http://" + url)
        return f"{p.scheme}://{p.netloc}" if p.netloc else ""
    except Exception:  # noqa: BLE001
        return ""


def login(
    client: Any,
    *,
    login_url: str,
    user: str,
    password: str = "",
    session: str = "auth",
    verify_url: str = "",
    user_field: str = "",
    pass_field: str = "",
    timeout: float = 20.0,
) -> Dict[str, Any]:
    """执行一次登录并判定会话是否真的建立。

    返回：ok / reason / cookie_names / new_cookies / redirect_chain / landing / verify。
    `reason` 为空表示成功；否则是 landing_is_login_page / no_set_cookie /
    session_not_verified / missing_input / error。
    """
    out: Dict[str, Any] = {
        "ok": False, "reason": "", "session": session, "login_url": str(login_url or ""),
        "cookie_names": [], "new_cookies": [], "redirect_chain": [], "landing": {},
        "verify": {}, "post": {},
    }
    url = str(login_url or "").strip()
    if not url or not str(user or "").strip():
        out["reason"] = "missing_input"
        return out
    try:
        pre = client.request("GET", url, session=session, follow=True, label="login_session_page")
        html = str((pre or {}).get("text") or "")
        try:
            before = set((client.cookies(session) or {}).keys())
        except Exception:  # noqa: BLE001  同名 Cookie 冲突不影响登录判定
            before = set()
        auto_uf, auto_pf = _login_fields(html)
        uf = str(user_field or auto_uf or "account")
        pf = str(pass_field or auto_pf or "password")
        post = client.request("POST", url, data={uf: user, pf: password}, session=session,
                              follow=False, timeout=float(timeout or 20.0),
                              label="login_session_post")
        chain: List[Dict[str, Any]] = list(post.get("redirect_chain") or [])
        names: List[str] = list(post.get("set_cookies") or [])
        landing = dict(post.get("landing") or {})
        new = [n for n in names if n not in before]
        out.update(cookie_names=names, new_cookies=new, redirect_chain=chain,
                   landing=landing,
                   post={"status": post.get("status"), "final_url": post.get("final_url")})
        loc = ""
        for hop in chain:
            if int(hop.get("status") or 0) in (301, 302, 303, 307, 308) and hop.get("location"):
                loc = str(hop["location"])
        origin = _origin(url)
        cands: List[str] = []
        if str(verify_url or "").strip():
            cands.append(str(verify_url).strip())
        if loc:
            cands.append(loc)
        cands += [origin + p for p in _ADMIN_PATHS if origin]
        # 统一判定复用 cred_spray._verify（登录页/302/403/代理错误页都已处理）
        from .cred_spray import _verify

        verify = _verify(client, {"url": url, "verify_paths": cands}, session, location=loc)
        out["verify"] = {k: verify.get(k) for k in ("ok", "url", "status", "evidence")}
        if bool(verify.get("ok")):
            out["ok"] = True
            return out
        if landing.get("is_login_page"):
            out["reason"] = "landing_is_login_page"
        elif names and not new:
            out["reason"] = "no_set_cookie"
        else:
            out["reason"] = "session_not_verified"
        return out
    except Exception as exc:  # noqa: BLE001
        out["reason"] = "error"
        out["error"] = str(exc)[:200]
        logger.warning("login_session_failed", error=str(exc)[:160])
        return out
