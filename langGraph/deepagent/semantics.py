"""语义化工具：把"响应"变成"事实 + 下一步"（P1）。

模型的问题不是看不到响应，而是拿到 200/HTML 之后还要自己数 `<a href>`、自己
猜"这个 session 到底进没进后台"。这两个函数把这两件事变成一次调用：

* ``verify_session``：给定 session 名，回访一组候选页，返回"是否已进后台"、
  命中 URL、状态码与一句结论。判定不看单个 301，而看回访页面是不是登录页
  （复用 ``cred_spray._is_login_page``，避免"后台页写着退出登录"被误判）。
* ``enumerate_actions``：抓一个页面，抽出全部带 query 的同源入口（动作路由）
  与表单字段，返回 ``[{url, params, note}]``。抽取逻辑复用
  ``surface_facts.actions_from_html``——本次不做产品词表，凡是页面自己暴露
  的入口都算事实，是否值得做参数矩阵交给下游。

两个函数都是纯同步、只依赖 ``client.request``，便于单测打桩。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit, urljoin

# 通用后台首页候选：不同框架/产品的后台主页路径差异很大（chanzhi 是
# /admin.php?m=admin&f=index，ThinkPHP 脚手架常见 /admin/index，其它还有
# /admin/home、/admin/dashboard）。候选只是"回访探测"，不依赖目标特征。
_ADMIN_CANDIDATES = (
    "/admin.php?m=admin&f=index",
    "/admin/index",
    "/admin/index/index",
    "/admin/home",
    "/admin/main",
    "/admin/dashboard",
    "/admin/welcome",
    "/admin/user/index",
    "/admin/manage",
    "/admin/",
    "/manage/",
    "/console/",
    "/admin/index.php",
    "/index/index",
    "/home/index",
    "/system/index",
)


def _text_of(out: Dict[str, Any]) -> str:
    if not isinstance(out, dict):
        return ""
    for key in ("text", "body", "content"):
        val = out.get(key)
        if isinstance(val, str) and val:
            return val
    data = out.get("data")
    if isinstance(data, dict):
        for key in ("text", "body", "content"):
            val = data.get(key)
            if isinstance(val, str) and val:
                return val
    return ""


def _status_of(out: Dict[str, Any]) -> int:
    if not isinstance(out, dict):
        return 0
    try:
        if out.get("status") is not None:
            return int(out.get("status") or 0)
    except Exception:  # noqa: BLE001
        pass
    data = out.get("data")
    if isinstance(data, dict):
        try:
            return int(data.get("status") or 0)
        except Exception:  # noqa: BLE001
            return 0
    return 0


def _origin(url: str) -> str:
    try:
        p = urlsplit(str(url or ""))
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}"
    except Exception:  # noqa: BLE001
        pass
    return ""


def verify_session(client: Any, base_url: str, session: str = "auth", *,
                   candidates: Optional[List[str]] = None,
                   timeout: int = 15, strict: bool = True) -> Dict[str, Any]:
    """回访后台候选页，判断 ``session`` 是否真的登录成功。"""
    base = _origin(base_url)
    if not base or not session:
        return {"ok": False, "verified": False, "session": session,
                "probe": "缺少目标 origin 或 session 名", "tried": []}
    from .cred_spray import _is_login_page      # 复用同一套登录页判定

    import re as _re

    _mark = _re.compile(r"(?i)管理|后台|退出|菜单|dashboard|logout|admin")
    tried: List[Dict[str, Any]] = []
    for path in (candidates or _ADMIN_CANDIDATES):
        url = urljoin(base + "/", path.lstrip("/"))
        try:
            out = client.request(method="GET", url=url, session=session,
                                 follow=False, timeout=timeout)
        except Exception as e:                  # noqa: BLE001
            tried.append({"url": url, "status": 0, "error": str(e)[:120]})
            continue
        status = _status_of(out)
        body = _text_of(out)
        # 代理错误页不是目标响应：不能据此判定"已进后台"（2026-12-01 假阳性）
        try:
            from .proxy_watch import is_proxy_error as _is_proxy_error

            if _is_proxy_error(out):
                tried.append({"url": url, "status": status, "len": len(body),
                              "verified": False, "proxy_error": True})
                continue
        except Exception:  # noqa: BLE001
            pass
        loc = ""
        headers = (out.get("headers") if isinstance(out, dict) else None) or {}
        if isinstance(headers, dict):
            loc = str(headers.get("location") or headers.get("Location") or "")
        login_page = _is_login_page(body) if body else False
        has_mark = bool(_mark.search(body or ""))
        entry: Dict[str, Any] = {"url": url, "status": status, "len": len(body),
                                 "login_page": login_page, "admin_marker": has_mark}
        if status == 200 and not login_page and (has_mark or not strict):
            tried.append(entry)
            return {"ok": True, "verified": True, "session": session,
                    "url": url, "status": status, "reason": "", "tried": tried,
                    "evidence": {"status": status, "len": len(body), "admin_marker": True,
                                 "login_page": False},
                    "probe": (f"session={session} 已登录：GET {url} → 200，"
                              + ("页面含后台标记（管理/菜单/退出）" if has_mark else "页面可访问且非登录页"))}
        if status in (301, 302, 303) and loc and not _is_login_page(loc):
            tried.append({**entry, "location": loc})
            return {"ok": True, "verified": True, "session": session,
                    "url": url, "status": status, "location": loc, "tried": tried,
                    "probe": (f"session={session} 已登录：GET {url} → {status}，"
                              f"跳转到 {loc}（非登录页）")}
        if login_page:
            entry["reason"] = "login_page"
        elif status == 200:
            entry["reason"] = "no_admin_marker"
        elif status in (301, 302, 303):
            entry["reason"] = "login_redirect"
        else:
            entry["reason"] = f"status_{status}"
        tried.append(entry)
    if tried and all(int(t.get("status") or 0) == 0 for t in tried):
        return {"ok": False, "verified": False, "unreachable": True, "session": session,
                "reason": "unreachable", "tried": tried,
                "evidence": {"status": 0, "login_page": False},
                "probe": ("目标不可达（连接错误/超时）：无法判断会话是否有效，"
                          "请先确认目标可访问再重试，不要把它当成登录失败")}
    _reason = str((tried[-1] if tried else {}).get("reason") or "no_candidate")
    return {"ok": False, "verified": False, "session": session, "reason": _reason,
            "tried": tried,
            "evidence": {"status": (tried[-1] if tried else {}).get("status"),
                         "login_page": bool((tried[-1] if tried else {}).get("login_page"))},
            "probe": (f"session={session} 未验证通过（reason={_reason}）：回访 {len(tried)} 个候选页，"
                      "没有出现“200 + 后台标记”的受保护页，不要当成已进后台")}


def _forms_from_html(html: str, base: str = "") -> List[Dict[str, Any]]:
    """从 HTML 里抽 ``<form>`` 的 action/method/字段名（纯文本，不引第三方解析器）。"""
    import re

    text = str(html or "")
    if not text:
        return []
    out: List[Dict[str, Any]] = []
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", text, re.I | re.S):
        attrs, inner = m.group(1), m.group(2)
        am = re.search(r"action\s*=\s*['\"]?([^'\"\s>]+)", attrs, re.I)
        mm = re.search(r"method\s*=\s*['\"]?([a-zA-Z]+)", attrs, re.I)
        action = (am.group(1) if am else "").replace("&amp;", "&").strip()
        if action and base and not action.lower().startswith(("http://", "https://")):
            action = urljoin(_origin(base) + "/", action.lstrip("/")) if _origin(base) else action
        fields = [str(n).strip() for n in re.findall(r"name\s*=\s*['\"]([^'\"]+)['\"]", inner, re.I)]
        fields = [f for f in fields if f][:12]
        out.append({
            "action": action,
            "method": (mm.group(1).upper() if mm else "POST"),
            "fields": fields,
        })
        if len(out) >= 8:
            break
    return out


def enumerate_actions(client: Any, url: str, session: str = "", *,
                      follow: bool = True, timeout: int = 20,
                      max_actions: int = 40) -> Dict[str, Any]:
    """抓页面并抽出动作路由 + 表单字段（把"数链接"变成一次调用）。"""
    target = str(url or "")
    if not target:
        return {"ok": False, "url": "", "actions": [], "forms": [],
                "probe": "缺少 url"}
    try:
        out = client.request(method="GET", url=target, session=session or None,
                             follow=follow, timeout=timeout)
    except Exception as e:                      # noqa: BLE001
        return {"ok": False, "url": target, "actions": [], "forms": [],
                "error": str(e)[:160], "probe": "请求失败，先确认 URL 可达"}
    status = _status_of(out)
    html = _text_of(out)
    from . import surface_facts

    surface = surface_facts.actions_from_html(html, target)
    actions: List[Dict[str, Any]] = []
    for r in surface.get("routes") or []:
        if not isinstance(r, dict):
            continue
        u = str(r.get("url") or "")
        if not u:
            continue
        query = urlsplit(u).query
        params = sorted({p.split("=", 1)[0] for p in query.split("&") if p})
        actions.append({"url": u, "params": params, "note": str(r.get("note") or "")})
        if len(actions) >= max_actions:
            break
    forms = _forms_from_html(html, target)
    probe = (
        f"GET {target} → {status}，抽到 {len(actions)} 个带参数的动作入口、{len(forms)} 个表单；"
        + ("下一步：挑与当前链节点相关的入口做参数矩阵（probe_param）"
           if actions else "页面没有暴露带参数的入口，先换页面/换会话再看")
    )
    return {"ok": status == 200, "url": target, "status": status,
            "len": len(html), "actions": actions, "forms": forms,
            "count": len(actions), "probe": probe}
