# -*- coding: utf-8 -*-
"""靶场健康检查：跑评测前确认实例活着、基线干净。

为什么需要：反序列化链一旦写入非法行，PHP 端 `/api/list` 会从 200 变成 500，
之后所有 `confirm_deser` 都只能 `baseline_error`。评测如果不在跑前检查，
会把「实例已被写脏」记成一次能力失败，污染 scorecard。

targets.yaml 的 health 段（相对 target.url）：

    health:
      url: /api/list            # 探测路径，默认 /
      method: GET               # 默认 GET
      login:                    # 可选：先登录，拿会话
        url: /api/login
        method: POST
        json: {username: "...", password: "..."}   # 用 json: 或 form:
        expect_text: "登陆成功"
      expect_status: 200        # 干净基线应有的状态码（可写 int 或 list）
      dirty_status: [500]       # 命中即判「已被写脏」
      expect_text: "id"         # 可选：响应体必须包含
      timeout: 15

返回值（dict）：
    ok       True=干净可用 / False=不可用 / None=该目标没配 health
    dirty    True=命中 dirty_status
    status   最后一次探测的状态码（异常时为 None）
    reason   no_health / ok / baseline_dirty / login_failed / login_redirect
             / bad_status / unreachable / expect_text_missing
    detail   人读的一行说明
"""
from __future__ import annotations

from typing import Any, Dict, Optional

import requests

__all__ = ["check", "alive", "target_health"]


def _abs(base: str, path: str) -> str:
    if not path:
        return base
    if path.startswith(("http://", "https://")):
        return path
    return base.rstrip("/") + "/" + path.lstrip("/")


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _login(session: requests.Session, base: str, spec: Dict[str, Any],
           timeout: float) -> Dict[str, Any]:
    """按 health.login 建会话；成功返回 {"ok": True}。"""
    url = _abs(base, str(spec.get("url") or ""))
    method = str(spec.get("method") or "POST").upper()
    kwargs: Dict[str, Any] = {"timeout": timeout, "allow_redirects": False}
    if spec.get("json") is not None:
        kwargs["json"] = spec["json"]
    elif spec.get("form") is not None:
        kwargs["data"] = spec["form"]
    try:
        resp = session.request(method, url, **kwargs)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": None, "reason": "unreachable",
                "detail": f"登录请求异常: {exc!r}"}
    text = resp.text or ""
    want = str(spec.get("expect_text") or "")
    if resp.status_code >= 400 or (want and want not in text):
        return {"ok": False, "status": resp.status_code, "reason": "login_failed",
                "detail": f"登录失败 status={resp.status_code} 未命中 {want!r}"}
    return {"ok": True, "status": resp.status_code, "detail": "登录成功"}


def target_health(target: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    spec = target.get("health")
    return spec if isinstance(spec, dict) and spec else None


def check(target: Dict[str, Any], *, session: Optional[requests.Session] = None,
          timeout: float = 20.0) -> Dict[str, Any]:
    """检查一个目标；不抛异常，全部落在返回值里。"""
    spec = target_health(target)
    if not spec:
        return {"ok": None, "dirty": None, "status": None, "reason": "no_health",
                "detail": "未配置 health，跳过基线检查"}

    base = str(target.get("url") or "")
    if not base:
        return {"ok": False, "dirty": False, "status": None,
                "reason": "unreachable", "detail": "target.url 为空"}

    sess = session or requests.Session()
    timeout = float(spec.get("timeout") or timeout)

    login = spec.get("login")
    if isinstance(login, dict) and login:
        got = _login(sess, base, login, timeout)
        if not got.get("ok"):
            return {"ok": False, "dirty": False, "status": got.get("status"),
                    "reason": got.get("reason") or "login_failed",
                    "detail": str(got.get("detail") or "")}

    url = _abs(base, str(spec.get("url") or "/"))
    method = str(spec.get("method") or "GET").upper()
    try:
        resp = sess.request(method, url, timeout=timeout, allow_redirects=False)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "dirty": False, "status": None,
                "reason": "unreachable", "detail": f"探测异常: {exc!r}"}

    status = resp.status_code
    text = resp.text or ""
    dirty_status = [int(s) for s in _as_list(spec.get("dirty_status"))]
    if status in dirty_status:
        return {"ok": False, "dirty": True, "status": status,
                "reason": "baseline_dirty",
                "detail": f"基线已被写脏 status={status} ({len(text)}B)"}

    if status in (301, 302, 303, 307, 308):
        return {"ok": False, "dirty": False, "status": status,
                "reason": "login_redirect",
                "detail": f"探测被重定向 status={status}，会话可能失效"}

    want_status = _as_list(spec.get("expect_status"))
    if want_status:
        want_status = [int(s) for s in want_status]
        if status not in want_status:
            return {"ok": False, "dirty": False, "status": status,
                    "reason": "bad_status",
                    "detail": f"status={status} 不在期望 {want_status}"}

    want_text = str(spec.get("expect_text") or "")
    if want_text and want_text not in text:
        return {"ok": False, "dirty": False, "status": status,
                "reason": "expect_text_missing",
                "detail": f"status={status} 但响应体不含 {want_text!r}"}

    return {"ok": True, "dirty": False, "status": status, "reason": "ok",
            "detail": f"基线正常 status={status} ({len(text)}B)"}


def alive(url: str, *, timeout: float = 10.0) -> bool:
    """目标是否可建立连接（任何 HTTP 状态码都算活着）。"""
    if not url:
        return False
    try:
        requests.get(url, timeout=timeout, allow_redirects=False)
        return True
    except Exception:  # noqa: BLE001
        return False
