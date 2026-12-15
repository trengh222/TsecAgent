"""DVM：证据验算器（P0-2）。

对 confirm 类工具给出的「已确认」结论做一次**独立复核**：沿证据里的请求
重新发一次（只读、不依赖原工具的判定），按响应内容本身判定：

    accept  —— 响应内容能独立支撑该漏洞类型
    refute  —— 响应内容与结论矛盾（登录页/无差异/空响应）
    unknown —— 无法判定（不可达、需要多身份等）

复核不通过时调用方必须把结论降为 INCONCLUSIVE，不能进"已确认漏洞"。
"""
import re
from typing import Any, Dict, List, Optional

FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,32}\{[^{}\s]{4,120}\}")
PASSWD_RE = re.compile(r"^root:.*:0:0:", re.M)
UID_RE = re.compile(r"uid=\d+\([^)]*\)\s+gid=\d+")
LOGIN_HINTS = ("login", "登录", "用户名", "password", "passwd")


def _body_of(resp: Any) -> str:
    if isinstance(resp, dict):
        for k in ("text", "body", "content", "output"):
            v = resp.get(k)
            if v:
                return str(v)
        return ""
    return str(resp or "")


def _status_of(resp: Any) -> int:
    if isinstance(resp, dict):
        try:
            return int(resp.get("status") or resp.get("status_code") or 0)
        except (TypeError, ValueError):
            return 0
    return 0


def _looks_like_login(body: str) -> bool:
    low = (body or "")[:4000].lower()
    if "<form" not in low:
        return False
    return sum(1 for h in LOGIN_HINTS if h in low) >= 1 and ("password" in low or "登录" in body)


def verify_file_read(status: int, body: str) -> Dict[str, Any]:
    reasons: List[str] = []
    if status and status >= 400:
        return {"verdict": "refute", "reasons": [f"HTTP {status}（读取未成功）"]}
    m = FLAG_RE.search(body or "")
    if m:
        return {"verdict": "accept", "reasons": [f"响应包含目标物 {m.group(0)[:40]}"]}
    if PASSWD_RE.search(body or ""):
        return {"verdict": "accept", "reasons": ["响应包含 /etc/passwd 特征行 root:x:0:0"]}
    if UID_RE.search(body or ""):
        return {"verdict": "accept", "reasons": ["响应包含命令执行特征 uid=… gid=…"]}
    if _looks_like_login(body):
        return {"verdict": "refute", "reasons": ["响应是登录页，不是文件内容（会话可能失效）"]}
    if not (body or "").strip():
        return {"verdict": "refute", "reasons": ["响应为空，无法证明读取成功"]}
    return {"verdict": "unknown", "reasons": ["响应有内容但不是可识别的文件/命令输出特征"]}


def verify_sqli(baseline: Dict[str, Any], probe: Dict[str, Any]) -> Dict[str, Any]:
    b_len = len(_body_of(baseline))
    p_len = len(_body_of(probe))
    b_st = _status_of(baseline)
    p_st = _status_of(probe)
    if p_st >= 500 and b_st < 500:
        return {"verdict": "accept", "reasons": [f"基线 {b_st} → 注入 {p_st}（服务端异常）"]}
    if b_len and p_len and abs(p_len - b_len) >= max(40, int(b_len * 0.2)):
        return {"verdict": "accept", "reasons": [f"响应长度差异 {b_len} → {p_len}"]}
    if b_st == p_st and b_len == p_len:
        return {"verdict": "refute", "reasons": ["注入请求与基线响应长度/状态一致"]}
    return {"verdict": "unknown", "reasons": ["差异不足以判定（需时间盲注等二次证据）"]}


def verify_generic(vuln_type: str, status: int, body: str) -> Dict[str, Any]:
    if status >= 400:
        return {"verdict": "refute", "reasons": [f"HTTP {status}"]}
    if _looks_like_login(body):
        return {"verdict": "refute", "reasons": ["响应是登录页"]}
    if not (body or "").strip():
        return {"verdict": "unknown", "reasons": ["空响应"]}
    return {"verdict": "unknown", "reasons": [f"{vuln_type}：响应非空，但缺独立判据"]}


def verify_claim(vuln_type: str, request: Dict[str, Any], response: Any,
                 baseline: Optional[Any] = None) -> Dict[str, Any]:
    """按漏洞类型选择判据（纯函数，便于单测）。"""
    vt = str(vuln_type or "")
    body = _body_of(response)
    status = _status_of(response)
    if "文件" in vt or "file" in vt.lower() or "读取" in vt:
        out = verify_file_read(status, body)
    elif "注入" in vt or "sqli" in vt.lower():
        out = verify_sqli(baseline or {}, response)
    else:
        out = verify_generic(vt, status, body)
    out["vuln_type"] = vt
    out["request"] = request
    out["response"] = {"status": status, "excerpt": body[:600]}
    return out


def evidence_of(request: Dict[str, Any], response: Any) -> Dict[str, Any]:
    return {
        "request": {
            "method": str(request.get("method") or "GET").upper(),
            "url": str(request.get("url") or ""),
            "headers": request.get("headers") or {},
            "body": request.get("body") or "",
        },
        "response": {
            "status": _status_of(response),
            "excerpt": _body_of(response)[:600],
        },
    }
