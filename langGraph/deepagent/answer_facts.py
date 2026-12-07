"""把用户对卡点问题的回答解析成「结构化事实」，而不是只当一段自由文本。

2026-12-02 实测：用户在卡点里回了后台账号口令，回答只被拼进下一轮的 goal 文本，
Planner 的 ``credentials`` 仍为空（日志 ``credential_question_skipped have_creds=False``），
于是模型把后台口令拿去试前台会员登录，报告结论写成"口令无效"，并重复追问同一条。

这个模块只做两件事：
1. :func:`extract` 从回答文本里抽出账号口令 / Cookie / URL / 参数键值；
2. :func:`render_block` / :func:`apply_goal` 把事实写回目标文本与 Planner 状态，
   让下一轮一开始就能「看到并直接用」这些前提。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

# 账号/口令对：admin/12345、admin:12345、root／toor
_PAIR_RE = re.compile(r"([A-Za-z][\w.\-]{1,31})\s*[/／:：]\s*([^\s,，;；、/／:：]{2,64})")
_ACCOUNT_RE = re.compile(
    r"(?:账号|帐户|用户名|用户|account|username|user)\s*[:：=是为]?\s*([A-Za-z][\w.\-]{1,31})",
    re.IGNORECASE,
)
_PASSWORD_RE = re.compile(
    r"(?:密码|口令|password|passwd|pwd)\s*[:：=是为]?\s*([^\s,，;；、]{2,64})",
    re.IGNORECASE,
)
_COOKIE_RE = re.compile(r"(?:cookie\s*[:：]?\s*)?\b([A-Za-z][\w\-]{2,31})=([^\s;,，；]{1,200})")
_URL_RE = re.compile(r"https?://[^\s'\"<>，；、]+")
_PARAM_RE = re.compile(r"(?:参数\s*)?\b([A-Za-z_][\w\-]{1,30})=([^\s&;,，；]{1,120})")
# 会话类 Cookie 名（用于直接把会话注入 http 客户端，避免"有 Cookie 却没用上"）
_SESSIONISH = (
    "phpsessid", "jsessionid", "sessionid", "session", "sess", "adminsid", "sid",
    "token", "auth", "jwt", "csrf", "xsrf", "connect.sid",
)
# 这些键不是"参数"，是账号/口令/Cookie 的别名，抽参数时跳过
_NOT_PARAMS = {
    "user", "username", "account", "name", "password", "passwd", "pwd", "pass",
    "cookie", "session", "token", "host", "url", "method",
}
_ADMIN_HINTS = (
    "admin", "后台", "管理", "manage", "console", "login", "登录", "账号", "口令", "密码", "cookie",
)


def _clean(value: str) -> str:
    v = str(value or "").strip().strip("`'\"`")
    return v.strip("。.,，;；：:")


def _span_overlaps(span, spans) -> bool:
    s, e = span
    for a, b in spans:
        if not (e <= a or s >= b):
            return True
    return False


def extract(answer: str) -> Dict[str, Any]:
    """回答文本 → 结构化事实。失败的猜测宁可不返回，也不要制造假凭据。"""
    text = str(answer or "")
    urls = [_clean(u) for u in _URL_RE.findall(text)]
    url_spans = [m.span() for m in _URL_RE.finditer(text)]

    cookies: List[Dict[str, str]] = []
    params: List[Dict[str, str]] = []
    for m in _COOKIE_RE.finditer(text):
        name, value = _clean(m.group(1)), _clean(m.group(2))
        if not name or not value or _span_overlaps(m.span(), url_spans):
            continue
        low = name.lower()
        item = {"name": name, "value": value}
        if any(low == s or low.endswith(s) or low.startswith(s) for s in _SESSIONISH):
            if item not in cookies:
                cookies.append(item)
        elif low not in _NOT_PARAMS and item not in params:
            params.append(item)

    creds: List[Dict[str, str]] = []
    for m in _PAIR_RE.finditer(text):
        user, pwd = _clean(m.group(1)), _clean(m.group(2))
        if not user or not pwd or _span_overlaps(m.span(), url_spans) or "/" in pwd:
            continue
        if user.lower() in _NOT_PARAMS or pwd.lower() in _NOT_PARAMS:
            continue
        item = {"user": user, "pass": pwd}
        if item not in creds:
            creds.append(item)

    acc = [_clean(x) for x in _ACCOUNT_RE.findall(text)]
    pwd = [_clean(x) for x in _PASSWORD_RE.findall(text)]
    if acc and pwd:
        # 账号 × 口令做过笛卡尔积容易造出一堆假组合（admin/12345、admin/密码…），
        # 只保留前两个账号 × 前两个口令，够用且不污染 credentials_view。
        for u in acc[:2]:
            for p in pwd[:2]:
                if "/" in p or not p:
                    continue
                item = {"user": u, "pass": p}
                if item not in creds:
                    creds.append(item)

    return {
        "credentials": creds[:5],
        "cookies": cookies[:5],
        "urls": urls[:5],
        "params": params[:8],
        "admin_hint": any(h in text.lower() for h in _ADMIN_HINTS),
    }


def is_empty(facts: Any) -> bool:
    if not isinstance(facts, dict):
        return True
    return not any(facts.get(k) for k in ("credentials", "cookies", "urls", "params"))


def render_block(facts: Any, max_chars: int = 700) -> str:
    """把事实渲染成注入目标/提示词的一段文本（空事实返回空串）。"""
    if is_empty(facts):
        return ""
    lines = ["【服务端已从你的回答里解析出下列前提事实——直接使用，不要再问同一件事】"]
    for c in (facts.get("credentials") or [])[:5]:
        lines.append(f"- 账号口令: {c.get('user')} / {c.get('pass')}")
    for c in (facts.get("cookies") or [])[:5]:
        lines.append(f"- 会话 Cookie: {c.get('name')}={c.get('value')}")
    if facts.get("cookies"):
        lines.append("- 服务端已把这些 Cookie 注入 session=user_cookie："
                     "直接 http_request(session=\"user_cookie\", url=后台动作页) 即可，"
                     "不要再走一遍登录。")
    for u in (facts.get("urls") or [])[:5]:
        lines.append(f"- 完整 URL: {u}")
    if facts.get("params"):
        pairs = ", ".join(f"{p.get('name')}={p.get('value')}" for p in facts["params"][:6])
        lines.append(f"- 参数键值: {pairs}")
    lines.append(
        "用法约束: 账号口令只能用在它对应的登录面（后台口令不要拿去试会员/前台登录）；"
        "有会话 Cookie 时用 http_request 的 headers 带上，或让工具用该会话请求后台动作页；"
        "把上面的值当作已确认事实，不要再用默认字典重复试同一组。"
    )
    return "\n".join(lines)[:max_chars]


def apply_to_planner(planner: Any, facts: Any, *, source: str = "user_answer") -> Dict[str, int]:
    """把事实写进 Planner 状态：credentials 去重追加、auth_session 标记、blocked 前提解除。"""
    stats = {"credentials": 0, "auth_session": 0}
    if is_empty(facts) or planner is None:
        return stats
    try:
        creds = list(getattr(planner, "credentials", None) or [])
    except Exception:  # noqa: BLE001
        creds = []
    known = {(str(c.get("user")), str(c.get("pass"))) for c in creds if isinstance(c, dict)}
    for c in facts.get("credentials") or []:
        key = (str(c.get("user")), str(c.get("pass")))
        if key in known:
            continue
        known.add(key)
        creds.append({"user": key[0], "pass": key[1], "source": source, "session": ""})
        stats["credentials"] += 1
    try:
        planner.credentials = creds[-12:]
    except Exception:  # noqa: BLE001
        pass
    if facts.get("cookies"):
        try:
            if not getattr(planner, "auth_session", ""):
                planner.auth_session = "user_cookie"
                stats["auth_session"] = 1
        except Exception:  # noqa: BLE001
            pass
    # 已有凭据/会话时，之前挂着"要凭据"的卡点应视为前提已满足，不要再问
    if stats["credentials"] or facts.get("cookies"):
        try:
            from .graph_support import _unblock_case  # 延迟导入避免循环

            for q in (getattr(planner, "user_questions", None) or []):
                if not isinstance(q, dict) or str(q.get("status") or "") != "pending":
                    continue
                if str(q.get("kind") or "") not in ("credential", "scope", "consent"):
                    continue
                q["status"] = "answered"
                q["answer"] = "（服务端已从回答中解析出凭据事实，自动收口）"
                q["auto_closed"] = True
            _unblock_case(planner) if callable(_unblock_case) else None
        except Exception:  # noqa: BLE001
            pass
    return stats


def apply_goal(planner: Any, goal: str) -> Dict[str, int]:
    """从续跑目标文本里恢复事实（新 run 的 Planner 是全新的，靠这一步接上）。"""
    text = str(goal or "")
    if not text:
        return {"credentials": 0, "auth_session": 0}
    facts = extract(text)
    return apply_to_planner(planner, facts, source="resume_goal")


# 追问去重：语义相近的问题不该反复弹（同一句话换个 blocked_at 就再问一次是实测最烦的一条）
def similar(a: str, b: str) -> float:
    """两个问题文本的相似度（0~1），用于跨轮/跨 run 的追问去重。"""
    x = re.sub(r"[\s，。；：、,.!?！？\"'`（）()\[\]【】]", "", str(a or ""))
    y = re.sub(r"[\s，。；：、,.!?！？\"'`（）()\[\]【】]", "", str(b or ""))
    if not x or not y:
        return 0.0
    if x == y:
        return 1.0
    from difflib import SequenceMatcher

    return SequenceMatcher(None, x[:400], y[:400]).ratio()


def is_repeat(candidate: str, asked: List[str], threshold: float = 0.72) -> bool:
    for old in asked or []:
        if similar(candidate, old) >= threshold:
            return True
    return False
