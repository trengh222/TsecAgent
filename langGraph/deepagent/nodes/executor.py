"""执行节点：拓扑排序与多 lane 并行执行。

方法体从 graph.py 原样搬出（未改语义），通过 mixin 组合进 DeepAgentGraph。
模块级工具函数与常量来自 ..graph_support。
"""

import asyncio
import functools
import json
import os
import re
import tempfile
import zlib
from collections import deque
from typing import Literal, Optional, Any, Dict, List, Callable, Set, Tuple, Iterator
from urllib.parse import urlparse

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import InMemorySaver
from langchain_core.language_models import BaseChatModel
import structlog

from ..context import DeepAgentState, STEExperience, PlannerContext, ReflectorContext, ExecutorContext
from .. import surface_facts
from .. import chain as chain_lib
from .. import baseline_probes
from .. import param_hunt
from .. import consent as _consent
from ..guard import AntiAddictionGuard
from ..mcp.executors.meta_executor import MetaToolExecutor
from ..memory import ContextCompressor
from ..agents import AgentOrchestrator

logger = structlog.get_logger(__name__)

from .. import graph_support
from ..graph_support import *  # noqa: F401,F403


# ── 会话有效性判定（5.4）────────────────────────────────────────────
# 旧实现：POST /login 返回 200/301/302 且响应里有 Set-Cookie 就记"已学到会话"。
# 但登录页本身就会 200 + 发 CSRF Cookie —— 2026-11-27 实测 6 次"学到会话"后
# 后台仍 302。这里把判定拆成"登录响应是否像成功"与"回访是否真的解锁"两步。
_LOGIN_VIEW_RE = re.compile(r"(login|signin|logon|passport|dologin)", re.I)
_LOGIN_FAIL_RE = re.compile(
    r"(密码错误|用户名或密码|账号或密码|登录失败|验证码|验证码错误|账号已被锁定|重试|"
    r"incorrect|invalid|failed|bad credentials|too many)", re.I)
_LOGIN_OK_RE = re.compile(
    r"(退出|注销|logout|sign ?out|欢迎您|控制台|dashboard|管理后台|admin ?panel|"
    r"welcome)", re.I)
_ADMIN_PATH_RE = re.compile(r"(admin|manage|console|system|dashboard)", re.I)
# 页面里还有密码输入框 = 还是登录页。用它代替"URL 里有没有 login 字样"：后台改密页
# 也叫 password，但表单里是 old_password/new_password，没有 type=password 的单输入登录框。
_PW_INPUT_RE = re.compile(r"type\s*=\s*[\"']?password", re.I)


async def _route_execute(meta_executor: Any, task: Dict[str, Any], *,
                         timeout: Optional[float] = None,
                         state: Any = None) -> Dict[str, Any]:
    """子代理任务优先交给代理自己的 handle()；无法接管时回退旧执行路径。

    之所以做在 executor 里而不是替换整条执行链：旧链上的事实入库、覆盖账本、
    形状闸门、确证入账都还复用；这里只换"谁调用工具"这一层。
    """
    if isinstance(task, dict) and str(task.get("source") or "") == "subagent":
        try:
            from ..subagents import runtime as _agent_runtime
            _res = await _agent_runtime.execute(meta_executor, task,
                                               timeout=timeout, state=state)
            if _res is not None:
                return _res
        except Exception as _exc:  # noqa: BLE001
            logger.warning("subagent_runtime_failed", error=str(_exc)[:160])
    return await meta_executor.execute(task)


def _safe_urljoin(base: str, ref: str) -> str:
    """把 Location/相对链接拼成绝对 URL；拼不出来就返回空串（不抛异常）。"""
    from urllib.parse import urljoin as _urljoin
    try:
        out = _urljoin(str(base or ""), str(ref or ""))
    except Exception:  # noqa: BLE001
        return ""
    return out if out.lower().startswith(("http://", "https://")) else ""


def _landing_candidates(login_url: str, location: str = "", surface: Any = None) -> List[str]:
    """登录后该回访/枚举哪些地址——**只用目标自己给出的证据**，不写死产品路径。

    证据优先级：
      1. 登录响应的 ``Location``（服务器自己说的"登录成功后去哪"）；
      2. surface 里被 3xx/401/403 拦下的入口（说明它需要登录，登录后才进得去）；
      3. 登录页自身（登录后通常会被重定向走，或至少不再显示登录表单）；
      4. 站点根 ``/``（最弱，但任何站点都有）。
    """
    base = _origin_of(login_url)
    if not base:
        return []
    out: List[str] = []

    def _add(u: str) -> None:
        u = str(u or "").strip()
        if u and u.lower().startswith(("http://", "https://")) and u not in out:
            out.append(u)

    if location:
        _add(_safe_urljoin(base + "/", location))
    for route in (surface or {}).get("routes") or []:
        if not isinstance(route, dict):
            continue
        # 软404（回应相近但内容不存在，如永远 403 的 /flag）不能作为
        # “登录后才進得去”的入口证据，否则补测绘会抓错页。
        if str(route.get("existence") or "").strip().lower() == "soft":
            continue
        try:
            st = int(route.get("status") or 0)
        except Exception:  # noqa: BLE001
            st = 0
        if st not in (301, 302, 303, 401, 403):
            continue
        _add(_safe_urljoin(base + "/", str(route.get("url") or "")))
    _add(_safe_urljoin(base + "/", login_url))
    _add(base + "/")
    return out[:6]


def _forced_surface_url(base: str, auth_landing: str = "", surface: Any = None) -> str:
    """认证补测绘抓哪一页：已验证的落地页 > surface 里需登录的入口 > 站点根。

    失败 run 的证据：登录真实建会话时 ``_auth_landing`` 可能为空（会话来自
    页面验证而非 login Location），只抓站点根 `/` 只能看到公共链接，后台动作
    （如 ``downloadtheme``、``editTemplate``）永远进不了 surface。此时优先
    选 surface 里 3xx（受保护入口通常先被重定向）再选 401/403 的入口，最后
    才用 ``_landing_candidates``/站点根；全部来自目标自己的证据，不写死产品
    路径。
    2026-12-15 实测：同时存在 ``/flag`` 403 与 ``/admin.php`` 301 时按原顺序
    误选了 ``/flag``，补测绘拿不到后台链接，故 3xx 必须排在 401/403 前。
    """
    landing = str(auth_landing or "").strip()
    if landing:
        return landing
    raw = str(base or "").strip().rstrip("/")
    if not raw:
        return ""
    origin = _origin_of(raw) or raw

    def _first_route(statuses) -> str:
        for route in (surface or {}).get("routes") or []:
            if not isinstance(route, dict):
                continue
            if str(route.get("existence") or "").strip().lower() == "soft":
                continue
            try:
                st = int(route.get("status") or 0)
            except Exception:  # noqa: BLE001
                st = 0
            if st not in statuses:
                continue
            u = _safe_urljoin(origin + "/", str(route.get("url") or ""))
            if u:
                return u
        return ""

    for _group in ((301, 302, 303), (401, 403)):
        hit = _first_route(_group)
        if hit:
            return hit
    # 续跑恢复的 surface 往往只剩 existence 而没存 status（status=0），
    # 此时退到“已证实存在且带查询参数的动作页”（排除登录页），例如
    # 登录后才会渲染的 /admin.php?m=admin&f=index；仍全部来自目标自身证据。
    for route in (surface or {}).get("routes") or []:
        if not isinstance(route, dict):
            continue
        if str(route.get("existence") or "").strip().lower() != "real":
            continue
        rel = str(route.get("url") or "").strip()
        if "?" not in rel or "login" in rel.lower():
            continue
        u = _safe_urljoin(origin + "/", rel)
        if u:
            return u
    cands = _landing_candidates(raw + "/", "", surface)
    return cands[0] if cands else raw + "/"


def _merge_results_into_surface(planner: Any, results: Any) -> int:
    """把本轮 http_surface/http_request 结果立即并入 planner.surface。

    chanzhi 偶发失败：登录后自动抓取的后台动作页只进了 results，要等下一轮
    planner 才合并；本轮 rounds_exhausted/pause 后动作链接随 session_state 丢失。
    返回合并进 surface 的结果条数。
    """
    if planner is None or not isinstance(results, list):
        return 0
    from ..graph_support import _surface_from_result
    surf = dict(getattr(planner, "surface", None) or {})
    target = str(surf.get("target") or "")
    merged = 0
    for r in results:
        try:
            one = _surface_from_result(r, target)
        except Exception:  # noqa: BLE001
            one = None
        if one:
            surf = surface_facts.merge(surf, one)
            merged += 1
    if merged:
        planner.surface = surf
    return merged


def _origin_of(text: str) -> str:
    """从文本/URL 里取 origin（scheme://host:port）。

    `_goal_target_url("http://h/admin.php?m=user&f=login")` 会原样返回整条 URL，
    拼上 "/admin.php" 就变成 h/admin.php?m=login/admin.php —— 2026-11-29 实测
    会话验证因此永远失败（先用 _origin_of 截掉 path/query）。
    """
    raw = str(text or "").strip()
    if not raw:
        return ""
    m = re.search(r"https?://[^\s'\"<>）)]+", raw)
    if not m:
        return ""
    from urllib.parse import urlsplit as _urlsplit
    sp = _urlsplit(m.group(0))
    return f"{sp.scheme}://{sp.netloc}" if sp.scheme and sp.netloc else ""


def _http_status(out: Any) -> int:
    """从工具输出里取 HTTP 状态码（兼容 output/data 嵌套）。"""
    if isinstance(out, dict):
        try:
            if out.get("status"):
                return int(out.get("status") or 0)
        except Exception:  # noqa: BLE001
            return 0
        data = out.get("data")
        if isinstance(data, dict):
            try:
                return int(data.get("status") or 0)
            except Exception:  # noqa: BLE001
                return 0
    return 0


def _http_headers(out: Any) -> Dict[str, Any]:
    if isinstance(out, dict):
        h = out.get("headers")
        if isinstance(h, dict):
            return {str(k).lower(): v for k, v in h.items()}
        d = out.get("data")
        if isinstance(d, dict) and isinstance(d.get("headers"), dict):
            return {str(k).lower(): v for k, v in d["headers"].items()}
    return {}


def _http_text(out: Any) -> str:
    if isinstance(out, dict):
        for key in ("text", "body", "content"):
            if isinstance(out.get(key), str):
                return out[key]
        d = out.get("data")
        if isinstance(d, dict):
            for key in ("text", "body", "content"):
                if isinstance(d.get(key), str):
                    return d[key]
    return ""


def _login_verdict(*, method: str, url: str, status: int, location: str,
                   body: str, cookie_set: bool) -> str:
    """判定一次请求是不是"登录成功"：success / failure / unknown。

    成功条件（任一）：302/301 跳到非登录页；或 200 且正文有"退出/欢迎/控制台"等痕迹。
    失败优先：正文出现"密码错误/验证码/锁定"等关键词时一律 failure，
    防止"登录失败页 200 + Set-Cookie"被当成成功。
    """
    _m = str(method or "GET").upper()
    _u = str(url or "")
    if str(status) not in ("200", "301", "302", "303"):
        return "unknown"
    if not (_m == "POST" or _LOGIN_VIEW_RE.search(_u)) and not _ADMIN_PATH_RE.search(_u):
        return "unknown"
    _loc = str(location or "")
    if _LOGIN_FAIL_RE.search(str(body or "")):
        return "failure"
    if int(status) in (301, 302, 303):
        if _loc and not _LOGIN_VIEW_RE.search(_loc):
            return "success"
        return "failure" if _loc else "unknown"
    if _LOGIN_OK_RE.search(str(body or "")) and "password" not in str(body or "").lower():
        return "success"
    if cookie_set and _LOGIN_VIEW_RE.search(_u) and "password" in str(body or "").lower():
        # 登录页回显（带表单）说明还停在登录界面
        return "failure"
    return "unknown"


_LOGIN_STUB_RE = re.compile(
    r"(?:self|top|window|document|parent)\s*\.\s*location\s*(?:\.href)?\s*=", re.I
)


def _login_stub_body(body: str) -> bool:
    """是不是"200 但其实是 JS 跳登录"的壳页。

    很多 CMS（禅知、部分 PHP 后台）对匿名请求返回 200 + 一段脚本
    `self.location='/admin.php?m=user&f=login...'`。旧判定只看
    `status==200 and "/admin" in url`，就把空会话记成"已登录"，
    进而让卡点判定误以为会话前提已满足（2026-12-01 实测）。
    """
    text = str(body or "")
    if not text:
        return False
    low = text.lower()
    has_login = ("login" in low) or ("登录" in text) or ("passport" in low)
    if not has_login:
        return False
    if _LOGIN_STUB_RE.search(text):
        return True
    # 极小的 200 页 + 脚本跳转，也按"被拦"处理
    return len(text) < 600 and "<script" in low and "location" in low


def _admin_page_ok(url: str, status: Any, body: Any) -> bool:
    """200 的 admin 路径不一定是后台页：登录页 /admin.php?m=user&f=login 也是 200。

    2026-12-15 复现：user_cookie 会话访问登录页得到 200，旧判定只看
    status+admin 路径，把未登录会话记成 auth_session_learned（how=admin），
    覆盖了已由 cred_spray 验证的 auth 会话，后续 confirm_file_read 全被
    session_missing 拦掉 → 4 轮 no_finding。
    """
    u = str(url or "")
    b = str(body or "")
    try:
        st = int(status or 0)
    except Exception:  # noqa: BLE001
        st = 0
    if st != 200 or not _ADMIN_PATH_RE.search(u):
        return False
    if _LOGIN_VIEW_RE.search(u) or _PW_INPUT_RE.search(b):
        return False
    if _login_stub_body(b):
        return False
    return True


def _skill_ctx(state: Any) -> Dict[str, Any]:
    """技能步骤占位符的上下文（执行前的兜底展开用，与 planner._skill_ctx 同源）。"""
    planner = getattr(state, "planner", None)
    base = ""
    try:
        base = _goal_target_url(str(getattr(state, "current_goal", "") or ""))
    except Exception:  # noqa: BLE001
        base = ""
    if not base:
        base = str(((getattr(planner, "surface", None) or {}) if planner is not None else {}).get("target") or "")
    focus = (getattr(planner, "focus", None) or {}) if planner is not None else {}
    url, param = "", ""
    try:
        from .. import caido_facts as _cf
        store = _cf.for_session()
        for f in store.all(_cf.T_PARAM):
            ps = [p for p in ((f.value or {}).get("params") or [])
                  if str(p).lower() in _cf._INTERESTING_PARAMS]
            if ps:
                param = str(ps[0])
                url = str(((f.evidence or {}).get("url") or ""))
                break
    except Exception:  # noqa: BLE001
        pass
    if not param:
        _blob = " ".join([str((focus or {}).get("next_node") or ""),
                          str((focus or {}).get("blocked_at") or "")]).lower()
        for _p in ("theme", "file", "path", "template", "tpl", "url", "page",
                   "id", "dir", "load", "read", "download", "attach", "src", "name"):
            if re.search(rf"\b{_p}\b", _blob):
                param = _p
                break
    if not url:
        url = base
    session = str(getattr(planner, "auth_session", "") or "auth") if planner is not None else "auth"
    try:
        from .. import chain as _chain
        _vals = _chain.probe_values(str(getattr(state, "current_goal", "") or ""))
        _value = _vals[0] if _vals else ""
    except Exception:
        _value = ""
    return {"url": url, "base": base, "param": param, "session": session,
            "value": _value}


def _http_sig(result: Dict[str, Any]) -> Optional[Tuple[int, int]]:
    """HTTP 结果签名 (status, len)：形状去重靠它判断"换了取值响应是否真的变了"。"""
    if not isinstance(result, dict):
        return None
    out = result.get("output")
    status = _http_status(out)
    if not status:
        return None
    length = 0
    if isinstance(out, dict):
        try:
            length = int(out.get("len") or 0)
        except Exception:  # noqa: BLE001
            length = 0
        if not length:
            text = _http_text(out)
            length = len(text) if text else 0
    return (status, length)


def _result_sig(result: Dict[str, Any]) -> Optional[Tuple[int, int]]:
    """结果签名：HTTP 用 (status, len)，Python 用 (crc32(输出归一), len)。

    形状闸门原来只看 HTTP，execute_python 的任务无限重复（同一脚本改个字面量重跑）
    从来没被拦过。Python 没有状态码，用输出正文的 crc32 + 长度当签名：输出一变就
    说明真探到了新东西（计数归零），输出一模一样才算重复；空输出也计入
    （「跑了但什么都没打印」重复多次同样是空转）。
    """
    if not isinstance(result, dict):
        return None
    sig = _http_sig(result)
    if sig is not None:
        return sig
    out = result.get("output")
    text = None
    if isinstance(out, dict):
        for _k in ("stdout", "result", "text", "data", "error"):
            _v = out.get(_k)
            if isinstance(_v, str):
                text = _v
                break
        if text is None:
            try:
                text = json.dumps(out, sort_keys=True, ensure_ascii=False, default=str)
            except Exception:  # noqa: BLE001
                text = str(out)
    elif isinstance(out, str):
        text = out
    if text is None:
        return None
    # 空输出也算签名：「跑了但什么都没打印」重复 4 次同样是空转，不能因为
    # 拿不到正文就永远放行。
    body = re.sub(r"\s+", " ", str(text)).strip()
    return (zlib.crc32(body.encode("utf-8", "ignore")) & 0xFFFFFFFF, len(body))


def _shape_gate(task: Dict[str, Any], store: Optional[Dict[str, Any]],
                max_tries: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """形状重复闸门：同"方法+路径+参数名"连续拿到同样响应 → 返回跳过信息。

    返回 None 表示放行；否则 {"shape","same","sig"}。链上关键动作（_task_is_core）
    永远放行——它换取值往往正是利用本身，掐掉就永远打不穿。

    确定性参数矩阵（服务端按 surface 生成的 ``label=param_hunt`` 探针）同样放行：
    它本来就要"同一个形状换编码/payload"逐个试，总额度由 ``param_hunt.MAX_TOTAL``
    控制，不该被"连续同响应"的启发式提前掐断——参数编码不对时，前几次响应完全
    可能一模一样。
    """
    if not isinstance(task, dict):
        return None
    if str((task.get("arguments") or {}).get("label") or "") == "param_hunt":
        return None
    shape = _request_shape(task)
    if not shape:
        return None
    try:
        rec = (store or {}).get(shape) or {}
        same = int(rec.get("same") or 0)
        sig = rec.get("sig")
    except Exception:  # noqa: BLE001
        return None
    limit = int(max_tries if max_tries is not None else _SHAPE_MAX_TRIES)
    if same < limit or graph_support._task_is_core(task):
        return None
    return {"shape": shape, "same": same, "sig": sig}


_FILE_READ_HINTS = ("flag", "download", "read", "file", "path", "theme",
                    "filename", "export", "log", "backup", "config",
                    "../", "/etc/", "%2f", "template", "attach")


def _confirm_target_ok(tool: str, task: Dict[str, Any]):
    """confirm_* 只能打“漏洞形状”的目标，返回 (ok, 原因)。

    2026-12-08 实测：planner 用 confirm_file_read 打 /api/users、用
    confirm_upload 打 /admin.php，DVM 判 refute 后仍反复重试。执行前拦掉
    语义不符的目标，把原因交回 planner 让它换路。
    """
    args = task.get("arguments") or {}
    url = str(args.get("url") or "").lower()
    blob = (url + " " + " ".join(str(v).lower() for v in args.values()))[:600]
    if tool == "confirm_file_read":
        if any(h in blob for h in _FILE_READ_HINTS):
            return True, ""
        return False, ("目标没有文件读取形状（无 flag/file/path/theme/download 等参数），"
                       "应改用 http_request/http_fuzz 观察响应，或先确认文件读取入口")
    if tool == "confirm_upload":
        if any(h in blob for h in ("upload", "file", "image", "avatar", "attach", "import")):
            return True, ""
        return False, "目标没有上传形状，应改用 http_request 探测上传入口"
    return True, ""



def _diff_signal(blob: str) -> str:
    """把差异来源归到漏洞族：sql/xss/redirect/ssti/ssrf/cmdi/file，认不出返回 ""。"""
    b = str(blob or "").lower()
    if any(k in b for k in ("sql syntax", "mysql", "sqlstate", "you have an error in your sql")):
        return "sql"
    if any(k in b for k in ("<script", "onerror", "反射", "reflected", "xss")):
        return "xss"
    if any(k in b for k in ("location:", "redirect", "跳转", "302", "301")):
        return "redirect"
    if any(k in b for k in ("{{", "${", "<%", "template", "模板")):
        return "ssti"
    if any(k in b for k in ("callback", "回连", "oob", "dnslog")):
        return "ssrf"
    if any(k in b for k in ("command", "shell", "命令", "rce")):
        return "cmdi"
    if any(k in b for k in ("file", "path", "download", "文件", "读取")):
        return "file"
    return ""


def _collect_param_diffs(results) -> list:
    """从工具结果里通用地提取"参数差异"（hits/params/param_effective 三种形状）。"""
    import re as _re
    out, seen = [], set()
    _DIFF = _re.compile(r"different|hit|差异|命中|param_effective[=:\s]*True", _re.I)

    def _add(url: str, name: str, source: str, blob: str = "") -> None:
        key = (url, name.lower())
        if not name or key in seen:
            return
        seen.add(key)
        out.append({"param": name, "url": url, "source": source,
                    "signal": _diff_signal(blob)})

    for r in (results or []):
        if not isinstance(r, dict):
            continue
        url = str(r.get("url") or "")
        tool = str(r.get("tool") or "")
        hits = r.get("hits")
        if isinstance(hits, list):
            for h in hits:
                if isinstance(h, dict) and h.get("name"):
                    _add(url, str(h.get("name")), tool,
                         " ".join(str(h.get(k) or "") for k in ("status", "verdict", "evidence", "diff")))
            continue
        params = r.get("params")
        if isinstance(params, list):
            for p in params:
                if not isinstance(p, dict):
                    continue
                blob = " ".join(str(p.get(k) or "") for k in ("status", "verdict", "diff", "effective"))
                name = str(p.get("name") or p.get("param") or "")
                if name and _DIFF.search(blob):
                    _add(url, name, tool, blob)
            continue
        name = str(r.get("param") or "")
        blob = " ".join(str(r.get(k) or "") for k in
                        ("verdict", "param_effective", "diff", "status", "evidence"))
        if name and _DIFF.search(blob):
            _add(url, name, tool, blob)
    return out[:30]


def _harvest_credentials(results, planner) -> int:
    """从任意工具结果里登记（a）HTTP 状态（b）响应中泄露的账号口令。纯结构识别。"""
    import re as _re
    _USER = _re.compile(r'"(?:username|user|account)"\s*:\s*"([^"]{2,64})"', _re.I)
    _PASS = _re.compile(r'"(?:password|passwd|pwd)"\s*:\s*"([^"]{2,96})"', _re.I)
    creds = list(getattr(planner, "leaked_creds", None) or [])
    seen = {(str(c.get("username")), str(c.get("password"))) for c in creds}
    stmap = dict(getattr(planner, "http_status_map", None) or {})
    added = 0
    for r in (results or []):
        if not isinstance(r, dict):
            continue
        url = str(r.get("url") or "")
        status = r.get("status")
        if isinstance(status, int) and url.startswith("http"):
            stmap[url] = status
        _out = r.get("body") or r.get("output") or ""
        if isinstance(_out, dict):
            # meta_executor 包装后的结果 output 是 dict：正文在 text/body 字段里，
            # 整体 json.dumps 会把内层引号转义成 \"，双引号正则匹配不到
            # → 直接取正文字段，并把转义引号还原后再匹配（flow-n22945a 实测漏抓）。
            import json as _json_h
            _parts = [str(_out.get(k) or "") for k in ("text", "body", "content", "stdout")]
            try:
                _parts.append(_json_h.dumps(_out, ensure_ascii=False))
            except Exception:  # noqa: BLE001
                pass
            blob = "\n".join(p for p in _parts if p)[:20000]
            if '\\"' in blob:
                blob += "\n" + blob.replace('\\"', '"')
        else:
            blob = str(_out)[:20000]
        if not blob:
            continue
        u = _USER.search(blob)
        p = _PASS.search(blob)
        if u and p:
            key = (u.group(1), p.group(1))
            if key not in seen:
                seen.add(key)
                creds.append({"username": key[0], "password": key[1], "url": url})
                added += 1
    planner.http_status_map = dict(list(stmap.items())[-80:])
    planner.leaked_creds = creds[-20:]
    return added


def _same_url_path(a: str, b: str) -> bool:
    try:
        pa = urlparse(str(a or ""))
        pb = urlparse(str(b or ""))
        # 树里的 write_url 可能是相对路径（/api/update），任务里是绝对 URL；
        # 一端没有 host 时只比 path，否则比 scheme+host+path。
        if not pa.netloc or not pb.netloc:
            return pa.path.rstrip("/") == pb.path.rstrip("/")
        return ((pa.scheme, pa.netloc, pa.path.rstrip("/"))
                == (pb.scheme, pb.netloc, pb.path.rstrip("/")))
    except Exception:  # noqa: BLE001
        return False


def _root_orchestrator_enabled() -> bool:
    return str(os.getenv("AGENT_ROOT_ORCHESTRATOR", "0")).strip().lower() in (
        "1", "true", "yes", "on",
    )


_ROOT_ORCH_ALLOW = frozenset({
    "spawn_agent", "wait_agents", "finish_scan", "list_subagent_skills",
    "think", "ask_user", "ask_human",
})


def _root_exec_blocked(tool: str, task: Any = None) -> bool:
    """纯编排模式（AGENT_ROOT_ORCHESTRATOR=1）：root 只调度，不亲自向目标发包。

    只拦 LLM 规划出的 root 任务；服务端确定性注入（测绘/弱口令/参数猎取/链推进）
    带 ``_origin="system"``，属于引擎基础设施，不属于 root 的自主发包，放行。
    """
    if not _root_orchestrator_enabled():
        return False
    if isinstance(task, dict) and str(task.get("_origin") or "") == "system":
        return False
    return str(tool or "").strip() not in _ROOT_ORCH_ALLOW


def _state_session_id(state: Any) -> str:
    """LangGraph 状态可能是 dataclass/对象，也可能是 dict；取会话号统一走这里。"""
    if isinstance(state, dict):
        return str(state.get("session_id") or "")
    return str(getattr(state, "session_id", "") or "")


def _deser_signal(planner: Any) -> bool:
    """planner 是否已经掌握“这里有反序列化 sink”的证据（用于守卫 fail-closed）。"""
    audit = getattr(planner, "source_audit", None) if planner is not None else None
    if not isinstance(audit, dict):
        return False
    if audit.get("deser"):
        return True
    for s in audit.get("sinks") or []:
        if isinstance(s, dict) and str(s.get("kind") or "").lower() in ("unserialize", "deser", "deserialization", "phar"):
            return True
    blob = json.dumps(audit, ensure_ascii=False, default=str)[:24000].lower()
    return "unserialize(" in blob or "deserialize(" in blob


_JWT_TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}")


def _note_jwt_tokens(planner: Any, results: Any, round_no: int = 0) -> None:
    """从工具原始输出里登记 JWT（AuthAgent 下一轮据此排 confirm_jwt 确证）。

    只在结果 JSON 里扫，字符串长度截断防大响应拖慢；按 token 去重，最多 12 条。
    """
    if planner is None or not results:
        return
    rows = [r for r in (getattr(planner, "jwt_tokens", None) or []) if isinstance(r, dict)]
    seen = {str(r.get("token") or "") for r in rows}
    for r in results:
        try:
            out = r.get("output") if isinstance(r, dict) else None
            if out is None:
                continue
            task = r.get("task") if isinstance(r, dict) else None
            args = (task or {}).get("arguments") if isinstance(task, dict) else None
            url = str((args or {}).get("url") or "")
            tool = str((task or {}).get("tool") or "") if isinstance(task, dict) else ""
            blob = json.dumps(out, ensure_ascii=False, default=str)[:16000]
            for m in _JWT_TOKEN_RE.finditer(blob):
                tok = m.group(0)
                if tok in seen:
                    continue
                seen.add(tok)
                rows.append({"token": tok, "url": url, "tool": tool,
                             "round": int(round_no or 0)})
                if len(rows) >= 12:
                    break
            if len(rows) >= 12:
                break
        except Exception:  # noqa: BLE001
            continue
    planner.jwt_tokens = rows[-12:]


_AUTH_PATH_HINTS = ("login", "logout", "signin", "signup", "register", "token", "auth", "captcha")


def _is_auth_path(url: str) -> bool:
    try:
        p = urlparse(str(url or "")).path.lower()
    except Exception:  # noqa: BLE001
        p = str(url or "").lower()
    return any(h in p for h in _AUTH_PATH_HINTS)


def _note_store_health(planner: Any, tool: str, out: Any) -> None:
    """把 confirm_deser 的写后健康信号写回 planner（二段式熔断的决策点）。

    - 写后触发端变坏（store_damaged）→ store_dirty=True，预算归零；
    - 判定 confirmed 且属于反序列化 → deser_confirmed=True（进入候选升级阶段）；
    - 真正执行过写入 → store_writes 累计（观测/预算依据）。
    """
    if planner is None or not isinstance(out, dict):
        return
    if out.get("store_damaged"):
        if not getattr(planner, "store_dirty", False):
            logger.warning("store_dirty_detected", tool=str(tool)[:48],
                           url=str(out.get("url") or "")[:100],
                           evidence=str(out.get("evidence") or "")[:180])
        planner.store_dirty = True
        planner.deser_write_budget = 0
    try:
        rows = out.get("rows") or []
        wrote = any(isinstance(r, dict) and r.get("stage") == "write"
                    and int(r.get("status") or 0) > 0 for r in rows)
        if wrote:
            planner.store_writes = int(getattr(planner, "store_writes", 0) or 0) + 1
    except Exception:  # noqa: BLE001
        pass
    text = f"{out.get('vuln_type') or ''} {out.get('probe') or ''}".lower()
    if (str(out.get("verdict") or "").lower() == "confirmed"
            and ("反序列化" in text or "deser" in text)):
        planner.deser_confirmed = True


def _stored_sink_write_guard(task: Dict[str, Any], planner: Any, session_id: str = "") -> str:
    """存储型 sink 的写入统一交给 confirm_deser；手工写坏库会让触发端永久 500。

    2026-12-13 25421 二次污染后改为 fail-closed：
    - 本会话树/同 host 最近树里的写边 → 拦；
    - 取不到写边但 planner 已有反序列化证据（源码审计）→ 非认证接口一律禁写；
    - 任何取树异常都记 error 日志，不再静默 pass。
    """
    if str(task.get("tool") or "") != "http_request":
        return ""
    args = task.get("arguments") or {}
    if not isinstance(args, dict):
        return ""
    if str(args.get("method") or "GET").upper() not in ("POST", "PUT", "PATCH"):
        return ""
    url = str(args.get("url") or "")
    if not url:
        return ""
    # 第二段熔断：触发端已经被写脏（基线 5xx/不可解析），任何存储型写入都只会
    # 加深损坏——包括"再试一个 gadget 候选"。此时转只读链或等目标重置。
    if getattr(planner, "store_dirty", False):
        return ("触发端已被写脏（读取基线 5xx/不可解析），所有存储型写入已冻结；"
                "改用只读链取证，或等目标数据重置后再测")
    try:
        from .. import tree as _tree
        sid = str(session_id or getattr(planner, "session_id", "") or "")
        urls = _tree.write_urls(sid, url=url)
    except Exception as _ge:  # noqa: BLE001
        logger.error("stored_sink_guard_error", url=url[:120], error=str(_ge)[:160])
        urls = []
    for w in urls:
        if w and _same_url_path(url, w):
            return ("存储型 sink 的写入已由 confirm_deser 统一执行；"
                    "手工写入任意字符串/残缺对象会破坏触发端基线（表会永久 500）")
    if not urls and _deser_signal(planner) and not _is_auth_path(url):
        return ("源码审计已发现反序列化 sink，但当前会话缺少写边清单；"
                "非认证接口一律禁止手工写（fail-closed），请改用 confirm_deser")
    return ""


def _forced_surface_target(planner, learned_session: str = "") -> str:
    """需要补测绘的认证 session；已用同一 session 补过测绘则返回空串。

    2026-12-15 实测：续跑时 goal 里的 Cookie 让 ``planner.auth_session`` 先被记成
    ``user_cookie``（未真正带 Cookie 的会话），强制补测绘用错会话只抓到登录页；
    随后真实验证会话 ``auth`` 出现时 ``forced_surface`` 已是 True，后台入口再也没进
    surface，param_hunt 全程无候选。这里按“已补测绘的 session”判断：验证会话变了
    就重跑一次补测绘。已验证会话（``learned_session``）优先于 planner 记录。
    """
    sess = str(learned_session or getattr(planner, "auth_session", "") or "")
    if not sess:
        return ""
    prev = str(getattr(planner, "forced_surface_session", "") or "")
    if getattr(planner, "forced_surface", False) and prev == sess:
        return ""
    return sess


class ExecutorMixin:
    """执行节点：拓扑排序与多 lane 并行执行。"""

    async def _executor_node(self, state: DeepAgentState) -> DeepAgentState:
        """执行节点 - 依赖排序后多模态并行执行任务（§8 Finder）。\n\n        并行策略：\n        - 预检阶段串行（guard 防沉迷 + 指纹硬去重，保证检查逻辑顺序一致）\n        - 执行阶段按模态分道：无状态工具（execute_python/knowledge_*）信号量 3 并发；\n          shell/browser/proxy 各为一条串行道（守护各自会话，互不共享状态），\n          跨模态并行推进（如 HTTP 探测 + 目录爆破 + 浏览器验证同轮同时进行）。\n        - 一轮内 ≥2 个任务回显相同 → 强制 pivot，避免同质任务烧轮次。\n        """
        state = _normalize_state(state)
        logger.info("executor_start", task_count=len(state.current_tasks))

        # ── 统一写守卫挂在 meta_executor 上 ─────────────────────────────
        # 只挂 run_one 会漏掉确定性路径（source 复放/auto-advance/post_auth 都直连
        # meta_executor.execute）；这里挂一次，所有 http_request 写都要过守卫。
        try:
            _g_sid = _state_session_id(state)
            _g_planner = getattr(state, "planner", None)
            self.meta_executor.write_guard = (
                lambda _t: _stored_sink_write_guard(_t, _g_planner, _g_sid))
        except Exception as _ghe:  # noqa: BLE001
            logger.error("stored_sink_guard_attach_failed", error=str(_ghe)[:160])

        # ── root 下发 + 子代理独立回合：被点名的代理先跑完自己的 plan ─────
        # 独立性：每个代理有自己的步骤预算，执行顺序不再由 root 的任务队列决定；
        # 这解决的是 2026-12-13 22083 暴露的"deser 写入→触发排到第 6 轮"。
        results: List[Dict[str, Any]] = []
        try:
            from ..subagents import dispatch as _sub_dispatch
            if _sub_dispatch.enabled():
                _sub_results = await _sub_dispatch.run_round(
                    self.meta_executor, state, llm=getattr(self, "llm", None))
                if _sub_results:
                    results.extend(_sub_results)
                    logger.info("subagent_phase_results", count=len(_sub_results))
        except Exception as _e_sub:  # noqa: BLE001
            logger.warning("subagent_phase_failed", error=str(_e_sub)[:160])

        # ── 确定性参数猎取（P0-2）：认证态下把取资源类入口变成参数矩阵 ─────
        # LLM 常把 "m=ui&f=downloadTheme 200" 当结论，不会猜 theme= 参数；这里由服务
        # 端按 surface 里的入口生成 GET 探针，前几轮强制排在 LLM 任务前。
        # 预算按"响应差分"分配：先一发明文探针，只有响应与基线不同的参数才加码编码族。
        if int(state.execution_round or 0) >= 1:
            try:
                _hunt_target = _goal_target_url(state.current_goal)
                _hunt = param_hunt.plan_tasks(
                    state.planner.surface or {}, _hunt_target,
                    session=getattr(self, "_auth_session", "") or "",
                    tried=self._hunt_tried,
                    accepted=getattr(self, "_hunt_accepted", None) or set(),
                )
                _hunt = [{**t, "_origin": "system"} for t in (_hunt or []) if isinstance(t, dict)]
                if _hunt:
                    state.current_tasks = _hunt + list(state.current_tasks)
                    logger.info(
                        "param_hunt_injected", count=len(_hunt),
                        session=getattr(self, "_auth_session", "") or "",
                        used_total=len(self._hunt_tried),
                        budget=param_hunt.MAX_TOTAL,
                        accepted=len(getattr(self, "_hunt_accepted", None) or ()),
                    )
                else:
                    # 没有候选入口也要留痕：否则"参数矩阵完全没跑"在日志里看不出来
                    logger.info("param_hunt_no_tasks",
                                routes=len((state.planner.surface or {}).get("routes") or []),
                                candidates=len(param_hunt.action_routes(state.planner.surface or {})),
                                used_total=len(self._hunt_tried))
            except Exception as _e_hunt:  # noqa: BLE001
                logger.warning("param_hunt_inject_failed", error=str(_e_hunt)[:120])

        # ── 认证态补测绘（P0-2b）：登录成功后强制用同一 session 测绘后台首页 ──
        # 否则后台页里的 ?m=&f= 动作路由进不了 surface，param_hunt 永远没有输入。
        _auth_sess = _forced_surface_target(state.planner, getattr(self, "_auth_session", "") or "")
        if _auth_sess:
            try:
                _base = _goal_target_url(state.current_goal).rstrip("/")
                # 抓哪一页：已验证的落地页 > surface 里被拦下的受保护入口 > 站点根。
                # 旧实现写死 /admin.php?m=admin&f=index，只对蝉知有效（已撤）。
                _land_url = _forced_surface_url(
                    _base,
                    str(getattr(self, "_auth_landing", "") or ""),
                    getattr(state.planner, "surface", None) or {},
                )
                if _land_url:
                    state.current_tasks = [
                        {
                            "tool": "http_surface",
                            "arguments": {"url": _land_url, "depth": 1, "session": _auth_sess},
                            "description": (
                                f"认证态补测绘：用已登录 session={_auth_sess} 抓取登录后入口与表单"
                            ),
                            "_origin": "system",
                        }
                    ] + list(state.current_tasks)
                    self._forced_surface_done = True
                    state.planner.forced_surface = True
                    state.planner.forced_surface_session = _auth_sess
                    logger.info("auth_surface_forced", session=_auth_sess, url=_land_url)
            except Exception as _e_fs:  # noqa: BLE001
                logger.warning("auth_surface_force_failed", error=str(_e_fs)[:120])

        # ── 依赖排序：有 depends_on 的任务排在依赖之后 ──────────────────
        ordered_tasks = self._topo_sort_tasks(state.current_tasks)

        # ── 技能展开兜底：模型若直接排了 {"tool":"skill"}，这里就地换成步骤 ──
        # （planner 已展开过；这里是执行前最后一道，避免 "unknown tool: skill"）
        try:
            _skill_idx = [i for i, t in enumerate(ordered_tasks)
                          if isinstance(t, dict) and str(t.get("tool") or "") in ("skill", "skill_apply")]
            if _skill_idx:
                from .. import skill_lib as _sl
                _new_tasks: List[Dict[str, Any]] = []
                for _t in ordered_tasks:
                    _sid = str(((_t.get("arguments") or {}) if isinstance(_t, dict) else {}).get("id") or "")
                    if not (isinstance(_t, dict) and str(_t.get("tool") or "") in ("skill", "skill_apply") and _sid):
                        _new_tasks.append(_t)
                        continue
                    _steps = _sl.expand(_sid, _skill_ctx(state))
                    if _steps:
                        _new_tasks.extend(_steps)
                        logger.info("skill_expanded_in_executor", skill=_sid, steps=len(_steps))
                    else:
                        results.append({"task": _t, "success": False,
                                        "error": f"技能 {_sid} 的步骤缺少可填参数（url/param/session），无法展开",
                                        "skill_expand_failed": True})
                if len(_new_tasks) != len(ordered_tasks):
                    ordered_tasks = _new_tasks
        except Exception as _e_sk:  # noqa: BLE001
            logger.warning("skill_expand_in_executor_failed", error=str(_e_sk)[:120])


        # ── 预检阶段（串行）：防沉迷 + 指纹硬去重 + 路由语法族强制层 ──────
        pending: List[Dict[str, Any]] = []
        # ── 本轮焦点：只放行与焦点链相关的任务（其余按探路额度限量）──────
        _focus: Dict[str, Any] = {}
        _focus_tried_now: List[str] = []
        _off_focus_used = 0
        try:
            from ..focus import OFF_FOCUS_BUDGET as _OFF_BUDGET
        except Exception:  # noqa: BLE001
            _OFF_BUDGET = 2
        _focus_stuck = int((_focus or {}).get("stuck_rounds") or 0) if isinstance(_focus, dict) else 0
        _focus_budget = _OFF_BUDGET + (1 if _focus_stuck >= 1 else 0)
        try:
            from ..focus import focus_of as _focus_of, focus_gate as _focus_gate, focus_brief as _focus_brief
            _focus = _focus_of(state.planner, state.execution_round)
            state.planner.focus = _focus or {}
            if _focus:
                logger.info("executor_focus", round=state.execution_round, **_focus_brief(_focus))
        except Exception as _e_focus:  # noqa: BLE001
            logger.warning("executor_focus_failed", error=str(_e_focus)[:120])
        # 焦点闸门自检：如果本轮没有任何任务命中焦点，就整轮放弃闸门。
        # 2026-11-29 实测：焦点节点是"确认蝉知路由族"这类抽象名字，而 planner 排的
        # 是"参数猎取：theme=<base64>/flag"这类具体任务，关键词对不上 → 全轮被 defer，
        # 焦点键永远进不了 focus_tried，收敛又被 focus_pending 压住，10 轮 25 万 token
        # 空转。宁可少拦，也不能把一轮活全拦死。
        if _focus:
            try:
                from ..focus import focus_matches_task as _focus_matches
                if not any(_focus_matches(t, _focus) for t in ordered_tasks):
                    logger.info("focus_gate_disabled_no_focus_task",
                                round=state.execution_round,
                                next_node=str(_focus.get("next_node") or "")[:60],
                                tasks=len(ordered_tasks))
                    _focus = {}
                    # 不能清空 state.planner.focus：收敛判定靠 focus["next_key"] 判断
                    # "焦点节点还没试过、不能收尾"（focus_pending）。清空等于把安全阀一起拆掉，
                    # 2026-12-01 实测就是这样在 3 轮空窗后提前收尾的。这里只标记禁用。
                    if isinstance(state.planner.focus, dict):
                        state.planner.focus = {
                            **state.planner.focus,
                            "disabled": True,
                            "disabled_round": state.execution_round,
                        }
            except Exception as _e_pre:  # noqa: BLE001
                logger.warning("focus_prescan_failed", error=str(_e_pre)[:120])
        _grammars_known = set(state.planner.route_stats or {})
        _dead_grammars = set(state.planner.dead_routes or [])
        # 首轮铺开 3 个新族（否则连面都见不到），之后每轮 2 个；另有关键动作豁免额度
        _new_grammar_budget = (
            _ROUTE_FIRST_ROUND_NEW if state.execution_round == 0 else _ROUTE_NEW_PER_ROUND
        )
        _grammars_introduced: set = set()
        _core_exempt_used = 0
        for task in ordered_tasks:
            # root 编排工具（spawn_agent / wait_agents / finish_scan）：直接读写
            # planner，不经过 meta_executor，也不向目标发包。
            try:
                from ..subagents import orchestrator_tools as _orch
                _orch_tools = _orch.TOOLS
            except Exception:  # noqa: BLE001
                _orch_tools = ()
            if str(task.get("tool") or "") in _orch_tools:
                try:
                    from ..subagents import orchestrator_tools as _orch
                    _out = _orch.handle(state, task)
                except Exception as _eo:  # noqa: BLE001
                    _out = {"ok": False, "error": str(_eo)[:200]}
                results.append({"task": task, "success": bool(_out.get("ok", True)),
                                "output": _out, "elapsed_ms": 0})
                logger.info("orchestration_tool", tool=str(task.get("tool") or ""),
                            ok=bool(_out.get("ok", True)),
                            spawned=_out.get("spawned"),
                            skipped=str(_out.get("skipped") or ""),
                            agent=str(_out.get("agent") or ""),
                            skills=_out.get("skills"),
                            error=str(_out.get("error") or "")[:80])
                continue
            # 纯编排模式：root 自己发的探测/确认/执行类任务一律拦下，只留调度工具。
            if _root_exec_blocked(str(task.get("tool") or ""), task):
                results.append({
                    "task": task,
                    "success": False,
                    "error": "root 编排模式禁止亲自执行；请用 spawn_agent 派子代理，"
                             "用 wait_agents 读进度，结论用 finish_scan 提交",
                    "blocked_by_orchestrator": True,
                })
                logger.info("root_exec_blocked", tool=str(task.get("tool") or ""))
                continue
            # gadget_scan 每会话只扫一次：已有结果直接复用，避免重复解压+全量解析。
            if str(task.get("tool") or "") == "gadget_scan":
                try:
                    _cached_gs = getattr(state.planner, "gadget_scan", None)
                except Exception:  # noqa: BLE001
                    _cached_gs = None
                if isinstance(_cached_gs, dict) and (
                        _cached_gs.get("candidates") or _cached_gs.get("root")):
                    results.append({"task": task, "success": True,
                                    "output": {**_cached_gs, "cached": True},
                                    "elapsed_ms": 0})
                    logger.info("gadget_scan_reused",
                                root=str(_cached_gs.get("root") or "")[:80],
                                candidates=len(_cached_gs.get("candidates") or []))
                    continue
            # 硬去重：工具 + 归一化参数指纹与会话内历史一致 → 直接跳过（连执行都省）
            # 取值归一（数字/UUID/时间戳 → 占位）比"精确 JSON"更贴近实际：换一个
            # id 重打同一接口是最常见的空转形态，精确指纹拦不住。
            fp = _task_fingerprint(task)
            _allow_retry = False
            if fp in self._exec_fingerprints and str(task.get("tool")) == "probe_param":
                _pa = task.get("arguments") or {}
                _pk = f"probe|{_pa.get('url')}|{_pa.get('param')}"
                _tries = getattr(self, "_probe_retries", {}).get(_pk, 0)
                if _tries < 1:
                    self._probe_retries = getattr(self, "_probe_retries", {})
                    self._probe_retries[_pk] = _tries + 1
                    _allow_retry = True
            if fp in self._exec_fingerprints and not _allow_retry:
                results.append({
                    "task": task,
                    "success": False,
                    "error": f"重复任务已跳过（工具+归一化参数与历史一致: {fp[:80]}）",
                    "skipped_duplicate": True,
                })
                logger.warning("duplicate_task_skipped", tool=task.get("tool"), fp=fp[:60])
                continue

            # 覆盖账本：同一 路由×参数 打满 3 次仍无信号 → 本轮不再重复（确定性上限）
            try:
                from .. import coverage_ledger as _covl
                _rp = getattr(state.planner, "used_route_params", None)
                if not isinstance(_rp, dict):
                    _rp = {}
                    state.planner.used_route_params = _rp
                if _covl.should_skip(task, _rp):
                    _ck = _covl.route_param_key(task)
                    results.append({
                        "task": task,
                        "success": False,
                        "error": f"覆盖账本：{_ck} 已尝试 {_rp.get(_ck)} 次无信号，本轮跳过",
                        "skipped_coverage": True,
                    })
                    logger.info("coverage_repeat_skipped", key=_ck, tries=_rp.get(_ck))
                    continue
                _covl.note_task(task, _rp)
            except Exception as _ecv:  # noqa: BLE001
                logger.warning("coverage_ledger_failed", error=str(_ecv)[:120])

            # ── 敏感动作确认（consent）：未获批的爆破 / webshell / 大批量 fuzz 不发包 ──
            # planner 已先行拦截并生成了确认提问；这里是最后一道防线：即使任务从
            # 别的路径（例如补前提注入）混进来，也不会在用户点头前打出去。
            try:
                _ck = _consent.classify_task(task)
                if _ck:
                    _appr = _consent.approval(state.planner, _ck)
                    if _appr is None:
                        results.append({
                            "task": task,
                            "success": False,
                            "error": (f"敏感动作（{_consent.CLASS_LABELS.get(_ck, _ck)}）"
                                      "需用户允许后执行；服务端已生成确认提问，本轮未发送任何请求"),
                            "needs_consent": True,
                            "consent_class": _ck,
                        })
                        logger.warning("consent_skipped_in_executor",
                                       tool=task.get("tool"), klass=_ck,
                                       desc=str(task.get("description") or "")[:60])
                        continue
                    task = _consent.apply_cap(task, _ck, _appr)
            except Exception as _ecx:  # noqa: BLE001
                logger.warning("consent_check_failed", error=str(_ecx)[:120])

            # ── confirm 目标闸门：只接受与工具语义相符的目标 ──────────
            if str(task.get("tool") or "") in ("confirm_file_read", "confirm_upload"):
                _ok_t, _why_t = _confirm_target_ok(str(task.get("tool") or ""), task)
                if not _ok_t:
                    results.append({"task": task, "success": False,
                                    "error": f"confirm 目标与工具语义不符：{_why_t}",
                                    "confirm_target_mismatch": True})
                    logger.warning("confirm_target_mismatch", tool=task.get("tool"),
                                   url=str(((task.get("arguments") or {}).get("url")) or "")[:100],
                                   why=_why_t[:80])
                    continue

            # ── 焦点闸门：与当前链无关的探路任务按额度放行，其余延后 ──────
            if _focus:
                _gate = _focus_gate(task, _focus, off_used=_off_focus_used, budget=_focus_budget)
                if _gate.get("status") == "probe":
                    _off_focus_used += 1
                elif _gate.get("status") == "on_focus":
                    _focus_tried_now.append(str(_focus.get("next_key") or ""))
                if _gate.get("action") == "defer":
                    results.append({
                        "task": task,
                        "success": False,
                        "error": str(_gate.get("reason") or "与当前焦点链无关，已延后"),
                        "skipped_off_focus": True,
                    })
                    logger.warning("off_focus_task_deferred",
                                   tool=task.get("tool"),
                                   desc=str(task.get("description") or "")[:60],
                                   next_node=str(_focus.get("next_node") or "")[:60])
                    continue

            # ── 形状重复上限（5.4）：同"方法+路径+参数名"反复拿同样响应 → 掐掉 ──
            # 精确指纹拦不住"换取值重打同一形状"；这类请求每轮都算新任务、每次都
            # 拿到同样长度，纯烧轮次。连续 _SHAPE_MAX_TRIES 次响应签名相同才掐，
            # 且链上关键动作（core）不掐：它换取值往往正是利用本身。
            _shape_skip = _shape_gate(task, getattr(self, "_shape_store", None))
            if _shape_skip:
                _is_py = str(task.get("tool") or "") in ("execute_python", "execute_py", "python")
                _fix = ("改脚本探测的目标/参数名（或换一条路径），"
                        "或直接用 http_request/http_fuzz 逐个验证"
                        if _is_py else "改参数名/路径，或改用 http_fuzz/filter_profile")
                results.append({
                    "task": task,
                    "success": False,
                    "error": (f"同形状请求已连续 {_shape_skip['same']} 次拿到相同响应 "
                              f"{_shape_skip['sig']}，换取值不会得到新信息：{_fix}"),
                    "skipped_repeat_shape": True,
                    "shape": _shape_skip["shape"],
                })
                logger.warning("shape_repeat_skipped", shape=_shape_skip["shape"][:90],
                               same=_shape_skip["same"], sig=_shape_skip["sig"])
                continue

            # ── 路由语法族强制层（5.1）：判死跳过 / 参数变体豁免 / 新族限流 + 关键动作豁免 ──
            _gate = _grammar_gate(
                task, state.planner,
                known=_grammars_known, dead=_dead_grammars,
                introduced=_grammars_introduced, budget=_new_grammar_budget,
                core_used=_core_exempt_used, core_quota=_ROUTE_CORE_EXEMPT,
            )
            if _gate.get("action") == "skip":
                # 保留旧字段名（下游 _settled_pos 依赖），新语义放进 gate_status
                _status = str(_gate.get("status") or "skipped_new")
                _skip = {
                    "task": task,
                    "success": False,
                    "error": str(_gate.get("error") or ""),
                    "gate_status": _status,
                    "grammars": list(_gate.get("grammars") or []),
                }
                if _status == "skipped_dead":
                    _skip["skipped_dead_route"] = True
                else:
                    _skip["skipped_new_grammar"] = True
                results.append(_skip)
                logger.warning(
                    "route_grammar_skipped",
                    reason=_gate.get("status"), grammars=_gate.get("grammars"),
                    tool=task.get("tool"),
                    desc=str(task.get("description") or "")[:60],
                )
                continue
            if _gate.get("consume"):
                _grammars_introduced |= set(_gate.get("grammars") or [])
            if _gate.get("core"):
                _core_exempt_used += 1
                logger.info(
                    "new_grammar_core_allowed",
                    grammars=_gate.get("grammars"),
                    used=_core_exempt_used, quota=_ROUTE_CORE_EXEMPT,
                    desc=str(task.get("description") or "")[:60],
                )

            is_looping, warning = self.guard.check_and_record(task)
            if is_looping:
                results.append({
                    "task": task,
                    "success": False,
                    "error": warning,
                    "anti_addiction_triggered": True,
                })
                # 强制触发 pivot，避免 planner 继续同方向
                state.planner.force_pivot = True
                logger.warning("anti_addiction_triggered", tool=task.get("tool"), warning=warning[:80])
                continue

            self._exec_fingerprints.append(fp)
            pending.append(task)

        # ── 兜底：整轮任务都被焦点闸门延后 → 放行（闸门不能把一轮活活卡死）──
        if not pending and _focus:
            _deferred = [r["task"] for r in results if r.get("skipped_off_focus")]
            if _deferred:
                results = [r for r in results if not r.get("skipped_off_focus")]
                pending.extend(_deferred)
                logger.warning("focus_gate_all_deferred_rerun",
                               count=len(_deferred),
                               next_node=str(_focus.get("next_node") or "")[:60])

        # ── 执行阶段（§8 Finder 多模态并行）──
        # 模态分道：各模态内部串行（守护自有会话），跨模态并行（互不共享状态）。
        #   · stateless 道（execute_python/knowledge_*）：无会话，信号量 3 并发
        #   · shell 道（execute_shell）：PowerShell REPL 单一终端会话 → 串行
        #   · browser 道（browser_*）：单一浏览器页面会话 → 串行
        #   · proxy 道（proxy_*）：Caido 代理 API → 串行（请求可并发但保持顺序可读）
        #   · 未知工具 → 全局保守串行（不并发不冒险）
        _PARALLEL_TOOLS = {"execute_python", "knowledge_search", "knowledge_get_detail", "knowledge_save"}
        # 各工具的超时上限（秒）：快失败避免单任务拖死整轮
        _TOOL_TIMEOUTS = {
            "execute_python": 150, "execute_shell": 25, "browser_navigate": 120,
            "browser_execute_js": 60, "browser_get_content": 60, "browser_screenshot": 60,
            "knowledge_search": 45, "knowledge_get_detail": 45, "knowledge_save": 45,
            "http_request": 60, "http_fuzz": 180,
            "http_history": 45, "http_history_detail": 45,
            "http_surface": 90, "filter_profile": 150,
        }

        def _modality(tool: str) -> str:
            if tool in _PARALLEL_TOOLS:
                return "stateless"
            if tool == "execute_shell":
                return "shell"
            if str(tool).startswith("browser_"):
                return "browser"
            if str(tool).startswith("http_"):
                return "http"
            return "stateful"

        _sem = asyncio.Semaphore(3)
        _lane_locks = {
            "shell": asyncio.Lock(),
            "browser": asyncio.Lock(),
            "http": asyncio.Lock(),
            "stateful": asyncio.Lock(),
        }

        async def run_one(task: Dict[str, Any]) -> Dict[str, Any]:
            tool = str(task.get("tool") or "")
            timeout = _TOOL_TIMEOUTS.get(tool, self.meta_executor.timeout)
            lane = _modality(tool)
            # 存储型 sink 写入保护：不要手工往写接口塞任意字符串（会把触发表写成永久 500）
            try:
                _guard_reason = _stored_sink_write_guard(
                    task, state.planner, _state_session_id(state))
            except Exception as _gge:  # noqa: BLE001
                logger.error("stored_sink_guard_error", error=str(_gge)[:160])
                _guard_reason = ("写守卫异常且已见反序列化证据：fail-closed 禁止手工写"
                                 if _deser_signal(state.planner) else "")
            if _guard_reason:
                logger.warning("stored_sink_write_blocked",
                               url=str((task.get("arguments") or {}).get("url", ""))[:120],
                               reason=_guard_reason[:120])
                return {"task": task, "success": False, "error": _guard_reason,
                        "skipped_stored_sink": True, "modality": lane}
            # P0-1：任务先编译成带假设/判据的 TaskSpec（缺字段的补默认）
            try:
                from .. import intent as _intent
                if not task.get("intent"):
                    task = _intent.compile_task(task)
            except Exception:  # noqa: BLE001
                pass
            # 子代理产出统计：任务真正进入执行 +executed（成功与否在返回前补 ok）
            _sub_agent = str(task.get("agent") or "") if str(task.get("source") or "") == "subagent" else ""
            if _sub_agent:
                try:
                    from ..subagents import stats as _sub_stats
                    _sub_stats.bump(getattr(state, "planner", None), _sub_agent, "executed")
                except Exception:  # noqa: BLE001
                    pass
            # 覆盖账本：同 path?param 已试 3 次 → 直接跳过（确定性去重）
            try:
                from .. import coverage_ledger as _cov
                _counts = getattr(state.planner, "used_route_params", {}) or {}
                if _cov.should_skip(task, _counts):
                    logger.info("coverage_repeat_skipped", tool=tool)
                    return {"task": task, "success": False,
                            "error": "覆盖账本：同 path+param 已尝试 3 次，换参数或换端点",
                            "skipped_coverage": True, "modality": lane}
            except Exception:  # noqa: BLE001
                pass
            # 形状闸门：同方法+同路径+同参数名 + 同结果签名达 _SHAPE_MAX_TRIES → 跳过
            try:
                _sg = _shape_gate(task, getattr(state.planner, "shape_stats", None) or {})
                if _sg:
                    logger.info("shape_gate_skipped", shape=str(_sg.get("shape") or "")[:80])
                    return {"task": task, "success": False,
                            "error": "形状闸门：同请求形状已多次同结果，换参数/换端点",
                            "skipped_shape": True, "modality": lane}
            except Exception:  # noqa: BLE001
                pass
            # 只读工具跨轮缓存（同 auth 会话内；写操作/带 payload 不缓存）
            _cache_key = ""
            try:
                from .. import tool_cache as _tc
                if _tc.cacheable(tool, task):
                    _cache_key = _tc.key(tool, task) or ""
                    if _cache_key:
                        _hit = _tc.get(_cache_key)
                        if _hit is not None:
                            _h = dict(_hit)
                            _h["task"] = task
                            _h["modality"] = lane
                            _h["cached"] = True
                            logger.info("tool_cache_hit", tool=tool)
                            return _h
            except Exception:  # noqa: BLE001
                _cache_key = ""
            # 无会话只读 GET（anon，且已是可缓存签名）不进 http 串行锁：
            # 它们互不依赖、也不会改服务端状态，并发能省掉每轮 5~15s 的排队。
            _anon_get = (
                lane == "http" and bool(_cache_key)
                and str((task.get("arguments") or {}).get("session") or "anon") in ("", "anon")
            )
            try:
                if lane == "stateless" or _anon_get:
                    async with _sem:
                        result = await asyncio.wait_for(
                            _route_execute(self.meta_executor, task, timeout=timeout, state=state),
                            timeout=timeout)
                else:
                    async with _lane_locks[lane]:
                        result = await asyncio.wait_for(
                            _route_execute(self.meta_executor, task, timeout=timeout, state=state),
                            timeout=timeout)
            except asyncio.TimeoutError:
                result = {"success": False, "error": f"任务超时（>{timeout}s）"}
            # http_surface 偶发超时（目标慢）时重试一次，避免入口发现直接丢失
            if str(tool) == "http_surface" and isinstance(result, dict) \
                    and "timed out" in str(result.get("error") or "").lower():
                logger.info("http_surface_retry",
                            url=str((task.get("arguments") or {}).get("url"))[:120])
                try:
                    async with _sem:
                        result = await asyncio.wait_for(
                            _route_execute(self.meta_executor, task, timeout=60, state=state),
                            timeout=60)
                except Exception as _hre:  # noqa: BLE001
                    logger.warning("http_surface_retry_failed", error=str(_hre)[:120])
            result["task"] = task
            result["modality"] = lane
            try:
                from .. import coverage_ledger as _cov2
                _counts2 = getattr(state.planner, "used_route_params", None)
                if isinstance(_counts2, dict):
                    _cov2.note_task(task, _counts2)
            except Exception:  # noqa: BLE001
                pass
            try:
                if _cache_key and result.get("success"):
                    from .. import tool_cache as _tc2
                    _tc2.put(_cache_key, result)
                    logger.info("tool_cache_put", tool=tool)
            except Exception:  # noqa: BLE001
                pass

            # ── 事实入库：这轮响应本身也是流量 ──────────────────────────
            # 2026-12-03：模型看到的是裸响应，参数名/认证态/兜底页基线都要它自己悟。
            # 这里把每个成功响应解析成 Fact 存进会话事实库，planner 下一轮直接看到结论。
            if result.get("success") and not result.get("proxy_error"):
                try:
                    from .. import caido_facts as _cf
                    _fl = _cf.flow_from_result(result, task)
                    if _fl is not None and _fl.status:
                        _store = _cf.for_session()
                        _n = _store.ingest_flow(_fl)
                        if _n:
                            _store.save()
                            result["facts_added"] = _n
                except Exception as _ef:  # noqa: BLE001
                    logger.debug("fact_ingest_failed", tool=tool, error=str(_ef)[:120])

            # ── 代理错误页：不是目标的响应，不能当证据 ─────────────────
            # 2026-12-01：Caido 连不上上游时回自己的 502 页，曾被当成目标行为，
            # 导致软404 基线/登录会话全是假阳性。这里统一降级成失败。
            try:
                _out = result.get("output")
                _pw = (_out.get("proxy") if isinstance(_out, dict) else None) or {}
                if str((_pw or {}).get("verdict") or "") in ("proxy_error", "proxy_shadow"):
                    _canon = _pw.get("canonical") or {}
                    result["success"] = False
                    result["proxy_error"] = True
                    result["error"] = (
                        f"代理错误页：请求没有真正到达目标（{str(_pw.get('reason') or '')[:100]}）"
                        + (f"；Caido 记录的真实响应是 {_canon.get('status')}/{_canon.get('len')}B"
                           if _canon else "")
                    )
                    logger.warning("proxy_error_result_not_evidence", tool=tool,
                                   verdict=_pw.get("verdict"), url=str(task.get("arguments", {}) or "")[:120])
            except Exception as _ep:  # noqa: BLE001
                logger.debug("proxy_error_check_failed", error=str(_ep)[:120])

            # ── cred_spray 命中直接落库 ────────────────────────────────────
            # 模型拿到 JSON 后不一定记得把账密写进 target_brief/chain，下一轮又去爆破一次。
            # 这里服务端确定性登记：credentials 供提示词渲染，chain_notes 留痕给报告。
            if tool == "cred_spray" and result.get("success"):
                try:
                    _payload = result.get("output")
                    if isinstance(_payload, str):
                        _payload = json.loads(_payload)
                    # 时间预算截断：不是"字典试完了"，服务端要改成问用户要凭据，
                    # 不能再自动追加一轮同样的大字典（2026-12-03 线上实测 518 秒两轮白烧）。
                    if isinstance(_payload, dict) and str(_payload.get("stop") or "") == "budget" \
                            and not _payload.get("found"):
                        state.planner.cred_budget_hit = True
                        logger.warning("cred_budget_hit",
                                       attempts=int(_payload.get("attempts") or 0),
                                       requested=int(_payload.get("planned") or 0),
                                       url=str(_payload.get("url") or "")[:100])
                    if isinstance(_payload, dict) and _payload.get("found"):
                        _hit = _payload.get("hit") if isinstance(_payload.get("hit"), dict) else {}
                        _u, _p = str(_hit.get("user") or ""), str(_hit.get("pass") or "")
                        if _u:
                            _creds = [c for c in (getattr(state.planner, "credentials", None) or [])
                                      if isinstance(c, dict)]
                            if not any(str(c.get("user")) == _u and str(c.get("pass")) == _p
                                       for c in _creds):
                                _creds.append({
                                    "user": _u, "pass": _p,
                                    "url": str(_hit.get("url") or ""),
                                    "session": str(_hit.get("session") or "auth"),
                                    "round": int(getattr(state, "execution_round", 0)) + 1,
                                })
                                state.planner.credentials = _creds[-8:]
                                state.planner.chain_notes = list(state.planner.chain_notes) + [
                                    f"[R{int(getattr(state, 'execution_round', 0)) + 1}] 弱口令命中："
                                    f"{_u} / {_p}（session={_hit.get('session') or 'auth'}，"
                                    f"{str(_hit.get('url') or '')[:80]}）"
                                ]
                            logger.info("cred_spray_found", user=_u[:40],
                                        session=str(_hit.get("session") or "")[:20],
                                        url=str(_hit.get("url") or "")[:100])
                            # spray 命中本身就证明口令有效：会话可直接复用。
                            # 旧实现只信 _verify_auth_session 的落地页判定，失败时
                            # 模型会一直"卡在后台会话"（2026-12-06 nohint 实测）。
                            _cs0 = str(_hit.get("session") or "auth")
                            if not str(getattr(state.planner, "auth_session", "") or ""):
                                try:
                                    state.planner.auth_session = _cs0
                                except Exception:  # noqa: BLE001
                                    pass
                                logger.info("auth_session_optimistic", session=_cs0[:20])
                            try:
                                _adv = chain_lib.advance_by_session(
                                    getattr(state.planner, "chains", None) or [],
                                    session=_cs0,
                                    evidence=f"弱口令命中 {_u}（服务端登记，session={_cs0}）",
                                )
                                if _adv:
                                    logger.info("chain_advanced_by_credentials",
                                                chains=_adv)
                            except Exception as _e_adv:  # noqa: BLE001
                                logger.warning("chain_advance_failed",
                                               error=str(_e_adv)[:120])
                            # 命中后不问（2026-11-29 用户要求）：凭据已经在手，
                            # 之前问用户的"给个账号/口令"问题前提消失，当场收口
                            # ——否则它一直 pending，把整轮拖成 blocked_by_user。
                            try:
                                _n_closed = _autoclose_credential_questions(state)
                                if _n_closed:
                                    logger.info("cred_questions_closed_on_hit",
                                                closed=_n_closed)
                            except Exception as _eq:  # noqa: BLE001
                                logger.warning("cred_questions_close_failed",
                                               error=str(_eq)[:120])
                            # 凭据到手就顺手把会话验一遍：模型经常"301 无 Set-Cookie 证据"
                            # 为由不敢复用，导致拿到账密仍卡在后台之外（2026-11-29 实测）。
                            _cs = str(_hit.get("session") or "auth")
                            if not getattr(self, "_auth_session", ""):
                                try:
                                    _ok = await self._verify_auth_session(
                                        _cs, str(_hit.get("url") or ""),
                                        str(_hit.get("location") or ""),
                                        surface=getattr(state.planner, "surface", None))
                                except Exception:  # noqa: BLE001
                                    _ok = False
                                if _ok:
                                    self._auth_session = _cs
                                    try:
                                        state.planner.auth_session = _cs
                                    except Exception:  # noqa: BLE001
                                        pass
                                    state.planner.chain_notes = list(state.planner.chain_notes) + [
                                        f"[R{int(getattr(state, 'execution_round', 0)) + 1}] "
                                        f"认证会话已建立：session={_cs}（回访后台页 200）"
                                    ]
                                    logger.info("auth_session_from_cred_spray",
                                                session=_cs[:20], user=_u[:40])
                                    # 认证态抓一次登录后落地页：页面里的动入口是下一轮
                                    # 参数矩阵的输入，模型自己往往只回一份 /flag 就收工。
                                    # 抓哪一页由证据决定（登录 Location / 刚验证通过的页 /
                                    # 站点根），不写死产品后台路径。
                                    try:
                                        _http_tool = (getattr(self, "tools", {}) or {}).get("http_request")
                                        _base = _origin_of(str(_hit.get("url") or ""))
                                        _land = (str(getattr(self, "_auth_landing", "") or "")
                                                 or str(_hit.get("landing") or ""))
                                        if not _land and _base:
                                            _land = _base + "/"
                                        if callable(_http_tool) and _land:
                                            _au = _land
                                            _page = await asyncio.wait_for(
                                                _http_tool(method="GET", url=_au, session=_cs, follow=True),
                                                timeout=25)
                                            if _http_status(_page) in (200, 301, 302, 303):
                                                results.append({
                                                    "task": {"tool": "http_request",
                                                             "description": "认证态后台首页抓取（服务端自动）",
                                                             "arguments": {"method": "GET",
                                                                           "url": _au, "session": _cs}},
                                                    "success": True,
                                                    "output": _page,
                                                    "modality": "http",
                                                    "auto_followup": True,
                                                })
                                                logger.info("post_login_enum_fetched",
                                                            url=_au[:120], status=_http_status(_page))
                                    except Exception as _ef:  # noqa: BLE001
                                        logger.warning("post_login_enum_failed", error=str(_ef)[:120])
                                else:
                                    logger.info("auth_session_from_cred_spray_unverified",
                                                session=_cs[:20], user=_u[:40])
                except Exception as _ec:  # noqa: BLE001
                    logger.warning("cred_spray_record_failed", error=str(_ec)[:120])

            # ── 回显相同检测 ──────────────────────────────────────────────
            output_text = ""
            out = result.get("output")
            if isinstance(out, dict):
                output_text = str(out.get("stdout") or out.get("result") or out.get("data") or "")
            elif isinstance(out, str):
                output_text = out
            if output_text and self.guard.record_output(output_text):
                result["same_output_warning"] = (
                    f"【关键反馈】你的 {tool} 命令产生了与之前完全相同的输出，说明当前测试无效。"
                    "必须彻底改变方法：更换不同的参数、使用不同的工具或从另一个角度进行测试。"
                    "重复相同操作不会得到新结果。"
                )
                logger.warning("same_output_detected", tool=tool)
            if _sub_agent and result.get("success"):
                try:
                    from ..subagents import stats as _sub_stats
                    _sub_stats.bump(getattr(state, "planner", None), _sub_agent, "ok")
                except Exception:  # noqa: BLE001
                    pass
            return result

        if pending:
            # ── 依赖波次调度：同波多模态并行，波间串行 ──────────────────
            # depends_on 为 1-based 位置（指向 Planner 原始任务列表），引用任务
            # 完成（无论成败）后才启动依赖任务；引用被去重跳过/成环 → 兜底整波执行
            def _deps_of(t: Dict[str, Any]) -> List[int]:
                d = t.get("depends_on")
                if isinstance(d, int):
                    return [d]
                if isinstance(d, (list, tuple)):
                    return [x for x in d if isinstance(x, int)]
                return []

            _pos1 = {id(t): i + 1 for i, t in enumerate(state.current_tasks)}
            # 被去重/防沉迷跳过的任务同样算"已了结"：否则依赖它的任务永远不会就绪，
            # 只能退化成"剩余任务整波并发"——顺序语义丢失，还可能让下游任务在
            # 上游结果缺失的情况下执行。
            _settled_pos = {
                _pos1.get(id(r.get("task")))
                for r in results
                if (r.get("skipped_duplicate") or r.get("anti_addiction_triggered")
                    or r.get("skipped_dead_route") or r.get("skipped_new_grammar")
                    or r.get("skipped_repeat_shape") or r.get("skipped_off_focus")
                    or r.get("needs_consent"))
            }
            _settled_pos.discard(None)
            _assigned: set = set()
            while len(_assigned) < len(pending):
                _done_pos = {_pos1.get(x) for x in _assigned} | _settled_pos
                wave = [t for t in pending if id(t) not in _assigned
                        and all(d in _done_pos for d in _deps_of(t))]
                if not wave:  # 环/引用已跳过任务 → 剩余任务整波兜底
                    wave = [t for t in pending if id(t) not in _assigned]
                for t in wave:
                    _assigned.add(id(t))
                exec_results = await asyncio.gather(*(run_one(t) for t in wave))
                exec_results = [
                    r if isinstance(r, dict) else {
                        "tool": str((t or {}).get("tool") or ""),
                        "output": str(r),
                        "success": True,
                        "modality": "?",
                        "elapsed_ms": 0,
                    }
                    for t, r in zip(wave, exec_results)
                ]
                results.extend(exec_results)
                try:
                    _pd = _collect_param_diffs(exec_results)
                    if _pd:
                        _cur = list(getattr(state.planner, "param_diffs", None) or [])
                        _seen = {(str(x.get("url")), str(x.get("param")).lower()) for x in _cur}
                        for _x in _pd:
                            _k = (str(_x.get("url")), str(_x.get("param")).lower())
                            if _k not in _seen:
                                _cur.append(_x)
                                _seen.add(_k)
                        state.planner.param_diffs = _cur[-30:]
                        logger.info("param_diffs_recorded", added=len(_pd),
                                    total=len(state.planner.param_diffs))
                except Exception as _epd:  # noqa: BLE001
                    logger.warning("param_diff_collect_failed", error=str(_epd)[:120])
                _cred_added = 0
                try:
                    _cred_added = _harvest_credentials(exec_results, state.planner)
                    if _cred_added:
                        logger.info("cred_leak_recorded", added=_cred_added,
                                    total=len(state.planner.leaked_creds))
                except Exception as _ecre:  # noqa: BLE001
                    logger.warning("cred_leak_collect_failed", error=str(_ecre)[:120])
                if _cred_added:
                    try:
                        _lr = await self._login_with_leaked_creds(state)
                        if _lr:
                            results.append(_lr)
                    except Exception as _elr:  # noqa: BLE001
                        logger.warning("cred_login_failed", error=str(_elr)[:120])
                try:
                    from .. import observation as _obs_mod
                    _obs = list(getattr(state.planner, "observations", None) or [])
                    for _tw, _rw in zip(wave, exec_results):
                        _obs.append(_obs_mod.observe(_tw, _rw or {}))
                    state.planner.observations = _obs[-40:]
                except Exception as _eob:  # noqa: BLE001
                    logger.warning("executor_observation_failed", error=str(_eob)[:120])
                # 分道统计：让 Planner/Reflector 侧日志可见各模态路径的产出分布
                _lane_count: Dict[str, int] = {}
                for r in exec_results:
                    _lane_count[r.get("modality", "?")] = _lane_count.get(r.get("modality", "?"), 0) + 1
                logger.info("executor_lanes_done", wave_size=len(wave), lanes=_lane_count)

        # ── 同质化硬信号：一轮 ≥2 个相同回显 → 强制换向 ──────────────────
        same_out_count = sum(1 for r in results if r.get("same_output_warning"))
        if same_out_count >= 2:
            state.planner.force_pivot = True
            logger.warning("same_output_force_pivot", count=same_out_count)

        # 焦点节点尝试过就记账：下一轮 focus 会降权它，收敛判定也知道"试过了"
        if _focus_tried_now:
            _prev = [str(x) for x in (getattr(state.planner, "focus_tried", None) or [])]
            state.planner.focus_tried = list(dict.fromkeys(_prev + [k for k in _focus_tried_now if k]))

        # ── 确证引擎的结论直接进 confirmed_vulns（不再等 LLM 复判）──────────
        # 2026-12-03：confirm_* 返回的就是三态结论 + 证据；模型只要调了它，
        # 服务端就该把"已确认"记账，否则证据被摘要吃掉、反思仍判 no_finding。
        # 2026-12-05（Layer 3）：同时把每条结论映射成 Finding（含证据卡与
        # L1–L4 置信度），报告的"漏洞/疑似/排除"三档直接由它生成。
        try:
            from .. import confirm as _confirm
            from .. import finding as _finding
            logger.info("confirm_engine_scan", n=len(results),
                        confirm_tasks=[str((r.get("task") or {}).get("tool")) for r in results
                                       if str((r.get("task") or {}).get("tool") or "").startswith("confirm_")][:6])
            for _r in results:
                _tk = _r.get("task") if isinstance(_r.get("task"), dict) else {}
                if not str(_tk.get("tool") or "").startswith("confirm_"):
                    continue
                _out = _r.get("output")
                if isinstance(_out, str):
                    try:
                        _out = json.loads(_out)
                    except Exception:  # noqa: BLE001
                        _out = {}
                if not isinstance(_out, dict):
                    # 自动推进/确证入库路径返回的是已拆包的原始结果（无 output 包装）
                    _out = _r if isinstance(_r.get("verdict"), str) else None
                if not isinstance(_out, dict):
                    continue
                if _out.get("verdict") == _confirm.CONFIRMED and not _out.get("dvm"):
                    _claim = await self._dvm_probe(_tk, _out)
                    if _claim:
                        _out["dvm"] = {"verdict": _claim.get("verdict"),
                                       "reasons": list(_claim.get("reasons") or [])[:3]}
                        if _claim.get("evidence"):
                            _out["evidence_struct"] = _claim["evidence"]
                        if _claim.get("verdict") == "refute":
                            _out["verdict"] = "INCONCLUSIVE"
                            _out["confirmed"] = False
                            logger.info("dvm_refuted", url=str(_claim.get("request", {}).get("url") or "")[:110],
                                        reasons=(" | ".join(_claim.get("reasons") or []))[:160])
                        else:
                            logger.info("dvm_accepted", verdict=str(_claim.get("verdict")),
                                        url=str(_claim.get("request", {}).get("url") or "")[:110])
                _fp = _finding.from_confirm(
                    _out, round_no=state.execution_round,
                    target_fp=str(getattr(state.planner, "target_fp", "") or ""),
                    run_id=str(getattr(state.planner, "run_id", "") or ""))
                if _fp is not None:
                    _fp = await self._adjudicate_finding(
                        state, _fp, str(_tk.get("tool") or ""),
                        dict(_tk.get("arguments") or {}), _out)
                    self._record_finding(state, _fp)
                if _out.get("verdict") != _confirm.CONFIRMED:
                    continue
                _v = _confirm.as_vuln(_out, state.execution_round)
                if not _v:
                    continue
                _existing = {(v.get("vuln_type"), v.get("url")) for v in state.planner.confirmed_vulns}
                if (_v.get("vuln_type"), _v.get("url")) in _existing:
                    continue
                state.planner.confirmed_vulns.append(_v)
                logger.info("confirmed_vuln_from_engine", vuln_type=_v.get("vuln_type"),
                            url=str(_v.get("url") or "")[:110], weak=_v.get("weak"))
        except Exception as _e_cf:  # noqa: BLE001
            logger.warning("confirm_engine_record_failed", error=str(_e_cf)[:120])

        state.current_results = results
        state.executor.add_results(results)  # 自动限制上限 + 更新 last_result

        # ── 形状签名累计（5.4）：同一形状连续拿同样响应 → 下一轮掐掉 ─────
        # "换取值/换参数名重打同一形状"在指纹去重里是全新任务，却常常每次拿到
        # 完全一样的 (status, len)：纯烧轮次。这里只在"响应签名没变"时累加计数，
        # 一旦响应变化（换了取值真探出新东西）就归零，不会误杀探索。
        _store = getattr(self, "_shape_store", None)
        if _store is None:
            _store = {}
            self._shape_store = _store
        for _r in results:
            try:
                _t = _r.get("task") or {}
                _sh = _request_shape(_t)
                if not _sh or not _r.get("success"):
                    continue
                _sig = _result_sig(_r)
                if _sig is None:
                    continue
                _cur = _store.get(_sh) or {"n": 0, "sig": None, "same": 0}
                _cur["n"] = int(_cur.get("n") or 0) + 1
                if _cur.get("sig") == _sig:
                    _cur["same"] = int(_cur.get("same") or 0) + 1
                else:
                    _cur["sig"] = _sig
                    _cur["same"] = 0
                _store[_sh] = _cur
            except Exception:  # noqa: BLE001
                continue

        # ── 参数是否被"接受"：响应相对基线有差异 → 下轮才值得加码编码族 ──────
        # 依据是目标自己的响应（同路径基线长度 vs 探针长度），不是代码里猜的
        # "这个产品喜欢哪种编码"。没有基线（没抓过该路径）时保守地不加码。
        _acc = getattr(self, "_hunt_accepted", None)
        if _acc is None:
            _acc = set()
            self._hunt_accepted = _acc
        _base_size: Dict[str, int] = {}
        for _rt in ((state.planner.surface or {}).get("routes") or []):
            try:
                _p = str(_rt.get("path") or "") or urlparse(str(_rt.get("url") or "")).path
                if _p:
                    _base_size[_p] = int(_rt.get("size") or -1)
            except Exception:  # noqa: BLE001
                continue
        for _r in results:
            try:
                _t = _r.get("task") or {}
                _args = _t.get("arguments") or {}
                if str(_args.get("label") or "") != "param_hunt" or not _r.get("success"):
                    continue
                _sp = urlparse(str(_args.get("url") or ""))
                _probe = [seg.split("=", 1)[0] for seg in _sp.query.split("&")
                          if "=" in seg and seg.split("=", 1)[0].lower() in param_hunt.RESOURCE_PARAMS]
                _sig = _http_sig(_r.get("output") or {})
                _base = _base_size.get(_sp.path, -1)
                if not _probe or not _sig or _base < 0 or _sig[1] == _base:
                    continue
                for _pk in _probe:
                    _acc.add(f"{_sp.path}?{_pk}")
                    logger.info("param_hunt_param_accepted", path=_sp.path[:120],
                                param=_pk, status=_sig[0], len=_sig[1], base=_base)
            except Exception:  # noqa: BLE001
                continue

        # ── 学习登录成功的 session 名：下一轮参数矩阵要用同一个 Cookie 罐 ──
        # 旧判定「POST + login + 200/301/302 + Set-Cookie」太松：登录页自己就会
        # 200 并下发 CSRF Cookie（2026-11-27 实测 6 次误判，之后访问后台仍 302）。
        # 现在要求响应真的像成功，并用同一 session 回访后台页确认一次才记账。
        for _r in results:
            try:
                _t = _r.get("task") or {}
                if str(_t.get("tool") or "") != "http_request" or not _r.get("success"):
                    continue
                _args = _t.get("arguments") or {}
                _sess = str(_args.get("session") or "")
                if not _sess:
                    continue
                _url = str(_args.get("url") or "")
                _out = _r.get("output") or {}
                _status = _http_status(_out)
                _loc = str(_http_headers(_out).get("location") or "")
                _body = _http_text(_out)
                _verdict = _login_verdict(
                    method=str(_args.get("method") or "GET"), url=_url, status=_status,
                    location=_loc, body=_body,
                    cookie_set="set-cookie" in str(_out).lower(),
                )
                _admin_ok = _admin_page_ok(_url, _status, _body)
                if _verdict == "failure":
                    logger.info("auth_session_login_unconfirmed", session=_sess[:40],
                                url=_url[:100], status=_status, location=_loc[:100])
                    continue
                if _verdict != "success" and not _admin_ok:
                    continue
                _verified = _admin_ok or await self._verify_auth_session(
                    _sess, _url, _loc, surface=getattr(state.planner, "surface", None))
                if not _verified:
                    logger.info("auth_session_unverified", session=_sess[:40],
                                url=_url[:100], status=_status, location=_loc[:100])
                    continue
                if str(getattr(self, "_auth_session", "") or "") != _sess:
                    logger.info("auth_session_learned", session=_sess[:40], url=_url[:100],
                                status=_status, verified=_verified,
                                how="admin" if _admin_ok else "login")
                self._auth_session = _sess
                try:
                    from .. import tool_cache as _tc3
                    _tc3.invalidate()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    state.planner.auth_session = _sess
                except Exception:  # noqa: BLE001
                    pass
                try:
                    await self._post_auth_probe(state, results, _sess)
                    self._ingest_confirm_findings(state, results)
                except Exception as _e_probe:  # noqa: BLE001
                    logger.warning("auth_learned_probe_failed", error=str(_e_probe)[:120])
            except Exception:  # noqa: BLE001
                continue

        # ── 源码包审计（确定性）：本轮拿到 .zip 就补一次 source_audit ──
        try:
            await self._source_audit_once(state, results)
        except Exception as _e_sa:  # noqa: BLE001
            logger.warning("source_audit_hook_failed", error=str(_e_sa)[:120])

        # ── 链自动推进（P0）：已有会话时，把链上"文件读取/上传"下一步排成任务 ──
        await self._auto_advance_chain(state, results)
        try:
            _sess = str(getattr(self, "_auth_session", "") or "")
            if _sess:
                await self._post_auth_probe(state, results, _sess)
                await _replay_auth_surface(self, state, results, _sess)
        except Exception as _e_pa:  # noqa: BLE001
            logger.warning("post_auth_hook_failed", error=str(_e_pa)[:120])
        try:
            self._ingest_gadget_scan(state, results)
        except Exception as _e_gs:  # noqa: BLE001
            logger.warning("gadget_scan_ingest_failed", error=str(_e_gs)[:120])
        try:
            self._ingest_code_audit(state, results)
        except Exception as _e_ca:  # noqa: BLE001
            logger.warning("code_audit_ingest_failed", error=str(_e_ca)[:120])
        try:
            self._ingest_confirm_findings(state, results)
        except Exception as _e_ing:  # noqa: BLE001
            logger.warning("confirm_ingest_failed", error=str(_e_ing)[:120])
        try:
            _note_jwt_tokens(getattr(state, "planner", None), results,
                             int(getattr(state, "execution_round", 0) or 0))
        except Exception as _e_jwt:  # noqa: BLE001
            logger.warning("jwt_token_ingest_failed", error=str(_e_jwt)[:120])
        # 本轮新拿到的页面（登录后自动抓取的后台动作页等）立即并入 planner.surface，
        # 否则要等下一轮 planner 才合并，rounds_exhausted/pause 时这些动作会随
        # session_state 丢失（chanzhi 偶发失败：后台链接只抓不落库）。
        try:
            _pl = getattr(state, "planner", None)
            _merged = _merge_results_into_surface(_pl, results)
            if _merged:
                _st = surface_facts.stats(getattr(_pl, "surface", None) or {}) or {}
                logger.info("executor_surface_merged", results=_merged,
                            routes=int(_st.get("routes") or 0),
                            forms=int(_st.get("forms") or 0))
        except Exception as _e_sm:  # noqa: BLE001
            logger.warning("executor_surface_merge_failed", error=str(_e_sm)[:120])

        return state

    def _ingest_code_audit(self, state, results) -> None:
        """把 root 直接执行的 code_audit_scan 结果并入 planner 与 handoffs。"""
        for r in results or []:
            try:
                t = r.get("task") or {}
                if str(t.get("tool") or "") != "code_audit_scan":
                    continue
                out = r.get("output")
                if not isinstance(out, dict):
                    continue
                planner = getattr(state, "planner", None)
                if planner is None:
                    continue
                cands = [c for c in (out.get("candidates") or []) if isinstance(c, dict)]
                planner.code_audit_scan = {
                    "ok": bool(out.get("ok")),
                    "root": str(out.get("root") or ""),
                    "language": str(out.get("language") or ""),
                    "php_files": int(out.get("php_files") or 0),
                    "python_files": int(out.get("python_files") or 0),
                    "total": int(out.get("total") or 0),
                    "candidates": cands[:20],
                }
                try:
                    from ..subagents import handoffs as _ho
                    added = 0
                    for c in cands[:12]:
                        if not (c.get("vuln_class") or c.get("to")):
                            continue
                        _ho.add(planner, from_agent="root", vuln_class=str(c.get("vuln_class") or ""),
                                to=str(c.get("to") or ""), file=str(c.get("file") or ""),
                                line=int(c.get("line") or 0), sink=str(c.get("sink") or ""),
                                source="code_audit", evidence=str(c.get("evidence") or ""),
                                confidence="medium")
                        added += 1
                    logger.info("code_audit_ingested", total=int(out.get("total") or 0),
                                kept=len(cands), handoffs=added)
                except Exception as _eh:  # noqa: BLE001
                    logger.warning("code_audit_handoff_failed", error=str(_eh)[:120])
            except Exception as e:  # noqa: BLE001
                logger.warning("code_audit_ingest_failed", error=str(e)[:120])

    def _ingest_gadget_scan(self, state, results) -> None:
        """把 gadget_scan 的候选并入 planner，供 DeserAgent 下一轮取用。"""
        for r in results or []:
            try:
                t = r.get("task") or {}
                if str(t.get("tool") or "") != "gadget_scan":
                    continue
                out = r.get("output")
                if not isinstance(out, dict) or not out.get("ok"):
                    continue
                planner = getattr(state, "planner", None)
                if planner is None:
                    continue
                cands = list(out.get("candidates") or [])[:20]
                planner.gadget_scan = {
                    "root": str(out.get("root") or ""),
                    "php_files": int(out.get("php_files") or 0),
                    "java_files": int(out.get("java_files") or 0),
                    "language": str(out.get("language") or "php"),
                    "deps": dict(out.get("deps") or {}),
                    "total": int(out.get("total") or 0),
                    "candidates": cands,
                }
                logger.info("gadget_scan_ingested", root=str(out.get("root") or "")[:90],
                            total=out.get("total"), kept=len(cands),
                            language=str(out.get("language") or "php"))
            except Exception as e:  # noqa: BLE001
                logger.warning("gadget_scan_ingest_failed", error=str(e)[:120])

    async def _source_audit_once(self, state, results: list) -> None:
        """本轮出现 .zip 下载后，直接跑一次源码审计并把结果并入 results。

        2026-12-09 实测：http_request 下载的 zip 不会落成 %TEMP% 里可 glob 的文件，
        execute_shell 的 curl 又常超时 → 原来的"扫描临时目录"必然 no zip。
        改为：从本轮任务参数里取 zip URL（超时也算，文件可能已落盘），审计代码自己拉。

        2026-12-10 修正：不再"扫 %TEMP% 最近 zip"兜底——那会把上一个目标的源码
        当成当前目标审计（flow-n23641g 复用了 flow-n23641e 的 www_src），并且让
        单测因为机器上残留 zip 而多一次 meta 调用（test_flow_control /
        test_route_ledger 4 个用例红）。口径改为"只认本轮任务里出现的 zip URL"。
        """
        if getattr(self, "_source_audited", False):
            return
        _zip_url = ""
        for r in results or []:
            t = r.get("task") or {}
            tool = str(t.get("tool") or "")
            args = t.get("arguments") or {}
            _blob = (f"{args.get('url') or ''} {args.get('command') or ''} "
                     f"{args.get('code') or ''}")
            if ".zip" not in _blob.lower():
                continue
            import re as _re
            m = _re.search(r"https?://[^\s'\"<>]+?\.zip", _blob)
            if m:
                _zip_url = m.group(0)
                break
        if not _zip_url:
            return
        self._source_audited = True
        _name = (_zip_url.split("?")[0].rsplit("/", 1)[-1] or "src.zip")[-40:]
        _zip_path = os.path.join(tempfile.gettempdir(), _name)
        _head = (
            "import os, json, time, tempfile, urllib.request\n"
            f"url = {_zip_url!r}\n"
            f"p = os.path.join(tempfile.gettempdir(), {_name!r})\n"
            "fresh = False\n"
            "try:\n"
            "    urllib.request.urlretrieve(url, p)\n"
            "    fresh = True\n"
            "except Exception:\n"
            "    try:\n"
            "        fresh = (time.time() - os.path.getmtime(p)) < 900\n"
            "    except Exception:\n"
            "        fresh = False\n"
            "if not fresh:\n"
            "    raise RuntimeError('zip-not-fresh')\n"
            "r = source_audit(p)\n"
        )
        _desc = "源码包审计：下载 zip → source_audit 提取 sink/gadget/未鉴权入口"
        code = (
            _head
            + "print(json.dumps({'version': r.get('version'), 'sink_counts': r.get('sink_counts'), "
            "'sinks': [str(x)[:70] for x in (r.get('sinks') or [])][:12], "
            "'deser': [{'file': d.get('file'), 'line': d.get('line'), 'controller': d.get('controller'), "
            "'writes': d.get('writes'), 'triggers': d.get('triggers'), 'snippet': str(d.get('snippet'))[:100]} "
            "for d in (r.get('deser') or [])][:4], "
            "'actions': [{'method': str(x.get('method') or 'GET').upper(), 'path': str(x.get('path') or ''), "
            "'auth': bool(x.get('auth'))} for x in (r.get('actions') or [])][:40], "
            "'unauth_actions': [((str(x.get('method') or 'GET').upper() + ' ' + str(x.get('path') or x.get('url') or '')) if isinstance(x, dict) else str(x))[:90] for x in (r.get('actions') or []) if not (isinstance(x, dict) and x.get('auth'))][:10], "
            "'gadgets': [str(x)[:90] for x in (r.get('gadgets') or [])][:8], "
            "'route_lines': [str(x)[:80] for x in (r.get('route_lines') or [])][:8]}, ensure_ascii=False))\n"
        )
        task = {"tool": "execute_python", "session": "src",
                "desc": _desc,
                "arguments": {"code": code, "timeout": 120}}
        try:
            result = await asyncio.wait_for(self.meta_executor.execute(task), timeout=150)
        except Exception as exc:  # noqa: BLE001
            result = {"success": False, "error": str(exc)[:120]}
        result["task"] = task
        result["modality"] = "stateless"
        results.append(result)
        logger.info("source_audit_ran", ok=bool(result.get("success")))
        try:
            _raw = result.get("output")
            _txt = ""
            if isinstance(_raw, dict):
                _txt = str(_raw.get("stdout") or _raw.get("output") or _raw.get("result") or "")
                if not (_raw.get("version") or _raw.get("sinks")):
                    _raw = None
            elif isinstance(_raw, str):
                _txt = _raw
                _raw = None
            _data = _raw if isinstance(_raw, dict) else None
            if _data is None and _txt:
                import json as _json
                _i = _txt.find("{")
                _data = _json.loads(_txt[_i:]) if _i >= 0 else None
            if isinstance(_data, dict) and _data.get("ok", True):
                state.planner.source_audit = {
                    "target": _zip_path,
                    "version": _data.get("version"),
                    "unauth_actions": _data.get("unauth_actions") or [],
                    "actions": _data.get("actions") or [],
                    "sinks": _data.get("sinks") or [],
                    "deser": _data.get("deser") or [],
                    "sink_counts": _data.get("sink_counts") or {},
                    "gadgets": _data.get("gadgets") or [],
                    "route_lines": _data.get("route_lines") or [],
                    "php_files": _data.get("php_files"),
                }
                logger.info("source_audit_facts", version=str(_data.get("version"))[:40],
                            unauth=len(_data.get("unauth_actions") or []),
                            sinks=len(_data.get("sinks") or []))

                # 建树：把审计清单落成覆盖账本（tree.json），供 planner 读
                try:
                    from .. import tree as _tree_mod
                    _tree = _tree_mod.build_tree(state, _data)
                    _sid_e = str((state.get("session_id") if isinstance(state, dict)
                                  else getattr(state, "session_id", ""))
                                 or getattr(self, "session_id", "") or "default")
                    _tree_mod.save(_sid_e, _tree)
                    logger.info("tree_built", entries=len(_tree.get("entries") or []),
                                sinks=len(_tree.get("sinks") or []),
                                version=_tree.get("version"))
                except Exception as _et:  # noqa: BLE001
                    logger.warning("tree_built_failed", error=str(_et)[:140])

                # 未鉴权入口确定性复放：审计一结束就把这些 GET 打一遍（最多 4 个），
                # 不等 planner 下一轮想起；结果并入本轮 results，供凭据收割。
                import re as _re_u
                from urllib.parse import urljoin as _uj, urlparse as _up_u
                _m_u = _re_u.search(r"https?://[^\s'\"<>)\]]+", str(state.current_goal or ""))
                _org = ""
                if _m_u:
                    _u0 = _up_u(_m_u.group(0).rstrip(".,;)"))
                    _org = f"{_u0.scheme}://{_u0.netloc}"
                _forced = 0
                for _act in (_data.get("unauth_actions") or [])[:6]:
                    _method, _path = "GET", ""
                    if isinstance(_act, dict):
                        _method = str(_act.get("method") or "GET").upper()
                        _path = str(_act.get("path") or _act.get("url") or "")
                    else:
                        _at = str(_act).strip()
                        if _at.startswith("{"):  # dict-repr（source_audit 序列化格式）
                            _mm = _re_u.search(r"'method':\s*'([A-Za-z]+)'", _at)
                            _mp = _re_u.search(r"'path':\s*'([^']+)'", _at) or _re_u.search(r"'url':\s*'([^']+)'", _at)
                            if _mm and _mp:
                                _method, _path = _mm.group(1).upper(), _mp.group(1)
                        else:
                            _mt = _re_u.match(r"^\s*(GET|POST)\s+(\S+)", _at)
                            if _mt:
                                _method, _path = _mt.group(1), _mt.group(2)
                    _path = _path.strip().strip("'\"")
                    if not _path.startswith("/"):
                        continue
                    _url = _uj(_org + "/", _path.lstrip("/")) if _org else _path
                    _args_u: dict = {"method": _method, "url": _url, "session": "anon"}
                    if _method == "POST":
                        _args_u["json_body"] = {}
                    try:
                        _r = await self.meta_executor.execute({
                            "tool": "http_request",
                            "arguments": _args_u,
                            "description": f"源码未鉴权入口复放 {_method} {_path}（source_audit 确定性）",
                        })
                    except Exception as _eu:  # noqa: BLE001
                        logger.warning("unauth_force_failed", url=_url, error=str(_eu)[:120])
                        continue
                    if isinstance(_r, dict):
                        _r.setdefault("task", {"tool": "http_request", "arguments": dict(_args_u)})
                        results.append(_r)
                        _forced += 1
                if _forced:
                    logger.info("unauth_forced", count=_forced)
                    # 复放结果在波次循环之后产生，收割/登录不会自动跟上：这里补一条闭环，
                    # 否则 /api/users 这类泄露口令的复放只算"打过一次"，等不到登录。
                    try:
                        _h_added = _harvest_credentials(results, state.planner)
                        if _h_added:
                            logger.info("cred_leak_recorded", added=_h_added,
                                        total=len(state.planner.leaked_creds),
                                        source="unauth_replay")
                            _h_login = await self._login_with_leaked_creds(state)
                            if _h_login:
                                results.append(_h_login)
                                self._ingest_confirm_findings(state, results)
                    except Exception as _eh:  # noqa: BLE001
                        logger.warning("unauth_replay_harvest_failed", error=str(_eh)[:120])
        except Exception as _e_saf:  # noqa: BLE001
            logger.warning("source_audit_facts_failed", error=str(_e_saf)[:120])

    async def _auto_advance_chain(self, state, results: Optional[List[Dict[str, Any]]] = None) -> None:
        """拿到认证会话后，按链的 blocked_at/next 生成确定性任务（Layer 2a）。

        事故（2026-12-05，24868 无线索跑）：cred_spray 命中 admin/12345、会话也
        验证通过，但 planner 没排"后台文件读取"，整轮 rounds_exhausted。这里不
        等模型自觉：链上卡在文件读取/上传且已有会话 → 直接生成 confirm_* 任务。
        """
        try:
            planner = getattr(state, "planner", None)
            if planner is None or getattr(planner, "deterministic_tasks", None):
                return
            sess = str(getattr(self, "_auth_session", "") or
                       getattr(planner, "auth_session", "") or "")
            if not sess:
                return
            from deepagent import chain as _chain_lib
            tasks = _chain_lib.next_tasks(
                planner, goal=str(getattr(state, "current_goal", "") or ""))
            if not tasks:
                return
            logger.info(
                "chain_auto_advance",
                product=str((getattr(planner, "target_brief", {}) or {}).get("profile", {}).get("product", ""))[:30]
                if isinstance(getattr(planner, "target_brief", None), dict) else "",
                blocked_at=str((getattr(planner, "chains", None) or [{}])[0].get("blocked_at") or "")[:60],
                tools=[str(t.get("tool")) for t in tasks],
                params=[str((t.get("arguments") or {}).get("param") or "") for t in tasks],
            )
            # 立即执行，不等下一轮：p1v6 实测 3 轮上限时注入的任务在最后一轮
            # 末尾才产生，planner 根本没机会排它 → rounds_exhausted。
            from .. import finding as _finding

            for _t in list(tasks)[:2]:
                _tool = (getattr(self, "tools", {}) or {}).get(str(_t.get("tool") or ""))
                if not callable(_tool):
                    continue
                try:
                    _out = await asyncio.wait_for(
                        _tool(**_t.get("arguments") or {}), timeout=60)
                except Exception as _ee:  # noqa: BLE001
                    _out = {"ok": False, "error": str(_ee)[:200]}
                _ok = bool((_out or {}).get("ok", True)) if isinstance(_out, dict) else True
                rec = {"task": _t, "success": _ok, "output": _out,
                       "modality": "http", "auto_followup": True}
                if results is not None:
                    results.append(rec)
                logger.info("chain_auto_advance_exec", tool=str(_t.get("tool")),
                            verdict=str((_out or {}).get("verdict") or "")[:24]
                            if isinstance(_out, dict) else "")
                if isinstance(_out, dict) and str(_t.get("tool", "")).startswith("confirm_"):
                    try:
                        _fp = _finding.from_confirm(
                            _out, round_no=int(getattr(state, "execution_round", 0) or 0),
                            target_fp=str(getattr(planner, "target_fp", "") or ""),
                            run_id=str(getattr(planner, "run_id", "") or ""))
                        if _fp is not None:
                            _fp = await self._adjudicate_finding(
                                state, _fp, str(_t.get("tool") or ""),
                                dict(_t.get("arguments") or {}), _out)
                            self._record_finding(state, _fp)
                    except Exception as _ef:  # noqa: BLE001
                        logger.warning("finding_record_failed", error=str(_ef)[:120])
            planner.deterministic_tasks = []
        except Exception as _ea:  # noqa: BLE001
            logger.warning("chain_auto_advance_failed", error=str(_ea)[:120])

    def _ingest_confirm_findings(self, state, results) -> None:
        """把本轮 confirm_* 结果统一转成 Finding 入账（原来只记 confirmed_vulns 的兼容逻辑）。"""
        try:
            from .. import finding as _F
        except Exception:  # noqa: BLE001
            return
        for r in results or []:
            try:
                t = r.get("task") or {}
                tool = str(t.get("tool") or "")
                if not tool.startswith("confirm_"):
                    continue
                out = r.get("output")
                if not isinstance(out, dict):
                    continue
                _note_store_health(getattr(state, "planner", None), tool, out)
                try:
                    from .. import chain as _chain_mod
                    _args = dict(t.get("arguments") or {})
                    _v = str(out.get("verdict") or ("hit" if out.get("ok") else "error"))
                    _chain_mod.note_trial(
                        getattr(state, "planner", None),
                        url=str(_args.get("url") or ""),
                        param=str(_args.get("param") or ""),
                        value=str(_args.get("value") or ""),
                        verdict=_v)
                except Exception:  # noqa: BLE001
                    pass
                _payload = dict(out)
                if "ok" not in _payload:
                    _payload["ok"] = str(_payload.get("verdict") or "").lower() not in (
                        "blocked", "unreachable", "error")
                f = _F.from_confirm(
                    _payload,
                    round_no=int(getattr(state, "execution_round", 0) or 0),
                    target_fp=str(getattr(state.planner, "target_fp", "") or ""),
                    run_id=str(getattr(state.planner, "run_id", "") or ""),
                )
                if f is None:
                    continue
                try:
                    from .. import evidence as _ev
                    f.evidence = _ev.build(r, t, round_no=int(getattr(state, "execution_round", 0) or 0))
                except Exception:  # noqa: BLE001
                    pass
                if hasattr(self, "_adjudicate_finding"):
                    f = self._adjudicate_finding_sync(
                        state, f, tool, dict(t.get("arguments") or {}), out)
                self._record_finding(state, f)
                if str(getattr(f, "status", "") or "").upper() == "CONFIRMED" \
                        and str(t.get("source") or "") == "subagent":
                    try:
                        from ..subagents import stats as _sub_stats
                        _sub_stats.bump(getattr(state, "planner", None),
                                        str(t.get("agent") or ""), "confirmed")
                    except Exception:  # noqa: BLE001
                        pass
            except Exception as e:  # noqa: BLE001
                logger.warning("confirm_finding_ingest_failed", error=str(e)[:120])

    def _adjudicate_finding_sync(self, state, f, tool: str, args: dict, out: dict):
        """确定性裁决：证据卡 + 门禁（LLM 红蓝投票由 reflector/复核路径补充）。"""
        try:
            from .. import evidence as _ev
            if not (f.evidence and f.evidence.complete()):
                f.evidence = _ev.build(out, {"tool": tool, "arguments": args},
                                       round_no=int(getattr(state, "execution_round", 0) or 0))
        except Exception:  # noqa: BLE001
            pass
        try:
            from .. import finding as _F
            _F.ensure_gate(f)
            _F.apply_gate(f)
        except Exception:  # noqa: BLE001
            pass
        return f

    async def _post_auth_probe(self, state, results, session: str) -> None:
        # 凭据命中后的确定性探测：从 surface 动作推导读取点并试一次 confirm_file_read。
        planner = getattr(state, "planner", None)
        if planner is None or not session:
            return
        if getattr(planner, "_post_auth_probed", False):
            return
        try:
            planner._post_auth_probed = True
        except Exception:
            pass
        # 登录后回放：登录前 401/403 的接口，换会话再打一次（只按状态变化判定）
        try:
            _st_map = dict(getattr(planner, "http_status_map", None) or {})
            _ex0 = getattr(self, "meta_executor", None)
            _replayed = 0
            if _ex0 is not None and _st_map and session:
                for _u, _st in list(_st_map.items()):
                    if _st not in (401, 403) or _replayed >= 8:
                        continue
                    _replayed += 1
                    try:
                        _r = await asyncio.wait_for(
                            _ex0.execute({"tool": "http_request",
                                          "arguments": {"url": _u, "method": "GET", "session": session}}),
                            timeout=25)
                    except Exception as _e_replay:  # noqa: BLE001
                        logger.info("post_auth_replay_failed", url=_u[:120], error=str(_e_replay)[:80])
                        continue
                    _o_r = _r.get("output") if isinstance(_r, dict) and isinstance(_r.get("output"), dict) else _r
                    _code = _http_status(_o_r) or None
                    logger.info("post_auth_replay", url=_u[:120], before=_st, after=_code)
                    if _code == 200:
                        planner.auth_session = {**(getattr(planner, "auth_session", None) or {}),
                                                "session": session, "verified": True}
                        break
        except Exception as _e_rep:  # noqa: BLE001
            logger.warning("post_auth_replay_error", error=str(_e_rep)[:120])
        from .. import chain as _chain
        goal = str(getattr(state, "current_goal", "") or "")
        values = _chain.probe_values(goal)
        actions = [a for a in _chain.surface_actions(planner) if a.get("kind") == "read"]
        if not actions:
            # 树里有审计出的入口时用它兜底（surface 在软 404 目标上常为空）
            try:
                from .. import tree as _tree_mod
                _sid = str(getattr(state, "session_id", "") or "default")
                _tr = _tree_mod.load(_sid) or _tree_mod.load("default")
                _org_ = _origin_of(goal) or str(getattr(planner, "target", "") or "")
                for _e in (_tr or {}).get("entries") or []:
                    if not isinstance(_e, dict):
                        continue
                    if str(_e.get("method") or "GET").upper() != "GET":
                        continue
                    _p = str(_e.get("path") or "")
                    if not _p:
                        continue
                    _u = _p if _p.lower().startswith("http") else (
                        _org_.rstrip("/") + _p if _org_ else _p)
                    actions.append({"kind": "read", "url": _u,
                                    "params": [p for p in (_e.get("params") or []) if p]})
            except Exception:  # noqa: BLE001
                pass
        ex = getattr(self, "meta_executor", None)
        if ex is None or not actions:
            logger.info("post_auth_probe_skip", actions=len(actions), has_executor=ex is not None)
            return
        origin = _origin_of(goal) or str(getattr(planner, "target", "") or "")
        sent = 0
        for a in actions[:2]:
            url = str(a.get("url") or "")
            if not url:
                continue
            if not url.lower().startswith("http") and origin and url.startswith("/"):
                url = origin.rstrip("/") + url
            params = [p for p in (a.get("params") or []) if p][:2] or ["file"]
            for param in params:
                if sent >= 2:
                    return
                sent += 1
                try:
                    out = await asyncio.wait_for(
                        ex.execute({"tool": "confirm_file_read",
                                    "arguments": {"url": url, "param": param,
                                                  "value": values[0], "session": session,
                                                  "method": "GET"}}),
                        timeout=60)
                except Exception as e:
                    logger.warning("post_auth_probe_error", error=str(e)[:120])
                    continue
                data = out.get("output") if isinstance(out, dict) else out
                ok = bool((out or {}).get("ok", True)) if isinstance(out, dict) else True
                results.append({"task": {"tool": "confirm_file_read",
                                         "description": "凭据命中后确定性探测（服务端自动）",
                                         "arguments": {"url": url, "param": param,
                                                       "value": values[0], "session": session}},
                                "success": ok, "output": data,
                                "modality": "http", "auto_followup": True})
                verdict = str((data or {}).get("verdict") or "") if isinstance(data, dict) else ""
                logger.info("post_auth_probe_exec", url=url[:100], param=param, verdict=verdict[:24])

    async def _adjudicate_finding(self, state, fp, tool: str,
                                  arguments: Dict[str, Any], out: Dict[str, Any]):
        """对一条候选 finding 做红蓝裁决 + LLM 证伪 + 合并归一（P3/P3.1）。

        两条产生 finding 的路径（普通任务结果 / 链自动推进立即执行）都走这里，
        避免出现"一条过了对抗、另一条直接进报告"的两套标准。
        """
        from .. import finding as _finding
        if fp is None:
            return fp
        if fp.reportable():
            try:
                from .. import redblue as _redblue
                fp = await _redblue.adjudicate(
                    fp, tool=tool, arguments=arguments or {},
                    run_tool=self._rb_run_tool,
                    target_fp=str(getattr(state.planner, "target_fp", "") or ""))
            except Exception as _e_rb:  # noqa: BLE001
                logger.warning("redblue_failed", error=str(_e_rb)[:160])
        if fp.reportable():
            try:
                _orch = getattr(self, "orchestrator", None)
                _ver = getattr(_orch, "verifier", None) if _orch is not None else None
                if _ver is not None and os.environ.get("LLM_REFUTE_ON_FINDING", "1") != "0":
                    # 证伪者必须看「工具原始回读」，不能看已含红蓝结论的 finding JSON。
                    _vv = _finding.to_verifier_vuln(fp, {"arguments": arguments or {}}, result=out)
                    _res_ctx = [{"tool": tool,
                                 "result": json.dumps(out, ensure_ascii=False,
                                                      default=str)[:4000]}]
                    _vr = await _ver.evaluate(_vv, _res_ctx)
                    _llm_v = getattr(_vr, "verdict", "")
                    _rebut = str(getattr(getattr(_vr, "refutation", None), "rebuttal", "") or "")[:200]
                    # 安全阀：证伪票与"工具回读里确实有目标物"冲突 → 无定论（WEAK，最多 L2）
                    if (_llm_v == "REFUTED"
                            and _finding.has_artifact(
                                json.dumps(out, ensure_ascii=False, default=str))):
                        logger.warning("llm_refute_overridden_by_artifact",
                                       fid=fp.id, rebuttal=_rebut)
                        _llm_v = "INCONCLUSIVE"
                        _rebut = "证伪票与工具回读的目标物冲突，按无定论处理"
                    _finding.add_llm_verdict(fp, _llm_v, rebuttal=_rebut)
                    logger.info("llm_refute_verdict", fid=fp.id, verdict=_llm_v)
                else:
                    logger.info("llm_refute_skipped", fid=fp.id, reason="no_verifier_or_disabled")
            except Exception as _e_lr:  # noqa: BLE001
                logger.warning("llm_refute_failed", error=str(_e_lr)[:160])
        return _finding.apply_bundle(fp)

    async def _dvm_probe(self, task, out):
        # DVM 独立复核：按证据 URL 重放一次，独立判定 accept/refute/unknown（≤20s）。
        try:
            from .. import verifier as _ver
        except Exception:  # noqa: BLE001
            return None
        args = dict((task or {}).get("arguments") or {})
        url = str(args.get("url") or "")
        if not url:
            _ev = (out or {}).get("evidence") if isinstance(out, dict) else None
            if isinstance(_ev, dict):
                url = str((_ev.get("request") or {}).get("url") or _ev.get("url") or "")
        if not url:
            return None
        ex = getattr(self, "meta_executor", None)
        if ex is None:
            return None
        payload = {"tool": "http_request",
                   "arguments": {"url": url,
                                 "method": str(args.get("method") or "GET"),
                                 "session": str(args.get("session") or ""),
                                 "headers": dict(args.get("headers") or {})}}
        try:
            resp = await asyncio.wait_for(ex.execute(payload), timeout=20)
        except Exception as e:  # noqa: BLE001
            return {"verdict": "unknown", "reasons": ["DVM 重放失败：" + str(e)[:80]],
                    "request": {"url": url}}
        data = resp.get("output") if isinstance(resp, dict) else resp
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:  # noqa: BLE001
                data = {"text": data}
        if not isinstance(data, dict):
            data = {}
        try:
            claim = _ver.verify_claim(str((out or {}).get("vuln_type") or ""),
                                      {"url": url}, data)
        except Exception as e:  # noqa: BLE001
            return {"verdict": "unknown", "reasons": ["DVM 判定异常：" + str(e)[:80]],
                    "request": {"url": url}}
        if not isinstance(claim, dict):
            claim = {"verdict": "unknown", "reasons": []}
        claim.setdefault("request", {"url": url})
        claim.setdefault("response", {"status": data.get("status"),
                                      "excerpt": str(data.get("text") or "")[:400]})
        try:
            if not claim.get("evidence"):
                claim["evidence"] = _ver.evidence_of(
                    claim.get("request") or {"url": url},
                    claim.get("response") or {})
        except Exception:  # noqa: BLE001
            pass
        # 目标在确证之后被写坏/下线时，5xx 不能当作“证伪”：原结论是在 200 基线上取的，
        # 现在重放拿到 500 只说明环境已变化（flow-n29314b 实测：重复写入把表写坏 → DVM 误判 REFUTED）。
        _st = data.get("status")
        if str(claim.get("verdict") or "") == "refute" and isinstance(_st, int) and _st >= 500:
            claim["verdict"] = "unknown"
            claim["reasons"] = list(claim.get("reasons") or []) + [
                "目标当前返回 %d，基线已变化，不能据此证伪" % _st]
        return claim

    def _record_finding(self, state, fp) -> None:
        """入账 finding；同 id 的弱结论被强结论覆盖（避免先 L3 后 L1 被丢弃）。"""
        from .. import finding as _finding
        if fp is None:
            return
        rank = {_finding.STATUS_CONFIRMED: 0, _finding.STATUS_SURVIVED: 1,
                _finding.STATUS_CANDIDATE: 2, _finding.STATUS_REFUTED: 3}
        items = state.planner.findings
        # P6 起 findings 可能是 {id: dict}（子代理入账用 dict），必须两种形态都支持；
        # 之前按 list 遍历 dict 会把 key 当 dict 调 .get → 'str' object has no attribute 'get'。
        if isinstance(items, dict):
            cur = items.get(fp.id)
            if cur is None:
                items[fp.id] = fp.to_dict()
                logger.info("finding_recorded", fid=fp.id, verdict=fp.status,
                            confidence=fp.confidence, status=fp.status,
                            vuln_type=fp.vuln_type)
                return
            old_rank = rank.get(str((cur or {}).get("status") or ""), 9)
            new_rank = rank.get(fp.status, 9)
            if new_rank < old_rank or (new_rank == old_rank and
                                       fp.confidence < str((cur or {}).get("confidence") or "L4")):
                items[fp.id] = fp.to_dict()
                logger.info("finding_upgraded", fid=fp.id, status=fp.status,
                            confidence=fp.confidence)
            return
        for i, cur in enumerate(items):
            if str((cur or {}).get("id") or "") != fp.id:
                continue
            old_rank = rank.get(str((cur or {}).get("status") or ""), 9)
            new_rank = rank.get(fp.status, 9)
            if new_rank < old_rank or (new_rank == old_rank and
                                       fp.confidence < str((cur or {}).get("confidence") or "L4")):
                items[i] = fp.to_dict()
                logger.info("finding_upgraded", fid=fp.id, status=fp.status,
                            confidence=fp.confidence)
            return
        items.append(fp.to_dict())
        logger.info("finding_recorded", fid=fp.id, verdict=fp.status,
                    confidence=fp.confidence, status=fp.status, vuln_type=fp.vuln_type)

    async def _login_with_leaked_creds(self, state) -> Dict[str, Any]:
        """拿到泄露口令后，本轮就按 JSON/表单约定登录一次；成功即确证会话。

        2026-12-09 实测 28040：/api/users 泄露账号口令，但 planner 把它当"事实"等下一轮
        规划 → 轮次耗尽；登录应在拿到口令的同一轮确定性发生。
        """
        planner = state.planner
        creds = [c for c in (getattr(planner, "leaked_creds", None) or []) if isinstance(c, dict)]
        if not creds:
            return {}
        ex = getattr(self, "meta_executor", None)
        if ex is None or not callable(getattr(ex, "execute", None)):
            return {}
        base = _origin_of(str(state.current_goal or "")) or _origin_of(str(getattr(planner, "surface", {}).get("target") or ""))
        if not base:
            return {}
        eps: list = []
        sa = getattr(planner, "source_audit", None) or {}
        for a in (sa.get("unauth_actions") or sa.get("actions") or []):
            if isinstance(a, dict):
                path = str(a.get("path") or a.get("url") or "")
                if "login" in path.lower():
                    eps.append(path)
        for f in (getattr(planner, "surface", {}) or {}).get("forms") or []:
            if isinstance(f, dict) and "login" in str(f.get("action") or "").lower():
                eps.append(str(f.get("action")))
        for guess in ("/api/login", "/admin/login", "/login"):
            if guess not in eps:
                eps.append(guess)
        seen = set()
        urls = []
        for e in eps:
            u = e if e.startswith("http") else base.rstrip("/") + "/" + e.lstrip("/")
            if u not in seen:
                seen.add(u)
                urls.append(u)
        pending: Dict[str, Any] = {}
        for url in urls[:4]:
            json_mode = "/api/" in url
            for c in creds[:3]:
                body = {"username": str(c.get("username") or ""),
                        "password": str(c.get("password") or "")}
                _args = {"method": "POST", "url": url, "session": "auth", "follow": False}
                if json_mode:
                    _args["json_body"] = body
                else:
                    _args["data"] = body
                try:
                    r = await asyncio.wait_for(
                        ex.execute({"tool": "http_request", "arguments": _args,
                                    "description": f"泄露口令确定性登录 {url}"}),
                        timeout=25)
                except Exception as _e_lg:  # noqa: BLE001
                    logger.info("cred_login_attempt_failed", url=url[:120],
                                error=str(_e_lg)[:100])
                    continue
                # meta_executor 返回 {success, tool, output: <工具原始输出>}，先剥一层
                _out = r.get("output") if isinstance(r, dict) else r
                txt = str(_http_text(_out) or "")[:4000]
                st = _http_status(_out)
                loc = str(_http_headers(_out).get("location") or "")
                ok = ("登陆成功" in txt or "登录成功" in txt or '"code":200' in txt.replace(" ", "")
                      or (st in (301, 302) and loc and "login" not in loc.lower()))
                if not ok:
                    continue
                # 登录响应"成功"不等于会话可用：25421 实测登录 200 后同 session 访问
                # 后台仍是 302（Cookie 串台/服务端未落用户态）。这里用匿名差分回访一次，
                # 未通过就换下一个候选，最后再退回"未经验证"的登录，不让错误会话占住 auth。
                verified = await self._verify_auth_session(
                    "auth", url, loc, getattr(planner, "surface", None))
                if not verified:
                    logger.info("cred_login_unverified", url=url[:120], status=st)
                    pending = pending or {"url": url, "status": st, "text": txt,
                                          "user": str(c.get("username") or "")}
                    continue
                planner.auth_session = "auth"
                self._auth_session = "auth"
                logger.info("cred_login_success", url=url, user=str(c.get("username"))[:40])
                try:
                    state.planner.creds_verified = True
                except Exception:  # noqa: BLE001
                    pass
                if hasattr(self, "_post_auth_probe"):
                    try:
                        await self._post_auth_probe(state, [], "auth")
                    except Exception as _epp:  # noqa: BLE001
                        logger.warning("post_auth_probe_after_cred_login_failed", error=str(_epp)[:120])
                return {"tool": "http_request", "success": True, "modality": "stateless",
                        "elapsed_ms": 0, "url": url,
                        "task": {"tool": "http_request", "arguments": {"method": "POST", "url": url},
                                 "description": "泄露口令确定性登录"},
                        "output": {"status": st, "body": txt[:400],
                                   "note": "cred_login_success"}}
        if pending:
            # 所有候选的登录响应都成功、但没有一个通过匿名差分回访：仍保留会话供后续
            # 尝试（可能只是回访目标选得不对），只是不标记 creds_verified。
            planner.auth_session = "auth"
            self._auth_session = "auth"
            logger.info("cred_login_success_unverified", url=str(pending.get("url"))[:120],
                        user=str(pending.get("user"))[:40])
            return {"tool": "http_request", "success": True, "modality": "stateless",
                    "elapsed_ms": 0, "url": pending.get("url"),
                    "task": {"tool": "http_request",
                             "arguments": {"method": "POST", "url": pending.get("url")},
                             "description": "泄露口令确定性登录（未验证）"},
                    "output": {"status": pending.get("status"),
                               "body": str(pending.get("text") or "")[:400],
                               "note": "cred_login_unverified"}}
        return {}

    async def _verify_auth_session(self, sess: str, login_url: str, location: str = "",
                                   surface: Any = None) -> bool:
        """用该 session 回访"未登录会被拦住"的地址，确认会话真的有效。

        没有这一步，登录失败页（200 + Set-Cookie）会被当成"已登录"，后续所有
        带 session 的请求都打在未认证状态上，白跑。

        回访目标**只从这次交互的证据里取**（`_landing_candidates`）：登录响应的
        Location、测绘阶段被 301/302/401/403 拦下的入口、登录页自己、站点根。
        旧实现写死 ``/admin.php?m=admin&f=index`` 与 ``/admin/``——那是把某个 CMS
        的后台路径写进调度层，换目标立刻失效（2026-11-29 用户要求撤掉这类代码）。

        判定用"匿名基线差分"：不带 session 请求一次、带 session 请求一次，
        匿名被拦（3xx 跳登录 / 401 / 403 / 回登录页）而带 session 放行 → 会话有效。
        这比"200 且 URL 里没有 login"可靠，也不依赖任何产品知识。
        """
        try:
            tool = (getattr(self, "tools", {}) or {}).get("http_request")
        except Exception:  # noqa: BLE001
            tool = None
        if not callable(tool):
            return False
        base = _origin_of(login_url)
        if not base:
            return False
        from_loc = _safe_urljoin(base, location) if location else ""
        candidates = _landing_candidates(login_url, location, surface)
        for url in candidates:
            try:
                out = await asyncio.wait_for(
                    tool(method="GET", url=url, session=sess, follow=False), timeout=25)
            except Exception:  # noqa: BLE001
                continue
            _st = _http_status(out)
            _loc = str(_http_headers(out).get("location") or "")
            _body = _http_text(out)
            _is_login_view = bool(_LOGIN_VIEW_RE.search(url)) or bool(_PW_INPUT_RE.search(_body))
            # 服务器自己给的落地页：200 且不再显示登录表单 → 直接算有效
            if url == from_loc and _st == 200 and not _PW_INPUT_RE.search(_body):
                self._auth_landing = url
                return True
            # 有些站点入口自己就 301 到"后台首页"（不是登录页）——同样算解锁
            if _st in (301, 302, 303) and _loc and not _LOGIN_VIEW_RE.search(_loc):
                self._auth_landing = url
                return True
            if _st != 200 or _is_login_view:
                continue
            # 200 且不像登录页：还要证明"匿名拿不到"，否则公开首页也会被当成解锁
            if await self._anonymous_blocked(tool, url):
                self._auth_landing = url
                return True
        return False

    async def _anonymous_blocked(self, tool: Callable, url: str) -> bool:
        """不带 session 请求同一地址，被拦（3xx 跳登录 / 401 / 403 / 登录表单）即为受保护页。"""
        try:
            out = await asyncio.wait_for(tool(method="GET", url=url, follow=False), timeout=20)
        except Exception:  # noqa: BLE001
            return False
        _st = _http_status(out)
        _loc = str(_http_headers(out).get("location") or "")
        if _st in (401, 403):
            return True
        if _st in (301, 302, 303) and _loc and bool(_LOGIN_VIEW_RE.search(_loc)):
            return True
        return bool(_PW_INPUT_RE.search(_http_text(out)))

    async def _rb_run_tool(self, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
        """红蓝裁决用：用同一个执行器重放 confirm_* 工具（不另建 HTTP 实现）。

        meta_executor.execute 返回 `{"success":..,"output":<工具原始返回>}`，
        裁决需要的是工具原始返回（含 verdict），这里负责拆包。
        """
        res = await self.meta_executor.execute({"tool": tool, "arguments": dict(args or {})})
        if isinstance(res, dict) and "output" in res:
            out = res.get("output")
            if isinstance(out, str):
                try:
                    out = json.loads(out)
                except Exception:  # noqa: BLE001
                    pass
            if isinstance(out, dict):
                return out
        return res if isinstance(res, dict) else {}

    def _topo_sort_tasks(self, tasks: list) -> list:
        """任务拓扑排序：支持 depends_on 字段（1-based 索引）。"""
        # 无依赖的任务直接按原顺序，有依赖的排在依赖之后
        independent = []
        dependent = []
        for task in tasks:
            if task.get("depends_on"):
                dependent.append(task)
            else:
                independent.append(task)
        return independent + dependent


# ── 登录态回放（2026-12-08）：凭据命中/会话建立后，把已发现的端点用新会话
# 再打一遍，避免"未登录探测→看到登录页→判入口不存在"的漏判。
def _pick_replay_urls(endpoint_facts, limit: int = 6):
    """从 endpoint facts 中挑出可回放的 URL（去重、只留 http(s)）。"""
    urls = []
    for f in (endpoint_facts or []):
        try:
            v = f.get("value") if isinstance(f, dict) else getattr(f, "value", None)
        except Exception:  # noqa: BLE001
            v = None
        if not isinstance(v, dict):
            continue
        u = str(v.get("url") or "").strip()
        if not u.startswith(("http://", "https://")):
            continue
        if u in urls:
            continue
        urls.append(u)
        if len(urls) >= limit:
            break
    return urls


async def _replay_auth_surface(executor, state, results, session: str) -> None:
    """带会话回放 endpoint（有界）：结果入账并补事件，下一轮 planner 可见。"""
    try:
        from .. import caido_facts as _cf
        _store = _cf.for_session()
        eps = [f for f in _store.all() if getattr(f, "type", "") == _cf.T_ENDPOINT]
        urls = _pick_replay_urls(eps)
        if not urls:
            return
        ex = getattr(executor, "meta_executor", None)
        if ex is None:
            return
        logger.info("auth_surface_replay_start", n=len(urls), session=session)
        n = 0
        for u in urls:
            try:
                r = await asyncio.wait_for(
                    ex.execute({"tool": "http_request",
                                "arguments": {"url": u, "method": "GET", "session": session}}),
                    timeout=30)
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(r, dict):
                continue
            r["task"] = {"tool": "http_request", "arguments": {"url": u},
                         "desc": "登录态回放"}
            if isinstance(results, list):
                results.append(r)
            n += 1
            try:
                _fl = _cf.flow_from_result(r, r["task"])
                if _fl is not None and _fl.status:
                    _s = _cf.for_session()
                    _s.ingest_flow(_fl)
                    _s.save()
            except Exception:  # noqa: BLE001
                pass
        logger.info("auth_surface_replay_done", ok=n, total=len(urls))
    except Exception as e:  # noqa: BLE001
        logger.info("auth_surface_replay_failed", error=str(e)[:120])
