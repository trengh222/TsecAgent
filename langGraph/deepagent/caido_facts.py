"""流量事实层：把 Caido 流量与工具响应解析成结构化的"事实"，供规划与确证复用。

为什么需要这一层
----------------
2026-12-03 复盘发现：Caido 里每对请求/响应包含大量可用信息（参数名、编码形态、
认证态、错误签名、技术指纹、兜底页基线），但此前只用了"路径集合 + 软404 聚类 +
JS 文本"，模型看到的仍然是一串裸响应，于是反复盲试。

本模块只做三件事：
1. ``Flow``：把「原始请求/响应文本」或「工具返回的 dict」统一成一种结构；
2. parser：每个 parser 只关心一件事（endpoint/auth/error/tech/secret/baseline），
   产出带证据引用的 ``Fact``；
3. ``FactStore``：按会话去重、累积置信度、落盘 JSONL，并能渲染成提示词片段。

设计约束
--------
- 纯函数优先（parser 不碰网络、不读写文件），便于单测；
- **代理错误页不算事实**：``proxy_watch`` 判定为代理页/网关 5xx 的响应一律丢弃；
- 事实必须带 ``evidence``（flow_id/状态/长度），否则无法被确证或反驳。
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlsplit

try:  # 项目统一用 structlog
    import structlog

    logger = structlog.get_logger(__name__)
except Exception:  # pragma: no cover - 兜底
    logger = logging.getLogger(__name__)

try:  # 目标指纹（Layer 1）：字符串工具，无循环依赖
    from . import target_scope as _ts
except Exception:  # pragma: no cover - 直接以脚本方式加载时
    import target_scope as _ts  # type: ignore

# ── 事实类型 ────────────────────────────────────────────────────────────────
T_ENDPOINT = "endpoint"
T_PARAM = "param"
T_AUTH_STATE = "auth_state"
T_AUTH_COOKIE = "auth_cookie"
T_ERROR = "error"
T_TECH = "tech"
T_SECRET = "secret"
T_BASELINE = "baseline"
T_REDIRECT = "redirect"

# 置信度：parser 给初值，被重复观测 / 被工具验证后上调
CONF_PARSED = 0.45
CONF_REPEATED = 0.6
CONF_VERIFIED = 0.85

# ── 正则 ────────────────────────────────────────────────────────────────────
_SQL_ERR_RE = re.compile(
    r"(SQL syntax[^;\n]{0,60}|You have an error in your SQL|mysql_fetch_|"
    r"ORA-\d{4,}|PostgreSQL[^\n]{0,20}ERROR|SQLite3?::|Unclosed quotation mark|"
    r"SQLSTATE\[|syntax error at or near)",
    re.I,
)
_STACK_RE = re.compile(
    r"(Traceback \(most recent call last\)|\bat [\w.$]+\([\w$]+\.java:\d+\)|"
    r"Stack trace:|Fatal error:[^\n]{0,80}on line \d+|Notice:[^\n]{0,60}on line \d+)",
    re.I,
)
_DEBUG_RE = re.compile(
    r"(phpinfo\(\)|werkzeug debugger|Whoops!|Django technical 500|"
    r"DEBUG\s*=\s*True|<title>\s*500 Internal)",
    re.I,
)
_WAF_RE = re.compile(
    r"(请求被拦截|Request blocked|Access Denied|Web Application Firewall|"
    r"security policy|安全狗|云锁|拦截页面)",
    re.I,
)
_LOGIN_FORM_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
_LOGIN_OK_RE = re.compile(r"(退出登录|注销|欢迎您|控制台|dashboard|admin panel|管理后台)", re.I)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
_SECRET_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|"
    r"AIza[0-9A-Za-z_\-]{30,}|xox[baprs]-[A-Za-z0-9\-]{10,})"
)
_ADMIN_PATH_RE = re.compile(r"/(admin|manage|console|system|dashboard)[\w./-]*", re.I)
_ADMIN_MARK_RE = re.compile(r"(管理|退出|菜单|后台|dashboard|logout|admin panel)", re.I)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]{2,}")
_VERSION_RE = re.compile(r"(?:/|_|v)(\d+\.\d+(?:\.\d+)?)")
_JS_LOC_REDIRECT_RE = re.compile(
    r"(?:self|top|window|document|parent)\s*\.\s*location\s*(?:\.href)?\s*=", re.I)
_TECH_HEADERS = ("server", "x-powered-by", "x-generator", "x-aspnet-version",
                 "x-drupal-cache", "x-runtime", "x-application-context")
_TECH_COOKIES = {
    "phpsessid": "PHP", "jsessionid": "Java", "asp.net_sessionid": "ASP.NET",
    "laravel_session": "Laravel", "ci_session": "CodeIgniter", "wordpress_test_cookie": "WordPress",
    "wordpress_logged_in": "WordPress", "wp-settings": "WordPress", "sess": "蝉知/自研会话",
    "thinkphp": "ThinkPHP", "yii": "Yii", "grafana_session": "Grafana", "jenkins": "Jenkins",
}
_SECURITY_HEADERS = ("content-security-policy", "x-frame-options", "strict-transport-security",
                     "x-content-type-options", "referrer-policy", "permissions-policy")

_MAX_BODY = 200_000


# ── 数据结构 ────────────────────────────────────────────────────────────────
@dataclass
class Fact:
    """一条关于目标的事实（可被确证/反驳的最小单位）。"""

    type: str
    key: str
    value: Any = field(default_factory=dict)
    confidence: float = CONF_PARSED
    evidence: Dict[str, Any] = field(default_factory=dict)
    source: str = "parser"
    count: int = 1
    first_seen: str = ""
    last_seen: str = ""
    id: str = ""
    # Layer 1：目标/来源隔离字段（旧文件可能缺失，读入时按仓库目标补齐或丢弃）
    target_fp: str = ""
    port: int = 0
    run_id: str = ""
    captured_at: str = ""

    def __post_init__(self) -> None:
        now = datetime.now().strftime("%H:%M:%S")
        self.first_seen = self.first_seen or now
        self.last_seen = now
        self.captured_at = self.captured_at or datetime.now().isoformat(timespec="seconds")
        if not self.id:
            # 只按 type+key 去重：同一入口的多次观测应合并成一条事实（count 累加），
            # 否则提示词里会重复出现十几条 "admin_page_open /admin.php"。
            self.id = "F" + hashlib.sha1(
                f"{self.type}|{self.key}".encode("utf-8")
            ).hexdigest()[:6]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Fact":
        allowed = {k: v for k, v in (data or {}).items() if k in cls.__dataclass_fields__}
        return cls(**allowed)


@dataclass
class Flow:
    """一次请求/响应（来自 Caido 原文、工具返回或本地 mock）。"""

    id: Any = 0
    method: str = "GET"
    url: str = ""
    status: int = 0
    length: int = 0
    req_headers: Dict[str, str] = field(default_factory=dict)
    req_body: str = ""
    resp_headers: Dict[str, str] = field(default_factory=dict)
    resp_body: str = ""
    rt_ms: int = 0
    via: str = "caido"

    @property
    def path(self) -> str:
        try:
            return urlsplit(self.url).path or "/"
        except Exception:  # noqa: BLE001
            return "/"

    @property
    def query(self) -> str:
        try:
            return urlsplit(self.url).query
        except Exception:  # noqa: BLE001
            return ""

    def path_key(self) -> str:
        """按路径聚合的键（不看 query，用于兜底页基线）。"""
        return f"{self.method.upper()} {self.path}"


# ── 原文解析 ────────────────────────────────────────────────────────────────
def parse_raw_pair(raw_req: str, raw_resp: str = "", *, flow_id: Any = 0) -> Flow:
    """把 Caido 的原始请求/响应文本解析成 Flow（容错，缺字段就留空）。"""
    req_lines = str(raw_req or "").replace("\r\n", "\n").split("\n")
    method, url = "GET", ""
    req_headers: Dict[str, str] = {}
    i = 0
    if req_lines:
        parts = req_lines[0].split(" ")
        if len(parts) >= 2:
            method, url = parts[0].upper(), parts[1]
        i = 1
    while i < len(req_lines) and req_lines[i].strip():
        line = req_lines[i]
        if ":" in line:
            k, v = line.split(":", 1)
            req_headers[k.strip().lower()] = v.strip()
        i += 1
    req_body = "\n".join(req_lines[i + 1:])[:_MAX_BODY]

    resp_lines = str(raw_resp or "").replace("\r\n", "\n").split("\n")
    status, resp_headers = 0, {}
    j = 0
    if resp_lines:
        parts = resp_lines[0].split(" ")
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
        j = 1
    while j < len(resp_lines) and resp_lines[j].strip():
        line = resp_lines[j]
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()
        j += 1
    resp_body = "\n".join(resp_lines[j + 1:])[:_MAX_BODY]
    try:
        length = len(resp_body.encode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        length = len(resp_body)
    if resp_headers.get("content-length", "").isdigit():
        length = int(resp_headers["content-length"])
    return Flow(id=flow_id, method=method, url=url, status=status, length=length,
                req_headers=req_headers, req_body=req_body,
                resp_headers=resp_headers, resp_body=resp_body)


def flow_from_result(result: Dict[str, Any], task: Optional[Dict[str, Any]] = None) -> Optional[Flow]:
    """把 ``http_request`` 工具结果转成 Flow（这轮请求本身也是流量）。"""
    if not isinstance(result, dict):
        return None
    out = result.get("output") if isinstance(result.get("output"), dict) else result
    if not isinstance(out, dict):
        return None
    task = task if isinstance(task, dict) else (result.get("task") if isinstance(result.get("task"), dict) else {})
    args = task.get("arguments") if isinstance(task.get("arguments"), dict) else {}
    status = int(out.get("status") or 0)
    headers = {str(k).lower(): str(v) for k, v in (out.get("headers") or {}).items()}
    body = str(out.get("text") or out.get("body") or "")
    url = str(out.get("final_url") or out.get("url") or args.get("url") or "")
    if not url:
        return None
    length = out.get("len")
    if not isinstance(length, int):
        length = len(body)
    return Flow(id=out.get("evidence") or 0, method=str(args.get("method") or "GET").upper(),
                url=url, status=status, length=length, resp_headers=headers,
                resp_body=body[:_MAX_BODY], via="tool")


def _cookie_pairs(headers: Dict[str, str]) -> List[str]:
    raw = headers.get("set-cookie") or ""
    return [c.strip().split("=", 1)[0].lower() for c in raw.split(",") if "=" in c]


def _is_proxy_failure(flow: Flow) -> bool:
    """代理页/网关错误页不是目标响应，绝不能当事实。"""
    try:
        from . import proxy_watch  # 延迟导入，避免循环

        return bool(proxy_watch.looks_like_proxy_page(
            status=flow.status, headers=flow.resp_headers, body=flow.resp_body))
    except Exception:  # noqa: BLE001
        if flow.status in (502, 503, 504) and "gateway" in (flow.resp_body or "").lower():
            return True
        return False


# ── parser：每个只负责一件事 ────────────────────────────────────────────────
def _endpoint_facts(flow: Flow) -> List[Fact]:
    out: List[Fact] = []
    if not flow.url:
        return out
    sp = urlsplit(flow.url)
    key = f"{flow.method.upper()} {sp.path}"
    query = parse_qs(sp.query, keep_blank_values=True)
    body_params: List[str] = []
    ctype = flow.req_headers.get("content-type", "")
    if "json" in ctype:
        try:
            data = json.loads(flow.req_body or "{}")
            if isinstance(data, dict):
                body_params = [str(k) for k in data.keys()]
        except Exception:  # noqa: BLE001
            body_params = []
    elif "form" in ctype or not ctype:
        body_params = list(parse_qs(flow.req_body or "", keep_blank_values=True).keys())
    out.append(Fact(
        type=T_ENDPOINT, key=key,
        value={"path": sp.path, "status": flow.status, "len": flow.length,
               "content_type": (flow.resp_headers.get("content-type") or "")[:60]},
        evidence={"flow_id": flow.id, "url": flow.url, "status": flow.status, "len": flow.length},
        source=flow.via,
    ))
    params = sorted(set(list(query.keys()) + body_params))
    if params:
        out.append(Fact(
            type=T_PARAM, key=f"{key} params={','.join(params[:8])}",
            value={"params": params[:8],
                   "values": {k: (v[0] if v else "") for k, v in list(query.items())[:8]},
                   "in": "query" if query else "body"},
            evidence={"flow_id": flow.id, "url": flow.url, "status": flow.status},
            source=flow.via,
        ))
    return out


def _auth_facts(flow: Flow) -> List[Fact]:
    out: List[Fact] = []
    headers = flow.resp_headers
    cookies = _cookie_pairs(headers)
    if cookies:
        out.append(Fact(
            type=T_AUTH_COOKIE, key=f"cookies {','.join(cookies[:5])}",
            value={"names": cookies[:5], "path": flow.path,
                   "http_only": "httponly" in (headers.get("set-cookie") or "").lower()},
            evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via,
        ))
    body = flow.resp_body or ""
    is_login_page = bool(_LOGIN_FORM_RE.search(body))
    admin_hit = bool(_ADMIN_PATH_RE.search(flow.path))
    # 200 + 后台路径但正文是 "self.location='/admin.php?m=user&f=login'" 这类跳转壳页：
    # 打开的是登录页，不是后台（2026-12-01 实测被当成已登录，教训见会话日志）。
    is_shell = bool(_JS_LOC_REDIRECT_RE.search(body) and re.search(r"(login|signin|logon)", body, re.I))
    admin_mark = bool(_ADMIN_MARK_RE.search(body or ""))
    if flow.status == 200 and not is_login_page and not is_shell and (admin_hit or admin_mark) and admin_mark:
        out.append(Fact(
            type=T_AUTH_STATE, key=f"admin_page_open {flow.path}",
            value={"url": flow.url, "status": flow.status, "len": flow.length,
                   "authenticated": True,
                   "why": "200 + 后台标记（管理/退出/菜单）且不含登录表单"},
            confidence=CONF_VERIFIED,
            evidence={"flow_id": flow.id, "url": flow.url, "status": flow.status, "len": flow.length},
            source=flow.via,
        ))
    if is_login_page and re.search(r"(login|signin|logon|passport)", flow.url, re.I):
        out.append(Fact(
            type=T_AUTH_STATE, key=f"login_form {flow.path}",
            value={"url": flow.url, "fields": _form_fields(body)[:6]},
            evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via,
        ))
    if flow.status in (301, 302, 303) and headers.get("location"):
        loc = headers["location"]
        out.append(Fact(
            type=T_REDIRECT, key=f"redirect {flow.path} -> {loc.split('?')[0][:60]}",
            value={"from": flow.url, "to": loc, "login_redirect": bool(re.search(r"(login|signin|error)", loc, re.I))},
            evidence={"flow_id": flow.id, "status": flow.status}, source=flow.via,
        ))
    tok = _JWT_RE.search(body) or _JWT_RE.search(str(flow.req_headers))
    if tok:
        out.append(Fact(type=T_SECRET, key=f"jwt in {flow.path}",
                        value={"kind": "jwt", "sample": tok.group(0)[:24] + "…"},
                        evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via))
    return out


def _form_fields(body: str) -> List[str]:
    return [m.group(1) for m in re.finditer(r"name\s*=\s*[\"']([^\"']+)[\"']", body or "", re.I)]


def _error_facts(flow: Flow) -> List[Fact]:
    body = flow.resp_body or ""
    out: List[Fact] = []
    m = _SQL_ERR_RE.search(body)
    if m:
        out.append(Fact(type=T_ERROR, key=f"sql_error {flow.path}",
                        value={"kind": "sql", "signature": m.group(0)[:100]},
                        evidence={"flow_id": flow.id, "url": flow.url, "status": flow.status}, source=flow.via))
    m = _STACK_RE.search(body)
    if m:
        out.append(Fact(type=T_ERROR, key=f"stack_trace {flow.path}",
                        value={"kind": "stack", "signature": m.group(0)[:100]},
                        evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via))
    m = _DEBUG_RE.search(body)
    if m:
        out.append(Fact(type=T_ERROR, key=f"debug_page {flow.path}",
                        value={"kind": "debug", "signature": m.group(0)[:80]},
                        evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via))
    m = _WAF_RE.search(body)
    if m:
        out.append(Fact(type=T_ERROR, key=f"waf_blocked {flow.path}",
                        value={"kind": "waf", "signature": m.group(0)[:80]},
                        evidence={"flow_id": flow.id, "url": flow.url, "status": flow.status}, source=flow.via))
    return out


def _tech_facts(flow: Flow) -> List[Fact]:
    out: List[Fact] = []
    headers = flow.resp_headers
    for name in _TECH_HEADERS:
        val = headers.get(name)
        if val:
            ver = _VERSION_RE.search(val)
            out.append(Fact(type=T_TECH, key=f"{name}: {val[:40]}",
                            value={"header": name, "value": val[:60], "version": ver.group(1) if ver else ""},
                            evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via))
    for ck in _cookie_pairs(headers):
        for needle, tech in _TECH_COOKIES.items():
            if ck.startswith(needle):
                out.append(Fact(type=T_TECH, key=f"cookie:{tech}", value={"cookie": ck, "tech": tech},
                                evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via))
    m = re.search(r"name=[\"']generator[\"'][^>]*content=[\"']([^\"']{2,60})", flow.resp_body or "", re.I)
    if m:
        out.append(Fact(type=T_TECH, key=f"meta generator: {m.group(1)[:40]}",
                        value={"value": m.group(1)[:60]}, evidence={"flow_id": flow.id, "url": flow.url},
                        source=flow.via))
    missing = [h for h in _SECURITY_HEADERS if not headers.get(h)]
    if flow.status == 200 and flow.length >= 500 and len(missing) >= 4:
        out.append(Fact(type=T_TECH, key=f"weak_security_headers {flow.path}",
                        value={"missing": missing},
                        evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via))
    return out


def _secret_facts(flow: Flow) -> List[Fact]:
    out: List[Fact] = []
    body = flow.resp_body or ""
    m = _SECRET_RE.search(body)
    if m:
        out.append(Fact(type=T_SECRET, key=f"key_material {flow.path}",
                        value={"kind": "cloud_key", "sample": m.group(0)[:8] + "…"},
                        evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via))
    emails = sorted(set(_EMAIL_RE.findall(body)))[:3]
    if emails:
        out.append(Fact(type=T_SECRET, key=f"emails {flow.path}",
                        value={"emails": emails},
                        evidence={"flow_id": flow.id, "url": flow.url}, source=flow.via))
    return out


_PARSERS = (_endpoint_facts, _auth_facts, _error_facts, _tech_facts, _secret_facts)


def facts_from_flow(flow: Flow) -> List[Fact]:
    """跑所有 parser；代理页/网关错误页直接丢弃。"""
    if flow is None:
        return []
    if _is_proxy_failure(flow):
        logger.debug("caido_facts_skip_proxy_page", url=flow.url, status=flow.status)
        return []
    out: List[Fact] = []
    for parser in _PARSERS:
        try:
            out.extend(parser(flow))
        except Exception as e:  # noqa: BLE001
            logger.warning("caido_facts_parser_failed", parser=getattr(parser, "__name__", "?"),
                           error=str(e)[:120])
    return out


def derive_baselines(flows: Sequence[Flow]) -> List[Fact]:
    """按路径聚合响应长度/状态，得出「兜底页基线」事实。

    一个路径上出现 ≥3 次、且同 (status,len) 占比 ≥60% 时，认定它是该路径的兜底
    响应；后续 200 若与基线同长，就应按"未验证"处理而不是"存在"。
    """
    buckets: Dict[str, Dict[Tuple[int, int], int]] = {}
    ids: Dict[str, List[Any]] = {}
    for f in flows:
        if not f.url or _is_proxy_failure(f):
            continue
        key = f.path_key()
        buckets.setdefault(key, {})
        sig = (int(f.status or 0), int(f.length or 0))
        buckets[key][sig] = buckets[key].get(sig, 0) + 1
        ids.setdefault(key, []).append(f.id)
    out: List[Fact] = []
    for key, counter in buckets.items():
        total = sum(counter.values())
        if total < 3:
            continue
        (status, length), count = max(counter.items(), key=lambda kv: kv[1])
        if count / total < 0.6:
            continue
        out.append(Fact(
            type=T_BASELINE, key=f"baseline {key}",
            value={"status": status, "len": length, "samples": count, "total": total},
            confidence=CONF_REPEATED,
            evidence={"flow_ids": ids.get(key, [])[:6]},
            source="aggregate",
        ))
    return out


# ── 事实仓库 ────────────────────────────────────────────────────────────────
def _store_dir() -> Path:
    return Path(__file__).resolve().parent / "data" / "sessions"


class FactStore:
    """按会话累积事实：去重、计数、落盘。"""

    def __init__(self, session_id: str = "", path: Optional[Path] = None,
                 target_fp: str = "") -> None:
        self.session_id = session_id or "default"
        self.target_fp = str(target_fp or "")
        slug = _ts.slug(self.target_fp)
        name = re.sub(r'[^\w.-]', '_', self.session_id)
        fname = f"{name}.{slug}.facts.jsonl" if slug else f"{name}.facts.jsonl"
        self.path = path or (_store_dir() / fname)
        self._facts: Dict[str, Fact] = {}

    # -- 写入 --
    def add(self, fact: Fact) -> bool:
        if not isinstance(fact, Fact) or not fact.type or not fact.key:
            return False
        if self.target_fp:
            if not fact.target_fp:
                fact.target_fp = self.target_fp
            elif not _ts.same_target(fact.target_fp, self.target_fp):
                # 别的目标的事实绝不进本仓库（21824→26506 事故的直接修复）
                logger.warning("facts_target_mismatch", expected=self.target_fp[:80],
                               got=fact.target_fp[:80], key=fact.key[:80])
                return False
            try:
                fact.port = int(urlsplit(fact.value.get("url") or "").port or fact.port or 0)
            except Exception:  # noqa: BLE001
                pass
        cur = self._facts.get(fact.id)
        if cur is None:
            self._facts[fact.id] = fact
            return True
        cur.count += 1
        cur.last_seen = fact.last_seen
        cur.confidence = min(0.95, max(cur.confidence, fact.confidence) + 0.02 * min(cur.count, 5))
        # 同一事实的多次观测：把新证据并入，最多留 6 条，供确证时回溯
        try:
            also = cur.evidence.setdefault("also", [])
            fid = (fact.evidence or {}).get("flow_id")
            if fid not in (None, "", 0) and fid not in also and len(also) < 6:
                also.append(fid)
        except Exception:  # noqa: BLE001
            pass
        return False

    def add_many(self, facts: Iterable[Fact]) -> int:
        return sum(1 for f in facts if self.add(f))

    def ingest_flow(self, flow: Flow) -> int:
        return self.add_many(facts_from_flow(flow))

    def ingest_flows(self, flows: Sequence[Flow]) -> int:
        n = self.add_many(derive_baselines(flows))
        for f in flows:
            n += self.ingest_flow(f)
        return n

    # -- 查询 --
    def all(self, type_: str = "") -> List[Fact]:
        vals = list(self._facts.values())
        if type_:
            vals = [f for f in vals if f.type == type_]
        return sorted(vals, key=lambda f: (-f.confidence, -f.count, f.id))

    def query(self, type_: str = "", contains: str = "", limit: int = 30) -> List[Fact]:
        vals = [f for f in self.all(type_) if not contains or contains.lower() in (
            f.key + " " + json.dumps(f.value, ensure_ascii=False)).lower()]
        return vals[:limit]

    def baseline_for(self, url: str, method: str = "GET") -> Optional[Fact]:
        try:
            path = urlsplit(url).path or "/"
        except Exception:  # noqa: BLE001
            return None
        key = f"{method.upper()} {path}"
        cands = [f for f in self.all(T_BASELINE) if f.key == f"baseline {key}"]
        return cands[0] if cands else None

    # -- 落盘 --
    def save(self) -> bool:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("w", encoding="utf-8") as fh:
                for fact in self._facts.values():
                    fh.write(json.dumps(fact.to_dict(), ensure_ascii=False) + "\n")
            return True
        except Exception as e:  # noqa: BLE001
            logger.warning("caido_facts_save_failed", error=str(e)[:120])
            return False

    def load(self) -> int:
        try:
            if not self.path.exists():
                return 0
            n = 0
            skipped = 0
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        fact = Fact.from_dict(json.loads(line))
                    except Exception:  # noqa: BLE001
                        continue
                    # Layer 1：只接受属于本目标的事实；旧文件没有 target_fp 的
                    # 一律丢弃（那些正是可能串目标的旧数据）。
                    if self.target_fp:
                        if not fact.target_fp or not _ts.same_target(fact.target_fp, self.target_fp):
                            skipped += 1
                            continue
                    self._facts[fact.id] = fact
                    n += 1
            if skipped:
                logger.warning("facts_target_mismatch", session=self.session_id[:60],
                               target_fp=self.target_fp[:80], skipped=skipped, kept=n)
            return n
        except Exception as e:  # noqa: BLE001
            logger.warning("caido_facts_load_failed", error=str(e)[:120])
            return 0

    def stats(self) -> Dict[str, Any]:
        by_type: Dict[str, int] = {}
        for f in self._facts.values():
            by_type[f.type] = by_type.get(f.type, 0) + 1
        return {"total": len(self._facts), "by_type": by_type}


_STORES: Dict[str, FactStore] = {}
_ACTIVE_SESSION = {"sid": "", "fp": ""}


def set_active_session(session_id: str = "", target_fp: str = "") -> None:
    """由 chat_server 在每次 run 开始时设置，planner/executor 就直接取当前会话的仓库。

    target_fp（Layer 1）：同一会话先后打过多个目标时，事实必须按目标分开存，
    否则旧目标的入口会被当成本目标的"已知入口"（2026-12-05 的 21824→26506 事故）。
    """
    _ACTIVE_SESSION["sid"] = str(session_id or "")
    _ACTIVE_SESSION["fp"] = str(target_fp or "")


def active_session() -> str:
    return _ACTIVE_SESSION["sid"]


def active_target() -> str:
    return _ACTIVE_SESSION["fp"]


def for_session(session_id: str = "", target_fp: str = "") -> FactStore:
    """取（或创建）某会话的仓库；已存在则先尝试从磁盘恢复。

    fp 为空时退回当前 active 目标；都没有则用旧的无目标路径（兼容旧数据）。
    """
    sid = session_id or active_session() or "default"
    fp = str(target_fp or active_target() or "")
    key = f"{sid}|{fp}"
    store = _STORES.get(key)
    if store is None:
        store = FactStore(sid, target_fp=fp)
        store.load()
        _STORES[key] = store
    return store


def reset_session(session_id: str = "") -> None:
    sid = session_id or active_session() or "default"
    for k in [k for k in _STORES if k.split("|", 1)[0] == sid]:
        _STORES.pop(k, None)


# ── 渲染（给提示词/报告用） ─────────────────────────────────────────────────
_TYPE_LABEL = {
    T_AUTH_STATE: "认证态", T_AUTH_COOKIE: "会话 Cookie", T_ENDPOINT: "入口",
    T_PARAM: "参数", T_ERROR: "错误签名", T_TECH: "技术指纹", T_SECRET: "敏感数据",
    T_BASELINE: "兜底页基线", T_REDIRECT: "跳转",
}


def _one_line(fact: Fact) -> str:
    v = fact.value or {}
    if fact.type == T_ENDPOINT:
        return f"{fact.key} → {v.get('status')}/{v.get('len')}B"
    if fact.type == T_PARAM:
        return f"{fact.key}（{v.get('in')}，值示例 {list((v.get('values') or {}).items())[:2]}）"
    if fact.type == T_AUTH_STATE:
        return f"{fact.key}（{v.get('why') or v.get('url') or ''}）"
    if fact.type == T_AUTH_COOKIE:
        return f"{fact.key}（httponly={v.get('http_only')}）"
    if fact.type in (T_ERROR, T_SECRET, T_TECH):
        return f"{fact.key}（{v.get('signature') or v.get('kind') or v.get('value') or ''}）"
    if fact.type == T_BASELINE:
        return f"{fact.key} → 常见响应 {v.get('status')}/{v.get('len')}B（{v.get('samples')}/{v.get('total')} 次）"
    if fact.type == T_REDIRECT:
        return f"{fact.key}"
    return fact.key


_INTERESTING_PARAMS = ("theme", "file", "path", "template", "tpl", "url", "page",
                       "id", "name", "dir", "load", "read", "download", "attach", "src")


def suggest_actions(store: FactStore, limit: int = 3) -> List[str]:
    """由事实推导"下一步可直接执行的动作"——把事实变成一句可复制的调用。"""
    if store is None:
        return []
    out: List[str] = []
    has_auth = bool(store.all(T_AUTH_STATE))
    for fact in store.all(T_PARAM):
        params = [p for p in (fact.value.get("params") or []) if p]
        picked = [p for p in params if p.lower() in _INTERESTING_PARAMS]
        if not picked:
            continue
        url = str((fact.evidence or {}).get("url") or "")
        if not url:
            continue
        param = picked[0]
        suffix = "（已确认进过后台，用 session=auth）" if has_auth else ""
        out.append(f"调 response_diff(url={url!r}, param={param!r}, session='auth'){suffix} "
                   f"— 一次定 {param} 的编码/路径形态，别一个个试")
        if len(out) >= limit:
            break
    for base in store.all(T_BASELINE)[:2]:
        out.append(f"判定 200 前先比基线：{base.key.replace('baseline ', '')} 常见 "
                   f"{base.value.get('status')}/{base.value.get('len')}B（同长=软404）")
        if len(out) >= limit:
            break
    return out[:limit]


def render_hint(store: FactStore, limit: int = 12, max_chars: int = 1200) -> str:
    """渲染「流量事实」提示段：只给高价值、未在别处出现的条目。"""
    if store is None:
        return ""
    facts = store.all()
    if not facts:
        return ""
    order = [T_AUTH_STATE, T_AUTH_COOKIE, T_ERROR, T_BASELINE, T_PARAM, T_TECH, T_SECRET, T_ENDPOINT, T_REDIRECT]
    picked: List[Fact] = []
    for t in order:
        for f in facts:
            if f.type == t and len(picked) < limit:
                picked.append(f)
    lines = ["━━━ 流量事实（从 Caido/响应解析，比裸响应可靠；引用时写 F id）━━━"]
    for f in picked:
        lines.append(f"- [{f.id}] {_TYPE_LABEL.get(f.type, f.type)}: {_one_line(f)}")
    _sugg = suggest_actions(store, limit=3)
    if _sugg:
        lines.append("下一步（由事实推导，可直接照做）：")
        lines.extend(f"· {s}" for s in _sugg)
    lines.append("用法：认证态事实表示「这个会话已经进过后台」；兜底页基线用于判断 200 是不是软404；"
                 "参数事实优先拿去跑 probe_param；某个参数该用什么编码/路径形态不明时，"
                 "用 response_diff 一次问清（别一次只试一个形态）；要看真实往返/表单原文用 flow_query，"
                 "不要凭猜测重打。")
    text = "\n".join(lines)
    return text[:max_chars]


def render_report(store: FactStore, max_items: int = 8) -> str:
    """报告用：按类型列出高置信事实。"""
    if store is None or not store.all():
        return ""
    out = ["## 流量事实（机器解析）", ""]
    for t in (T_AUTH_STATE, T_ERROR, T_BASELINE, T_PARAM, T_ENDPOINT, T_TECH, T_SECRET):
        items = store.all(t)[:max_items]
        if not items:
            continue
        out.append(f"### {_TYPE_LABEL.get(t, t)}")
        for f in items:
            out.append(f"- [{f.id}] {_one_line(f)}")
        out.append("")
    return "\n".join(out).strip()
