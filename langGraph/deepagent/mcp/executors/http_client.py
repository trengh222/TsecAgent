"""HTTP Client SDK —— Agent 统一的请求发射与取证层。

设计目标（替代"让模型每次手写 httpx"）：

1. **结构化调用**：方法/参数是 JSON，不是代码字符串 → 不会再出现
   `Client.post() got an unexpected keyword argument` 这类自伤。
2. **会话与 Cookie**：命名会话复用 cookie jar，多步登录不再手工抄 Cookie。
3. **证据自证**：每次请求把原始 request/response 落盘，结果带 `raw_ref`，
   验证链可以从原文回读（而不是从 LLM 复述的 500 字符里猜）。
4. **可选代理**：`proxy` 指向 Caido/Burp 时流量进代理；连不通自动回退直连。
5. **判定原语**：`diff()` / `fuzz()` 提供基线对比与 oracle 判定，模型只做决策。

实现刻意保持"薄"：底层就是 httpx.Client，不做任何请求改写。它既作为
`sandbox 全局 http` 注入 execute_python，也作为 `http_request` 工具的后端。
"""

from __future__ import annotations

import hashlib
import json
import logging
from urllib.parse import urlparse
import os
import re
import socket
import threading
import time
import unicodedata
from urllib.parse import quote, urlparse
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:  # 项目统一用 structlog（支持 logger.info("event", key=value)）
    import structlog

    logger = structlog.get_logger(__name__)
except Exception:  # pragma: no cover
    logger = logging.getLogger(__name__)

_MAX_TEXT_KEEP = 8_000

# 会话 Cookie 落盘：每个命名会话一个 JSON 文件。
# 背景（2026-12-05 实测）：`self._sessions` 是实例级的，续跑/新图会新建 HttpClient，
# 上一轮 cred_spray 拿到的 adminsid 直接丢失 → confirm_file_read 全是
# precondition=session_missing。Cookie 本身是域名级的，落盘不会跨目标泄漏。
_COOKIE_DIR = Path(__file__).resolve().parents[2] / "data" / "cookies"
_COOKIE_LOCK = threading.Lock()


def _cookie_path(name: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name or "default"))[:60] or "default"
    return _COOKIE_DIR / (safe + ".cookies.json")


def _load_cookies(cli: Any, name: str) -> None:
    path = _cookie_path(name)
    if not path.exists():
        return
    try:
        items = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return
    skipped = 0
    for it in items or []:
        try:
            # 无 domain 的 Cookie 是所有主机通用的（httpx 会发给任意目标）。
            # 2026-12-13 实测 25421：auth jar 里的全局 PHPSESSID 与目标登录新建的
            # 域级 PHPSESSID 同时存在，请求头发两个同名 Cookie，PHP 取到旧的那个 →
            # 登录成功但 /api/list 一直 302。这里直接不加载无域 Cookie，宁缺勿串。
            if not it.get("domain"):
                skipped += 1
                continue
            cli.cookies.set(it["name"], it["value"], domain=it["domain"], path=it.get("path") or "/")
        except Exception:  # noqa: BLE001
            continue
    if skipped:
        logger.info("cookie_skipped_no_domain", session=name, count=skipped)


def _save_cookies(cli: Any, name: str) -> None:
    try:
        jar = getattr(getattr(cli, "cookies", None), "jar", None)
        if jar is None:
            return
        items = [{"name": c.name, "value": c.value, "domain": c.domain, "path": c.path}
                 for c in jar if getattr(c, "domain", "")]
        _COOKIE_DIR.mkdir(parents=True, exist_ok=True)
        with _COOKIE_LOCK:
            _cookie_path(name).write_text(json.dumps(items, ensure_ascii=False), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
        # 结果里返回的响应体上限（其余在 raw_ref 里）
_MAX_RAW_BYTES = 2 * 1024 * 1024
_MAX_HISTORY = 200
_MAX_FUZZ_PAYLOADS = 30

_ERROR_PATTERNS = re.compile(
    r"sql syntax|sqlstate|mysql_fetch|unclosed quotation|ORA-\d{4}|"
    r"XPATH syntax|syntax error at or near|SQLite/JDBCDriver|"
    r"Warning:\s*mysql|PostgreSQL.*ERROR|ODBC SQL Server Driver",
    re.IGNORECASE,
)
_TIME_DELTA = 2.0
_DIFF_LEN_DELTA = 0.05        # 相对长度差 5%

_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")


# ---------------------------------------------------------------------------
# 代理探活
# ---------------------------------------------------------------------------
_FULLWIDTH_TABLE = str.maketrans({
    "：": ":", "／": "/", "？": "?", "＆": "&", "＝": "=",
    "％": "%", "＃": "#", "；": ";", "，": ",", "　": " ",
    "．": ".", "－": "-", "＋": "+", "＠": "@", "～": "~",
})


def _normalize_text(value: Any) -> Any:
    """把模型写进 URL/参数里的全角字符与零宽字符规范化（非字符串原样返回）。

    2026-12-02 实测：`http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme` 里
    混入全角字符后，httpx 直接抛 `'ascii' codec can't encode characters`，
    请求根本没发出去，模型却以为"接口不可达"。
    """
    if not isinstance(value, str):
        return value
    s = value.replace("\u200b", "").replace("\u200c", "").replace("\u200d", "").replace("\ufeff", "")
    s = s.translate(_FULLWIDTH_TABLE)
    try:
        s = unicodedata.normalize("NFKC", s)
    except Exception:  # noqa: BLE001
        pass
    # NFKC 之后仍有非 ASCII（中文路径、全角符号残留）时，一律百分号编码：
    # httpx 遇到这类字符会在构造 URL 时抛 ascii 编码错误，请求根本发不出去。
    if any(ord(ch) > 127 for ch in s):
        s = quote(s, safe=":/?#[]@!$&'()*+,;=%~-._")
    return s.replace(" ", "%20")


def _normalize_param(value: Any) -> Any:
    """query 参数只做全角/零宽规范化，不做百分号预编码。

    ``httpx`` 自己会编码 params；若在这里先把空格换成 ``%20``，httpx 会把 ``%``
    再编码成 ``%25``，服务端最终收到字面量 ``%20``。实测 2026-12-15 本机命令注入
    靶场：``params={"host": "1 | type flag.txt"}`` 传成 ``1%20|%20type%20flag.txt``，
    命令注入利用被误判失败。
    """
    if not isinstance(value, str):
        return value
    s = value.replace("\u200b", "").replace("\u200c", "").replace("\u200d", "").replace("\ufeff", "")
    s = s.translate(_FULLWIDTH_TABLE)
    try:
        s = unicodedata.normalize("NFKC", s)
    except Exception:  # noqa: BLE001
        pass
    return s


def _ascii_header(value: Any) -> str:
    """响应头/请求头只能放 ASCII（latin-1），中文值会直接炸在编码阶段。"""
    s = str(value)
    if any(ord(ch) > 127 for ch in s):
        s = quote(s, safe=" /;=,()-._:")
    return s


def _scope_denied(url: str) -> Optional[Dict[str, Any]]:
    """授权范围闸门：engagement.yaml 声明了 targets 时，白名单外的目标不发包。

    未声明范围（无 engagement.yaml）时返回 None，行为与旧版一致；这样本地
    mock/单测不受影响，而正式评估可以从配置层强制"只打授权目标"。
    """
    try:
        from ...scope import violation  # deepagent.scope
    except Exception:  # noqa: BLE001
        try:
            from deepagent.scope import violation  # type: ignore[no-redef]
        except Exception:  # noqa: BLE001
            return None
    try:
        return violation(url)
    except Exception:  # noqa: BLE001
        return None


def _drop_non_ascii_cookies(cli: Any) -> List[str]:
    """丢掉会话里值含非 ASCII 字符的 Cookie，返回被丢的 Cookie 名。

    httpx 在编码 Cookie 请求头时按 ASCII 编码，值里有中文就整条请求失败
    （"'ascii' codec can't encode characters ..."）。这类 Cookie 往往来自把
    用户的自然语言回答误当成 Cookie 注入，丢掉比让请求整体失败好。
    """
    dropped: List[str] = []
    try:
        for ck in list(cli.cookies.jar):
            if not str(ck.value or "").isascii():
                dropped.append(str(ck.name))
                cli.cookies.jar.clear(ck.domain, ck.path, ck.name)
    except Exception:  # noqa: BLE001
        return dropped
    return dropped




# ---------------------------------------------------------------------------
# 登录态判定（2026-12-07，P0-1）
# 背景：以前工具结果只有 status/len/final_url，301/302 被折叠成一个 200，
# Set-Cookie 不返回，agent 无法判断"登录成功"还是"被弹回登录页"。
# 这里只做取证与判定，不改请求行为。
# ---------------------------------------------------------------------------
_LOGIN_TEXT_RE = re.compile(r"(?is)<input[^>]+type=[\"']?password|登录|登陆|sign\s*in|log\s*in")
_ADMIN_TEXT_RE = re.compile(r"(?i)管理|后台|退出|admin\.php|f=index|dashboard|logout")
_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")


def _looks_like_login_page(text: str) -> bool:
    """页面像登录页：有密码框/登录字样，且没有后台标记。"""
    s = (text or "")[:20000]
    if not _LOGIN_TEXT_RE.search(s):
        return False
    return not _ADMIN_TEXT_RE.search(s)


def _redirect_chain(r: Any) -> List[Dict[str, Any]]:
    """完整的重定向链（httpx 即使 follow_redirects=True 也保留 history）。"""
    chain: List[Dict[str, Any]] = []
    try:
        items = list(getattr(r, "history", None) or []) + [r]
    except Exception:  # noqa: BLE001
        items = [r]
    for resp in items:
        try:
            loc = str(resp.headers.get("location") or "")
        except Exception:  # noqa: BLE001
            loc = ""
        chain.append({"status": int(getattr(resp, "status_code", 0) or 0), "location": loc[:200]})
    return chain[-6:]


def _set_cookie_names(r: Any) -> List[str]:
    """整条链路里出现过的 Set-Cookie 名（只给名字，值不回传）。"""
    names: List[str] = []
    try:
        items = list(getattr(r, "history", None) or []) + [r]
    except Exception:  # noqa: BLE001
        items = [r]
    for resp in items:
        try:
            raw = resp.headers.get_list("set-cookie")
        except Exception:  # noqa: BLE001
            raw = [resp.headers.get("set-cookie") or ""]
        for item in raw:
            name = str(item or "").split("=", 1)[0].strip()
            if name and name not in names:
                names.append(name)
    return names[:8]


def _landing_info(r: Any, text: str) -> Dict[str, Any]:
    m = _TITLE_RE.search(text or "")
    title = re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else ""
    return {"is_login_page": _looks_like_login_page(text), "title": title,
            "final_status": int(getattr(r, "status_code", 0) or 0)}


def _login_verdict(method: str, r: Any, text: str) -> Tuple[bool, str]:
    """POST 请求的登录结论：是否真的进了受保护页。"""
    if str(method or "").upper() != "POST":
        return False, "not_login_request"
    if _looks_like_login_page(text):
        return False, "landing_is_login_page"
    chain = _redirect_chain(r)
    if any(int(x.get("status") or 0) in (301, 302, 303, 307, 308) for x in chain):
        return True, ""
    return True, "no_redirect_but_not_login"


def _is_loopback(url: str) -> bool:
    """本机地址不走代理：Caido/Burp 对 loopback 目标会回自己的 UI 页或 502。"""
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    return host in ("localhost", "::1", "0.0.0.0") or host.startswith("127.")


def probe_proxy(proxy_url: Optional[str], timeout: float = 1.5) -> bool:
    """探测 HTTP 代理端口是否可连（Caido/Burp 未启动时不要注入代理）。"""
    if not proxy_url:
        return False
    try:
        from urllib.parse import urlparse

        p = urlparse(proxy_url if "//" in proxy_url else f"http://{proxy_url}")
        host = p.hostname or "127.0.0.1"
        port = p.port or 8080
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


class HttpClient:
    """带会话、取证与判定原语的 HTTP 客户端。"""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        cfg = config or {}
        self.config = cfg
        self.verify = bool(cfg.get("verify", False))
        self.default_timeout = float(cfg.get("timeout", 10))
        self.follow = bool(cfg.get("follow_redirects", False))
        self.user_agent = cfg.get("user_agent") or (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
        )
        self.base_headers: Dict[str, str] = dict(cfg.get("base_headers") or {})
        self.max_history = int(cfg.get("max_history", _MAX_HISTORY))

        proxy = cfg.get("proxy")
        self.proxy = proxy if (proxy and probe_proxy(proxy)) else None
        if proxy and not self.proxy:
            logger.warning("http_sdk_proxy_unavailable", proxy=proxy, hint="fallback to direct")

        raw_dir = cfg.get("raw_dir") or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data", "raw", "http",
        )
        self.raw_dir = Path(raw_dir)

        self._sessions: Dict[str, Any] = {}
        self._history: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._evidence_seq = 0
        self._client: Any = None
        self._direct_client: Any = None

    # -- 内部 ---------------------------------------------------------------
    def _build_client(self, session: Optional[str], proxy: Optional[str] = None):
        import httpx

        if session:
            key = f"{session}|{proxy or 'direct'}"
            with self._lock:
                cli = self._sessions.get(key)
                if cli is not None:
                    return cli
            cli = httpx.Client(
                verify=self.verify, timeout=self.default_timeout,
                follow_redirects=self.follow, proxy=proxy,
                headers=self._headers(None),
            )
            with self._lock:
                self._sessions.setdefault(key, cli)
                _load_cookies(cli, session)
                return self._sessions[key]

        attr = "_client" if proxy else "_direct_client"
        if getattr(self, attr, None) is None:
            with self._lock:
                if getattr(self, attr, None) is None:
                    setattr(self, attr, httpx.Client(
                        verify=self.verify, timeout=self.default_timeout,
                        follow_redirects=self.follow, proxy=proxy,
                        headers=self._headers(None),
                    ))
        return getattr(self, attr)

    def _headers(self, extra: Optional[Dict[str, str]]) -> Dict[str, str]:
        h = {"User-Agent": self.user_agent, "Accept": "*/*"}
        h.update(self.base_headers)
        if extra:
            h.update({str(k): _ascii_header(v) for k, v in extra.items()})
        return h

    def _save_raw(self, record: Dict[str, Any]) -> Optional[str]:
        try:
            day = datetime.now().strftime("%Y%m%d")
            folder = self.raw_dir / day
            folder.mkdir(parents=True, exist_ok=True)
            body = json.dumps(record, ensure_ascii=False, indent=1)
            if len(body) > _MAX_RAW_BYTES:
                body = body[:_MAX_RAW_BYTES] + "\n…[原始输出超出 2MB，已截断]"
            digest = hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()[:8]
            ts = int(time.time() * 1000)
            path = folder / f"http_{ts}_{digest}.json"
            path.write_text(body, encoding="utf-8")
            return str(path.resolve())
        except Exception as e:  # pragma: no cover - 落盘失败不应打断测试
            logger.warning("http_sdk_raw_save_failed", error=str(e))
            return None

    def _raw_root(self) -> Path:
        # data/raw/http/<day>/x.json → languageGraph 根，用于返回相对路径
        p = self.raw_dir
        for _ in range(3):
            p = p.parent
        return p

    def _record(self, method: str, url: str, req: Dict[str, Any],
                resp: Dict[str, Any], save: bool) -> Dict[str, Any]:
        with self._lock:
            self._evidence_seq += 1
            eid = f"H{self._evidence_seq}"
        rec = {"id": eid, "ts": time.time(), "method": method.upper(),
               "url": url, "request": req, "response": resp}
        raw_ref = self._save_raw(rec) if save else None
        entry = {
            "evidence": eid, "raw_ref": raw_ref, "method": method.upper(),
            "url": url, "status": resp.get("status"), "len": resp.get("len"),
            "elapsed": resp.get("elapsed"), "label": req.get("label", ""),
        }
        with self._lock:
            self._history.append(entry)
            if len(self._history) > self.max_history:
                self._history = self._history[-self.max_history:]
        return entry

    # -- 公开 API -----------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[Any] = None,
        json_body: Optional[Any] = None,
        content: Optional[Any] = None,
        timeout: Optional[float] = None,
        session: Optional[str] = None,
        follow: Optional[bool] = None,
        label: str = "",
        save: bool = True,
    ) -> Dict[str, Any]:
        """发一个请求，返回结构化结果（含 evidence / raw_ref）。"""
        # 模型偶尔把全角字符写进 URL（中文输入法下 `：`/`＆`/`／`/全角数字），
        # httpx 编 URL 时直接 ascii 报错、请求根本没发出去。2026-12-02 实测
        # `'ascii' codec can't encode characters in position 14-23` 让一轮任务白跑。
        url = _normalize_text(url)
        if isinstance(params, dict):
            params = {_normalize_param(k): _normalize_param(v) for k, v in params.items()}
        _denied = _scope_denied(url)
        if _denied is not None:
            return _denied
        t0 = time.monotonic()
        use_proxy = None if _is_loopback(url) else self.proxy
        cli = self._build_client(session, use_proxy)
        # 会话里含非 ASCII 的 Cookie 会让 httpx 在编码请求头时直接抛
        # "'ascii' codec can't encode characters ..."，整条请求发不出去。
        # 2026-12-03 实测：用户回答里的中文值被当成 Cookie 注入后，
        # 连抓后台首页都失败。这里丢掉这类 Cookie（保留 ASCII 的那些），并记一条日志。
        _bad = _drop_non_ascii_cookies(cli)
        if _bad:
            logger.warning("cookie_non_ascii_dropped", session=session,
                           names=[n[:24] for n in _bad])
        kw: Dict[str, Any] = {
            "params": params, "headers": self._headers(headers),
            "timeout": float(timeout or self.default_timeout),
        }
        if data is not None:
            kw["data"] = data
        if json_body is not None:
            kw["json"] = json_body
        if content is not None:
            kw["content"] = content
        if follow is not None:
            kw["follow_redirects"] = follow

        try:
            r = cli.request(method.upper(), url, **kw)
        except Exception as e:
            elapsed = round(time.monotonic() - t0, 4)
            entry = self._record(
                method, url,
                {"params": params, "headers": headers, "label": label},
                {"status": None, "error": str(e)[:500], "elapsed": elapsed},
                save=save,
            )
            logger.warning("http_sdk_request_failed", url=url, error=str(e)[:200])
            return {"ok": False, "error": str(e)[:500], "elapsed": elapsed, **entry}

        elapsed = round(time.monotonic() - t0, 4)
        if session:
            _save_cookies(cli, session)
        try:
            text = r.text
        except Exception:
            text = ""
        resp_headers = dict(r.headers)
        chain = _redirect_chain(r)
        cookies_set = _set_cookie_names(r)
        landing = _landing_info(r, text)
        login_ok, login_reason = _login_verdict(method, r, text)
        entry = self._record(
            method, url,
            {"params": params, "headers": headers, "label": label,
             "body_len": len(content or b"") if content else None},
            {"status": r.status_code, "len": len(r.content), "elapsed": elapsed,
             "headers": resp_headers,
             "redirect_chain": chain, "set_cookies": cookies_set, "landing": landing,
             "text": text[:_MAX_TEXT_KEEP],
             "text_truncated": len(text) > _MAX_TEXT_KEEP},
            save=save,
        )
        out = {
            "ok": True, "status": r.status_code, "len": len(r.content),
            "elapsed": elapsed, "headers": resp_headers, "text": text[:_MAX_TEXT_KEEP],
            "text_truncated": len(text) > _MAX_TEXT_KEEP,
            "url": str(r.url), "final_url": str(r.url),
            "history": [h.status_code for h in (r.history or [])],
            "redirect_chain": chain,
            "set_cookies": cookies_set,
            "landing": landing,
            "login_ok": login_ok,
            "login_reason": login_reason,
            **entry,
        }
        # 代理观测：把"代理自己生成的错误页"标出来，并用 Caido 记录交叉验证
        # （2026-12-01：代理 502 页曾被当成目标响应，导致软404/会话假阳性）
        if use_proxy:
            try:
                from ...proxy_watch import reconcile as _pw_reconcile

                out["proxy"] = _pw_reconcile(out, url, method.upper(), via_proxy=True)
            except Exception as exc:  # noqa: BLE001
                logger.debug("proxy_watch_failed", error=str(exc)[:120])
        return out

    def get(self, url: str, **kw) -> Dict[str, Any]:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> Dict[str, Any]:
        return self.request("POST", url, **kw)

    def put(self, url: str, **kw) -> Dict[str, Any]:
        return self.request("PUT", url, **kw)

    def patch(self, url: str, **kw) -> Dict[str, Any]:
        return self.request("PATCH", url, **kw)

    def delete(self, url: str, **kw) -> Dict[str, Any]:
        return self.request("DELETE", url, **kw)

    def head(self, url: str, **kw) -> Dict[str, Any]:
        return self.request("HEAD", url, **kw)

    def options(self, url: str, **kw) -> Dict[str, Any]:
        return self.request("OPTIONS", url, **kw)

    def session(self, name: str = "default") -> Dict[str, Any]:
        """创建一个命名会话并返回其 cookie 快照（后续请求传 session=name 复用）。"""
        cli = self._build_client(name)
        return {"ok": True, "session": name, "cookies": self.cookies(name)}

    def cookies(self, name: str = "default") -> Dict[str, str]:
        """返回会话 Cookie 快照。

        注意不能写 `dict(cli.cookies)`：同一会话可能同时保存了 127.0.0.1 与
        真实域名的同名 Cookie（Cookie 文件按会话名而不是按目标存），Mapping
        协议读同名键时 httpx 会抛 `Multiple cookies exist with name=...`。
        这里直接遍历 jar，同名时后者覆盖前者。
        """
        cli = self._build_client(name)
        out: Dict[str, str] = {}
        try:
            for ck in cli.cookies.jar:
                out[str(ck.name)] = str(ck.value)
        except Exception:  # noqa: BLE001
            pass
        return out

    # -- 判定原语 -----------------------------------------------------------
    @staticmethod
    def diff(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
        """比较两个响应：状态/长度/耗时/文本相似度。"""
        la, lb = int(a.get("len") or 0), int(b.get("len") or 0)
        ta, tb = str(a.get("text") or ""), str(b.get("text") or "")
        ratio = 0.0
        if ta or tb:
            import difflib

            ratio = round(difflib.SequenceMatcher(None, ta[:2000], tb[:2000]).ratio(), 3)
        return {
            "status": [a.get("status"), b.get("status")],
            "len": [la, lb],
            "len_delta": lb - la,
            "len_ratio": round((lb - la) / la, 3) if la else None,
            "elapsed": [a.get("elapsed"), b.get("elapsed")],
            "time_delta": round(float(b.get("elapsed") or 0) - float(a.get("elapsed") or 0), 3),
            "text_similarity": ratio,
            "changed": (a.get("status") != b.get("status")
                        or (la and abs(lb - la) / la >= _DIFF_LEN_DELTA)
                        or ratio < 0.95),
        }

    def fuzz(
        self,
        url: str,
        param: str,
        payloads: Iterable[str],
        *,
        method: str = "GET",
        baseline: str = "tsecagent_baseline",
        oracle: str = "diff",
        session: Optional[str] = None,
        delay: float = 0.0,
        max_payloads: int = _MAX_FUZZ_PAYLOADS,
        extra_params: Optional[Dict[str, Any]] = None,
        body_type: str = "params",
    ) -> Dict[str, Any]:
        """对一个参数批量投 payload，用 baseline 对比 + oracle 判定命中的异常。

        oracle:
          - diff   : 状态码变化 / 长度相对差 ≥5% / 文本相似度 <0.95
          - error  : 响应出现 SQL 报错特征
          - time   : 耗时比 baseline 多 ≥2s
          - any    : 三者任一命中
        """
        plist = [str(p) for p in payloads][:max_payloads]
        sends = (lambda v: self.request(method, url, params={**(extra_params or {}), param: v},
                                        session=session, save=False, label=f"fuzz:{param}"))
        if body_type == "data":
            sends = (lambda v: self.request(method, url, data={**(extra_params or {}), param: v},
                                            session=session, save=False, label=f"fuzz:{param}"))

        base = sends(baseline)
        hits: List[Dict[str, Any]] = []
        tested = 0
        for p in plist:
            r = sends(p)
            tested += 1
            d = self.diff(base, r)
            reasons: List[str] = []
            if oracle in ("diff", "any") and d["changed"]:
                reasons.append("diff")
            if oracle in ("error", "any") and _ERROR_PATTERNS.search(str(r.get("text") or "")):
                reasons.append("error")
            if oracle in ("time", "any") and d["time_delta"] >= _TIME_DELTA:
                reasons.append("time")
            if reasons:
                saved = self.request(method, url,
                                     params={**(extra_params or {}), param: p}
                                     if body_type == "params"
                                     else None,
                                     data=None if body_type == "params"
                                     else {**(extra_params or {}), param: p},
                                     session=session, save=True, label=f"fuzz-hit:{param}")
                hits.append({"payload": p, "reasons": reasons, "diff": d,
                             "status": r.get("status"), "len": r.get("len"),
                             "elapsed": r.get("elapsed"),
                             "evidence": saved.get("evidence"),
                             "raw_ref": saved.get("raw_ref")})
            if delay:
                time.sleep(delay)
        return {
            "ok": True, "url": url, "param": param, "oracle": oracle,
            "tested": tested, "hits": hits,
            "baseline": {"status": base.get("status"), "len": base.get("len"),
                         "elapsed": base.get("elapsed"), "evidence": base.get("evidence")},
        }

    # ── 测绘：把"看得见的入口/表单/参数"一次性摊开 ──────────────────
    def surface(self, url: str, depth: int = 1, max_pages: int = 6,
                session: Optional[str] = None,
                headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        """对任意 URL 做一次结构化测绘（首页指纹 / 入口 / 表单 / 参数 / 动作 / 软404）。

        `session` 传命名会话可复用登录 Cookie —— 认证后的后台/会员页面只有这样才能测绘；
        `headers` 可额外带 Referer / X-Requested-With 等。
        """
        import re as _re
        from urllib.parse import parse_qs, urljoin, urlparse

        base = urlparse(url)
        origin = f"{base.scheme}://{base.netloc}"
        r = self.request("GET", url, label="surface", save=False,
                         session=session, headers=headers)
        if not r.get("ok"):
            return {"ok": False, "error": r.get("error", ""), "url": url}
        text = r.get("text") or ""

        def _one(txt: str) -> Dict[str, Any]:
            title = _re.search(r"<title[^>]*>(.*?)</title>", txt, _re.S | _re.I)
            gen = _re.search(r'name=["\']generator["\'][^>]*content=["\']([^"\']+)', txt, _re.I)
            entries, forms, params = [], [], []
            for href in _re.findall(r'(?:href|src)=["\']([^"\'#]+)["\']', txt, _re.I):
                u = urljoin(origin + "/", href)
                pu = urlparse(u)
                if pu.netloc == base.netloc and pu.path:
                    entries.append(pu.path + (("?" + pu.query) if pu.query else ""))
            for attrs, body in _re.findall(r"<form([^>]*)>(.*?)</form>", txt, _re.S | _re.I)[:12]:
                act = _re.search(r'action=["\']([^"\']*)', attrs, _re.I)
                meth = _re.search(r'method=["\']([^"\']*)', attrs, _re.I)
                names = _re.findall(r'<input[^>]+name=["\']([^"\']+)', body, _re.I)
                forms.append({"action": (act.group(1)[:160] if act else ""),
                              "method": (meth.group(1).upper() if meth else "GET"),
                              "params": names[:16]})
                params.extend(names)
            # 入口抽取：**只记事实**——同源、带 query 的链接都记下来（页面自己
            # 暴露的入口就是事实）；是否值得做参数矩阵由 param_hunt 判定，不在
            # 抽取层写死产品语法（m/f、m/c/a、act/op 之类换目标就失效）。
            try:
                from ...param_hunt import _label as _qlabel
            except Exception:  # noqa: BLE001
                _qlabel = lambda _q: str(_q or "")[:80]  # noqa: E731
            actions = []
            _raw = _re.findall(r'(?:href|src|action)\s*=\s*["\']([^"\']+)["\']', txt, _re.I)
            _raw += _re.findall(r'location(?:\.href)?\s*=\s*["\']([^"\']+)["\']', txt, _re.I)
            _raw += _re.findall(r'["\'](/?[A-Za-z0-9_./-]*(?:admin|index)\.php\?[^"\']+)["\']', txt)

            for raw in _raw:
                pu = urlparse(urljoin(origin + "/", raw))
                if pu.netloc != base.netloc:
                    continue
                qs = parse_qs(pu.query)
                if not qs:
                    continue
                actions.append({
                    "url": (pu.path + (("?" + pu.query) if pu.query else ""))[:200],
                    "label": _qlabel(pu.query),
                    "params": sorted(qs.keys())[:12],
                })
            _seen = set()
            _uniq = []
            for a in actions:
                if a["url"] not in _seen:
                    _seen.add(a["url"])
                    _uniq.append(a)
            return {"title": title.group(1).strip()[:80] if title else "",
                    "generator": gen.group(1)[:40] if gen else "",
                    "entries": list(dict.fromkeys(entries))[:40],
                    "actions": _uniq[:40],
                    "forms": forms, "params": list(dict.fromkeys(params))[:30]}

        page = _one(text)
        # depth=1：抓首页同源入口里的前 N 个，补表单/参数
        if int(depth or 0) >= 1:
            for ent in page["entries"][: max(0, int(max_pages or 0))]:
                sub = self.request("GET", urljoin(origin + "/", ent), label="surface_sub",
                                   save=False, session=session, headers=headers)
                if not sub.get("ok"):
                    continue
                sub_page = _one(sub.get("text") or "")
                page["actions"].extend(sub_page["actions"])
                page["forms"].extend(sub_page["forms"])
                page["params"].extend(sub_page["params"])

        # 软 404：两条随机路径互相比（只跟首页比会漏掉"兜底页长度与首页不同"的站点）
        _ts = int(time.time() * 1000) % 999983
        probes = []
        for n in (0, 1):
            q = "/__surface_probe_%d_%d" % (_ts, n)
            pr = self.request("GET", urljoin(origin + "/", q), label="surface_probe",
                              save=False, session=session, headers=headers)
            probes.append(pr)
        # 代理错误页不能当软404基线（2026-12-01：Caido 502 页被当基线，
        # 所有路径"同长"，整片测绘被折叠成噪声）
        _probe_proxy = str(((probes[0].get("proxy") or {}) if isinstance(probes[0].get("proxy"), dict) else {}).get("verdict") or "")
        _probe_blocked = _probe_proxy in ("proxy_error", "proxy_shadow")
        soft, soft_len = False, 0
        if not _probe_blocked and all(pr.get("ok") for pr in probes):
            a, b = probes
            same = (a.get("status") == b.get("status")
                    and abs(int(a.get("len") or 0) - int(b.get("len") or 0)) < 64)
            if same:
                soft, soft_len = True, int(a.get("len") or 0)
            elif a.get("status") == r.get("status") and abs(
                    int(a.get("len") or 0) - int(r.get("len") or 0)) < 64:
                soft, soft_len = True, int(a.get("len") or 0)

        # 模块：既认 ?m=，也认 rewrite 的 /index.php/<module>/ 与 /index.php/<module>.html
        _mods = set(_re.findall(r"[?&]m=([A-Za-z0-9_]+)", text))
        _mods |= set(_re.findall(r"/index\.php/([A-Za-z0-9_]+)(?:[/.\-]|$)", text))
        _mods |= set(_re.findall(r"/index\.php/([A-Za-z0-9_]+)(?:[/.\-]|$)", " ".join(page["entries"])))
        _mods = {m for m in _mods if m not in ("index.php", "index")}
        modules = sorted(_mods)

        # 可达性验证：模块名不等于能调度 —— 实测哪种语法族真返回内容
        verified: list = []
        _ver_tried = 0
        _baseline = (int(probes[0].get("status") or 0), int(soft_len or 0)) if soft else None
        _auth = {"user", "member", "admin", "login", "account", "ucenter"}
        _cand = sorted(list(modules), key=lambda m: 0 if m in _auth else 1)[:12]
        _cand = _cand or ["search", "user", "article", "product", "forum",
                          "message", "page", "book", "company", "index"]
        for _m in _cand:
            if _ver_tried >= 24:
                break
            _acts = ("login", "index") if _m in _auth else ("index",)
            for _f in _acts:
                if _ver_tried >= 24:
                    break
                _q = f"/index.php?m={_m}&f={_f}"
                _vr = self.request("GET", urljoin(origin + "/", _q), label="surface_verify",
                                   save=False, session=session, headers=headers)
                _ver_tried += 1
                if not _vr.get("ok"):
                    continue
                _st, _ln = int(_vr.get("status") or 0), int(_vr.get("len") or 0)
                _vp = _one(_vr.get("text") or "")
                if _baseline and _st == _baseline[0] and abs(_ln - _baseline[1]) < 64:
                    continue  # 与软 404 同形 → 这种写法不调度
                if _st >= 400:
                    continue  # 404/403 也不算可达
                verified.append({"url": _q, "status": _st, "len": _ln,
                                 "title": _vp["title"][:40], "params": _vp["params"][:10]})
                page["params"].extend(_vp["params"])
                page["forms"].extend(_vp["forms"])
                break

        page.update({
            "ok": True, "url": url, "status": r.get("status"), "len": r.get("len"),
            "server": str((r.get("headers") or {}).get("server", ""))[:60],
            "powered_by": str((r.get("headers") or {}).get("x-powered-by", ""))[:60],
            "cookies": list(((r.get("cookies") or {}) if isinstance(r.get("cookies"), dict) else {}).keys())[:8],
            "modules": modules[:16],
            "verified_entries": verified[:10],
            "grammar": ("query(?m=&f=)" if verified else "unknown"),
            "soft_404": soft,
            "soft_404_note": (
                "代理错误页：两条随机路径都拿到代理/网关生成的页面，软404 基线不可用"
                "（请求没有真正到达目标，先确认可达性再判存在性）"
                if _probe_blocked else
                (f"任意路径都回同一兜底页（status={probes[0].get('status')} len={soft_len}），200 不等于存在"
                 if soft else "200 可作存在性参考")
            ),
            "proxy_probe": _probe_proxy or "real",
            "params": list(dict.fromkeys(page["params"]))[:30],
            "actions": page["actions"][:40],
            "forms": page["forms"][:12],
            "evidence": r.get("evidence"), "raw_ref": r.get("raw_ref"),
        })
        page["summary"] = " | ".join(x for x in [
            f"title={page['title']}",
            f"server={page['server']}",
            f"gen={page['generator']}",
            f"entries={len(page['entries'])}",
            f"actions={len(page.get('actions') or [])}",
            f"forms={len(page['forms'])}",
            f"modules={','.join(page['modules'][:8])}",
            f"verified={len(verified)}",
            f"soft404={'yes' if soft else 'no'}",
        ] if x)
        return page

    # ── 过滤器指纹：把"被拦 vs 放行"做成矩阵 ─────────────────────────
    _FILTER_HINTS = (
        "bad request", "blocked", "waf", "forbidden", "not acceptable",
        "security", "illegal", "invalid request", "拦截", "非法", "安全验证",
    )

    def filter_profile(self, url: str, param: str, method: str = "GET",
                       body_type: str = "params", payloads: Optional[List[str]] = None,
                       session: Optional[str] = None, delay: float = 0.2) -> Dict[str, Any]:
        """同一参数灌多组"语法族"，输出 被拦/放行/变化 矩阵。"""
        if not param:
            return {"ok": False, "error": "参数错误：filter_profile 需要 param"}
        plist = list(payloads or [
            "test", "'", '"', "1 and 1=1", "1 and 1=2", "1' and '1'='1",
            "1'/**/and/**/1=1-- -", "1 union select 1", "{{7*7}}",
            "1;--", "' or 1=1-- -", "1 AND SLEEP(2)-- -", "<script>x</script>",
        ])[:20]
        rows = []
        base = None
        for i, pl in enumerate(plist):
            args: Dict[str, Any] = {"label": "filter_profile", "session": session, "save": False}
            if str(method).upper() == "GET" or body_type == "params":
                args["params"] = {param: pl}
            else:
                # 注意：method 已作为位置参数传给 request()，这里再放一份会报
                # "got multiple values for argument 'method'"（2026-11-27 实测）
                args["data"] = {param: pl}
            r = self.request(str(method).upper(), url, **args)
            if not r.get("ok"):
                rows.append({"payload": pl, "verdict": "error", "error": str(r.get("error", ""))[:80]})
                continue
            if i == 0:
                base = {"status": r.get("status"), "len": int(r.get("len") or 0),
                        "text": str(r.get("text") or ""), "elapsed": r.get("elapsed")}
                rows.append({"payload": pl, "status": r.get("status"), "len": r.get("len"),
                             "verdict": "baseline", "evidence": r.get("evidence")})
                continue
            low = str(r.get("text") or "")[:600].lower()
            blocked = any(h in low for h in self._FILTER_HINTS) or int(r.get("status") or 0) in (400, 403, 406, 419, 429, 501, 502, 503)
            d = HttpClient.diff(base or {}, r)
            if blocked:
                verdict = "blocked"
            elif d.get("changed"):
                verdict = "changed"
            else:
                verdict = "allowed"
            rows.append({"payload": pl, "status": r.get("status"), "len": r.get("len"),
                         "elapsed": r.get("elapsed"), "verdict": verdict,
                         "len_ratio": d.get("len_ratio"), "evidence": r.get("evidence")})
            if delay:
                time.sleep(float(delay))
        blocked_n = sum(1 for x in rows if x.get("verdict") == "blocked")
        changed_n = sum(1 for x in rows if x.get("verdict") == "changed")
        hint = ""
        if blocked_n == 0 and changed_n == 0:
            hint = (f"参数 `{param}` 疑似未被服务端使用（13 组语法族响应与基线完全一致）。"
                    "先用 http_surface 从表单/链接里取真实参数名，再重跑本工具。")
        return {"ok": True, "url": url, "param": param, "method": str(method).upper(),
                "baseline": base, "rows": rows, "param_effective": bool(blocked_n or changed_n),
                "hint": hint,
                "summary": f"{len(rows)} payloads: {blocked_n} blocked, "
                           f"{sum(1 for x in rows if x.get('verdict') == 'allowed')} allowed, "
                           f"{changed_n} changed"}

    def set_cookies(self, session: str, cookies: Dict[str, str],
                    url: str = "") -> Dict[str, Any]:
        """把用户给出的会话 Cookie 注入某个 session，后续同 session 请求自动带上。

        2026-12-02 实测：用户回答里本来就给了 ``adminsid=...``，但回答只进了 goal 文本，
        session 里一个 Cookie 都没有，模型只能重新登录；有值却用不上等于没给。
        """
        name = str(session or "auth").strip() or "auth"
        try:
            cli = self._build_client(name)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "session": name, "error": str(e)[:200], "set": 0}
        host = ""
        if url:
            try:
                from urllib.parse import urlsplit

                host = urlsplit(str(url)).hostname or ""
            except Exception:  # noqa: BLE001
                host = ""
        n = 0
        for k, v in (cookies or {}).items():
            key, val = str(k).strip(), str(v).strip()
            if not key or not val:
                continue
            try:
                if host:
                    cli.cookies.set(key, val, domain=host, path="/")
                else:
                    cli.cookies.set(key, val)
                n += 1
            except Exception:  # noqa: BLE001
                try:
                    cli.cookies.set(key, val)
                    n += 1
                except Exception:  # noqa: BLE001
                    continue
        return {"ok": bool(n), "session": name, "set": n, "host": host}

    def history(self, limit: int = 20) -> Dict[str, Any]:
        with self._lock:
            items = self._history[-int(limit or 20):]
        return {"ok": True, "count": len(items), "items": items}

    def close(self) -> None:
        for cli in list(self._sessions.values()) + ([self._client] if self._client else []):
            try:
                cli.close()
            except Exception:
                pass
        self._sessions.clear()
        self._client = None


# ---------------------------------------------------------------------------
# 给沙箱用的"模块级"包装：让 `http.get(...)` 与 `from tsec_http import get` 都能用
# ---------------------------------------------------------------------------
class HttpClientModule:
    """把 HttpClient 包成模块风格对象，注入 execute_python 的全局 `http`。"""

    def __init__(self, client: HttpClient, on_call=None):
        self._client = client
        self._on_call = on_call
        for m in _METHODS:
            setattr(self, m, getattr(client, m))
        self.request = client.request
        self.session = client.session
        self.cookies = client.cookies
        self.diff = client.diff
        self.fuzz = client.fuzz
        self.surface = client.surface
        self.filter_profile = client.filter_profile
        self.history = client.history
        self.close = client.close

    def __getattr__(self, name):
        return getattr(self._client, name)
