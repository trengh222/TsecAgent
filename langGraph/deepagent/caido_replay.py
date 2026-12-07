"""用 Caido 观测到的原始报文做重放，而不是重新拼请求。

为什么要它
----------
2026-12-01 的实战里出现过同一件事的三种失败形态：

* 参数值需要 safe64/urlencode 等变形时，模型自己拼 URL 经常拼错（`theme=L2ZsYWc=` 多一个
  `=` 就退回提示页）；
* 登录/利用请求里的 Cookie、Referer、CSRF 字段要原样带上，重新拼容易漏；
* 代理（Caido）自己回的错误页被当成目标响应，进而被判成"软404/登录成功"。

Caido 里已经存着**目标的真实请求原文**（`caido_history.CaidoHistory.get(id)["request"]`）。
本模块做三件事：

1. ``raw_from_history(url)``：按 host+path 取最近一条真实请求原文；
2. ``rewrite(raw, rules)``：在原文上做字面替换（账户/口令/参数值），**不碰编码**；
3. ``send_raw(raw)``：把改好的原文按原样经 Caido 代理（或直连）重发，解析出状态码/头/正文。

对爆破而言：把请求原文里的口令字面量逐组替换后重放，等价于浏览器提交同一张表单；
对参数编码而言：只替换"值"的字面量，其余字节原样保留，编码问题被消掉一半。
"""
from __future__ import annotations

import gzip
import http.client
import re
import socket
import ssl
import time
import zlib
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote, quote_plus, urlsplit

import structlog

logger = structlog.get_logger(__name__)

_HOP_HEADERS = {
    "content-length", "connection", "proxy-connection", "keep-alive", "transfer-encoding",
    "te", "trailer", "upgrade", "host", "proxy-authorization", "accept-encoding",
}
_DEFAULT_PROXY_ENV = "HTTP_PROXY_URL"
_MAX_TEXT = 6000

__all__ = [
    "parse_raw", "rewrite", "raw_from_history", "send_raw", "replay",
    "credential_fields", "spray_creds", "proxy_address", "available",
]


# ── 报文解析 ──────────────────────────────────────────────────────────────────

def parse_raw(raw: str) -> Dict[str, Any]:
    """把原始请求文本拆成结构；解析失败抛 ValueError。"""
    text = str(raw or "").replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    lines = [ln for ln in head.split("\n") if ln.strip()]
    if not lines:
        raise ValueError("空报文")
    parts = lines[0].split(" ")
    if len(parts) < 3:
        raise ValueError(f"请求行不合法: {lines[0][:80]}")
    method, target, version = parts[0].upper(), parts[1], parts[2]
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers.append((name.strip(), value.strip()))
    return {
        "method": method, "target": target, "version": version,
        "headers": headers, "body": body, "raw": raw,
    }


def rewrite(raw: str, rules: Sequence[Tuple[str, str]]) -> str:
    """按 (find, replace) 顺序做**字面**替换；空 find 跳过。"""
    out = str(raw or "")
    for find, repl in rules or []:
        if not find:
            continue
        out = out.replace(str(find), str(repl))
    return out


def _header(headers: Iterable[Tuple[str, str]], name: str) -> str:
    low = name.lower()
    for key, value in headers:
        if key.lower() == low:
            return value
    return ""


def _set_cookie_pairs(headers: Dict[str, str]) -> Dict[str, str]:
    """从响应头里取 Cookie 名值对（供重放命中后注入会话）。

    2026-12-04 实测：重放路径走裸 socket、不经过 HttpClient，命中的 Set-Cookie
    不会落进会话 → 模型拿到 ``hit.session`` 去确证时是空 Cookie，后台一律回登录页。
    """
    raw = str((headers or {}).get("set-cookie") or "")
    out: Dict[str, str] = {}
    if not raw:
        return out
    for part in raw.split(","):
        seg = part.strip().split(";", 1)[0]
        if "=" not in seg:
            continue
        name, _, value = seg.partition("=")
        name, value = name.strip(), value.strip()
        if name and value:
            out[name] = value
    return out


# ── 从 Caido 历史取原文 ──────────────────────────────────────────────────────

def _score_row(row: Dict[str, Any], netloc: str, path: str) -> int:
    """同一 host:port 且路径完全一致 > 同 host:port 路径前缀 > 仅同 host。"""
    try:
        ru = urlsplit(str(row.get("url") or ""))
    except Exception:  # noqa: BLE001
        return 0
    score = 0
    if netloc and ru.netloc.lower() == netloc.lower():
        score += 4
    if ru.path == path:
        score += 3
    elif path and ru.path.startswith(path.rstrip("/")):
        score += 1
    return score


def raw_from_history(url: str, method: str = "", since_minutes: int = 0,
                     want_body: bool = True) -> Optional[Dict[str, Any]]:
    """取该 host:port+path 最近一条真实请求原文（含 id/status/raw）。

    ``since_minutes`` 默认 0 = 不限时间窗：Caido 里可用的登录原文往往来自上一次会话
    （2026-12-01 实测里 11:22 的 POST /index.php?m=user&f=login 已超出 4 小时窗）。
    """
    try:
        from .mcp.executors.caido_history import CaidoHistory
    except Exception:  # noqa: BLE001
        return None
    try:
        pu = urlsplit(str(url or ""))
        if not pu.hostname:
            return None
        host = pu.hostname
        netloc = pu.netloc
        path = pu.path or "/"
        rows = CaidoHistory().recent(limit=60, host=host,
                                     method=(method or "").upper(),
                                     path_contains=path,
                                     since_minutes=int(since_minutes or 0)) or []
        if not rows and since_minutes:
            rows = CaidoHistory().recent(limit=60, host=host,
                                         method=(method or "").upper(),
                                         path_contains=path, since_minutes=0) or []
    except Exception as exc:  # noqa: BLE001
        logger.debug("caido_raw_lookup_failed", error=str(exc)[:120])
        return None
    scored = []
    for row in rows:
        if not want_body and int(row.get("length") or 0) > 0:
            continue
        sc = _score_row(row, netloc, path)
        if sc > 0:
            scored.append((sc, row))
    if not scored:
        return None
    # 分高优先；同分取最近（recent 已按时间倒序，这里用稳定排序保持）
    scored.sort(key=lambda pair: -pair[0])
    best = scored[0][1]
    try:
        got = CaidoHistory().get(int(best.get("id"))) or {}
    except Exception as exc:  # noqa: BLE001
        logger.debug("caido_raw_get_failed", error=str(exc)[:120])
        return None
    raw = str(got.get("request") or "")
    if not raw.strip():
        return None
    return {"id": best.get("id"), "url": best.get("url"), "status": best.get("status"),
            "raw": raw, "response": str(got.get("response") or "")}


# ── 发送 ─────────────────────────────────────────────────────────────────────

def proxy_address(proxy: str = "") -> Tuple[str, int]:
    """代理地址（默认取 HTTP_PROXY_URL/PROXY_CAIDO_URL，再退到 mcp.config），返回 (host, port)。

    空串表示直连。``mcp.config`` 会在导入时加载 `deepagent/.env`，所以在脚本/工具里
    也能拿到与 agent 实际出站一致的代理地址（2026-12-01：脚本里曾因没加载 .env 误判直连）。
    """
    import os
    raw = (proxy or os.getenv(_DEFAULT_PROXY_ENV) or os.getenv("PROXY_CAIDO_URL") or "").strip()
    if not raw:
        try:
            from .mcp import config as _cfg
            raw = str((_cfg.load_config() or {}).get("http", {}).get("proxy") or "").strip()
        except Exception:  # noqa: BLE001
            raw = ""
    if not raw:
        return "", 0
    pu = urlsplit(raw if "://" in raw else "http://" + raw)
    return (pu.hostname or "", int(pu.port or 8080))


def available(proxy: str = "") -> bool:
    """代理端口是否可连（不可连时别走重放，避免卡住）。"""
    host, port = proxy_address(proxy)
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except Exception:  # noqa: BLE001
        return False


def _build_head(parsed: Dict[str, Any], absolute: bool, hostport: str) -> bytes:
    method, target = parsed["method"], parsed["target"]
    if absolute and target.startswith("/"):
        scheme = parsed.get("scheme") or "http"
        target = f"{scheme}://{hostport}{target}"
    lines = [f"{method} {target} {parsed.get('version') or 'HTTP/1.1'}"]
    have_host = False
    body = parsed.get("body") or ""
    for key, value in parsed.get("headers") or []:
        low = key.lower()
        if low in _HOP_HEADERS:
            continue
        if low == "host":
            have_host = True
            lines.append(f"Host: {hostport}")
            continue
        lines.append(f"{key}: {value}")
    if not have_host:
        lines.append(f"Host: {hostport}")
    lines.append("Accept-Encoding: identity")
    if body:
        lines.append(f"Content-Length: {len(body.encode('utf-8', 'surrogateescape'))}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "surrogateescape")


def _read_response(sock: socket.socket, timeout: float) -> Dict[str, Any]:
    sock.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 2_000_000:
            break
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    status_line = lines[0] if lines else ""
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", status_line or "")
    status = int(m.group(1)) if m else 0
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    body = rest
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _dechunk(body, sock, timeout)
    else:
        try:
            need = int(headers.get("content-length") or -1)
        except ValueError:
            need = -1
        while need >= 0 and len(body) < need:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        if need >= 0:
            body = body[:need]
        elif len(body) < 1024:
            sock.settimeout(min(timeout, 3))
            try:
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    body += chunk
            except socket.timeout:
                pass
    enc = headers.get("content-encoding", "").lower()
    if "gzip" in enc:
        try:
            body = gzip.decompress(body)
        except Exception:  # noqa: BLE001
            pass
    elif "deflate" in enc:
        try:
            body = zlib.decompress(body, -zlib.MAX_WBITS)
        except Exception:  # noqa: BLE001
            pass
    return {"status": status, "headers": headers, "body": body, "status_line": status_line}


def _dechunk(data: bytes, sock: socket.socket, timeout: float) -> bytes:
    out = b""
    buf = data
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                return out
            buf += chunk
        line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return out + buf
        if size == 0:
            return out
        while len(buf) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                return out + buf
            buf += chunk
        out += buf[:size]
        buf = buf[size + 2:]


def send_raw(raw: str, *, proxy: str = "", timeout: float = 25.0,
             direct: bool = False) -> Dict[str, Any]:
    """把原始报文按原样发出（默认经代理；``direct=True`` 或代理不可用则直连）。"""
    started = time.time()
    parsed = parse_raw(raw)
    target = parsed["target"]
    # 兼容 absolute-form（代理抓到的报文常是 http://host/path）
    if target.startswith("http://") or target.startswith("https://"):
        pu = urlsplit(target)
        scheme = pu.scheme
        hostport = pu.netloc
        parsed["target"] = (pu.path or "/") + (("?" + pu.query) if pu.query else "")
    else:
        hostport = _header(parsed["headers"], "host")
        scheme = "https" if hostport.endswith(":443") else "http"
    if not hostport:
        return {"ok": False, "error": "报文里没有 Host 头", "status": 0}
    host, _, port_s = hostport.partition(":")
    port = int(port_s or (443 if scheme == "https" else 80))
    parsed["scheme"] = scheme

    phost, pport = (("", 0) if direct else proxy_address(proxy))
    use_proxy = bool(phost) and available(proxy)
    sock: Optional[socket.socket] = None
    try:
        if use_proxy:
            sock = socket.create_connection((phost, pport), timeout=timeout)
            if scheme == "https":
                req = (f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").encode()
                sock.sendall(req)
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    head += chunk
                if b" 200 " not in head.split(b"\r\n")[0]:
                    return {"ok": False, "status": 0, "error": f"代理 CONNECT 失败: {head[:80]!r}"}
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
        else:
            sock = socket.create_connection((host, port), timeout=timeout)
            if scheme == "https":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
        body = parsed.get("body") or ""
        payload = _build_head(parsed, absolute=use_proxy and scheme == "http", hostport=hostport)
        sock.sendall(payload + body.encode("utf-8", "surrogateescape"))
        got = _read_response(sock, timeout)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": 0, "error": f"{type(exc).__name__}: {str(exc)[:160]}",
                "elapsed": round(time.time() - started, 2)}
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:  # noqa: BLE001
            pass

    text = got["body"].decode("utf-8", "replace")
    return {
        "ok": got["status"] > 0,
        "status": got["status"],
        "len": len(got["body"]),
        "headers": got["headers"],
        "text": text[:_MAX_TEXT],
        "text_truncated": len(text) > _MAX_TEXT,
        "elapsed": round(time.time() - started, 2),
        "via": "caido" if use_proxy else "direct",
    }


# ── 便捷封装 ─────────────────────────────────────────────────────────────────

def replay(url: str, *, replace: Optional[Sequence[Tuple[str, str]]] = None,
           raw: str = "", method: str = "", proxy: str = "", timeout: float = 25.0,
           direct: bool = False) -> Dict[str, Any]:
    """取历史原文（或给定原文）→ 字面替换 → 重放。"""
    source = raw
    origin = {}
    if not source:
        got = raw_from_history(url, method=method)
        if not got:
            return {"ok": False, "error": f"Caido 里没有 {url} 的历史请求原文，无法重放",
                    "need_raw": True}
        source = got["raw"]
        origin = {"history_id": got.get("id"), "history_status": got.get("status")}
    sent = rewrite(source, list(replace or [])) if replace else source
    out = send_raw(sent, proxy=proxy, timeout=timeout, direct=direct)
    out["origin"] = origin
    out["changed"] = bool(sent != source)
    return out


def credential_fields(raw: str) -> Dict[str, str]:
    """从表单体里猜账号/口令字段名（返回空串表示没猜出来）。"""
    parsed = parse_raw(raw)
    body = parsed.get("body") or ""
    if not body or "=" not in body:
        return {"account": "", "password": "", "body": body}
    pairs: List[Tuple[str, str]] = []
    for chunk in re.split(r"[&\n]", body):
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            pairs.append((k.strip(), v.strip()))
    password = next((k for k, _ in pairs if re.search(r"(pass|pwd|secret)", k, re.I)), "")
    account = next((k for k, _ in pairs if k != password), "")
    values = {k: v for k, v in pairs}
    return {"account": account, "password": password,
            "account_value": values.get(account, ""), "password_value": values.get(password, ""),
            "body": body}


def spray_creds(url: str, creds: Sequence[Tuple[str, str]], *, raw: str = "",
                proxy: str = "", delay: float = 0.0, max_attempts: int = 50,
                timeout: float = 20.0, direct: bool = False,
                success_re: str = "") -> Dict[str, Any]:
    """用请求原文逐组替换账号/口令后重放（等价于反复提交同一张登录表单）。

    返回结构与 ``cred_spray.spray`` 对齐：found/stop/attempts/hit/tried/probe。
    """
    out: Dict[str, Any] = {"ok": True, "url": url, "found": False, "stop": "",
                           "attempts": 0, "hit": {}, "tried": [], "probe": ""}
    source = raw
    if not source:
        got = raw_from_history(url, method="POST")
        if not got:
            out.update({"ok": False, "error": "Caido 里没有该登录请求的原文，无法重放爆破"})
            return out
        source = got["raw"]
    try:
        fields = credential_fields(source)
    except Exception as exc:  # noqa: BLE001
        out.update({"ok": False, "error": f"报文解析失败: {exc}"})
        return out
    account, password = fields.get("account") or "", fields.get("password") or ""
    if not account or not password:
        out.update({"ok": False, "error": "请求体里找不到账号/口令字段，改用普通表单提交"})
        return out
    base_acc, base_pwd = fields.get("account_value") or "", fields.get("password_value") or ""
    stop = ""
    err_streak = 0
    for idx, (user, pwd) in enumerate(list(creds)[: int(max_attempts or 50)], start=1):
        rules = []
        if base_acc:
            rules.append((f"{account}={base_acc}", f"{account}={quote_plus(str(user))}"))
        else:
            rules.append((f"{account}=", f"{account}={quote_plus(str(user))}"))
        rules.append((f"{password}={base_pwd}" if base_pwd else f"{password}=",
                      f"{password}={quote_plus(str(pwd))}"))
        sent = rewrite(source, rules)
        res = send_raw(sent, proxy=proxy, timeout=timeout, direct=direct)
        out["attempts"] = idx
        rec = {"user": user, "status": res.get("status"), "len": res.get("len", 0)}
        out["tried"].append(rec)
        body = str(res.get("text") or "")
        _st = int(res.get("status") or 0)
        # 目标/代理不可达时别把字典打空：连续 3 次 0/502/503/504 直接停（2026-12-01）
        if _st in (0, 502, 503, 504):
            err_streak += 1
            if err_streak >= 3:
                stop = "unreachable"
                break
            continue
        err_streak = 0
        hit = False
        if _st in (301, 302, 303):
            loc = str((res.get("headers") or {}).get("location") or "")
            hit = bool(loc) and not re.search(r"(login|signin|error)", loc, re.I)
        elif _st == 200 and success_re:
            hit = bool(re.search(success_re, body, re.I))
        if hit:
            _ck = _set_cookie_pairs(res.get("headers") or {})
            out.update({"found": True, "stop": "found", "hit": {
                "user": user, "pass": pwd, "status": _st,
                "loc": str((res.get("headers") or {}).get("location") or ""),
                "cookies": _ck,
                "via": "caido_replay", "raw_source": "history"}})
            out["probe"] = f"重放命中：{user} / {pwd}（第 {idx} 次，status={_st}）"
            return out
        if re.search(r"(锁定|验证码|captcha|too many|rate limit)", body, re.I):
            stop = "locked"
            break
        if delay:
            time.sleep(delay)
    out["stop"] = stop
    if stop == "unreachable":
        out["probe"] = (f"重放爆破未完成：连续 {out['attempts']} 次没有拿到目标响应"
                        "（代理/目标不可达），不能据此判为“口令不存在”")
        return out
    out["probe"] = (f"重放爆破：{out['attempts']} 组均未命中"
                    + ("，遇到锁定/验证码已停止" if stop else "（原文重放，未重新拼编码）"))
    return out
