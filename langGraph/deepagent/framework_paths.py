"""框架特征识别 + 专属目录探测（服务端确定性能力）。

为什么单独成模块：项目里"指纹"采集了（title/server/tech/cookie）却没有任何
"指纹 → 该打哪些路径"的映射，于是 Planner 只能拿通用字典盲扫——扫 260 条
里 259 条是 404，真正的框架入口（`/actuator/env`、`/wp-login.php`、
`/manager/html`）却常常不在字典里。这里把「识别 → 选路径 → 发请求 → 判存在」
做成确定性能力，Planner 只负责解读结果：

1. `match_products()`：按标题/正文/响应头/Cookie/Server/已知路径打分，
   只认知名框架（清单见 `knowledge/reference/framework-paths.yaml`）。
2. `probe()`：对这些产品专属目录逐条 GET，与软 404 基线对比给出
   `exists | forbidden | missing | error`，并带上"这是什么"的说明。
3. `detect_and_probe()`：识别 + 探测一步到位（预扫与工具都走它）。

边界：只做 GET；清单里不含安装/卸载/删除类路径；默认 0.05s 间隔；
不把"命中"直接当漏洞，只作为事实交给 Planner 判断。
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

try:  # 项目已依赖 pyyaml；缺了也不能让工具崩
    import yaml
except Exception:  # noqa: BLE001
    yaml = None

_FW_DB = Path(__file__).resolve().parent / "knowledge" / "reference" / "framework-paths.yaml"
_cache: Dict[str, Any] = {}

# 打分：标题最可信（通常由框架模板渲染），其次是响应头/Cookie/Server，路径只作佐证
_W_TITLE = 3
_W_BODY = 2
_W_HEADER = 3   # 特征响应头（X-Application-Context / X-Jenkins）几乎不会误报
_W_COOKIE = 3   # 特征 Cookie（laravel_session / rememberMe / _gitlab_session）同样几乎不误报
_W_SERVER = 2
_W_PATH = 1
_MIN_SCORE = 3          # 至少一个强信号（或三条路径佐证）
_MAX_PRODUCTS = 3       # 一次最多报几个框架（避免"什么都像"）
_MAX_PATHS = 40         # 深扫上限

# 探测结果分级（沿用 surface_facts 的 existence 词表）
_EXISTS = "real"
_FORBIDDEN = "forbidden"

# 不该主动打的路径（有副作用），清单里出现也跳过
_DENY_PATH_RE = re.compile(r"(install|uninstall|delete|remove|logout|signout|reset|setup\.php|upgrade)", re.I)


def _norm(v: Any) -> str:
    return str(v or "").strip().lower()


def _load_catalog() -> List[Dict[str, Any]]:
    """读清单并规范化成 [{id, name, match, paths}]（结果缓存）。"""
    if "catalog" in _cache:
        return _cache["catalog"]
    out: List[Dict[str, Any]] = []
    try:
        if yaml is not None and _FW_DB.exists():
            db = yaml.safe_load(_FW_DB.read_text(encoding="utf-8")) or {}
            for item in (db.get("products") or []):
                if not isinstance(item, dict):
                    continue
                pid = str(item.get("id") or "").strip()
                if not pid:
                    continue
                match = item.get("match") if isinstance(item.get("match"), dict) else {}
                paths: List[Dict[str, str]] = []
                for p in (item.get("paths") or []):
                    if isinstance(p, dict):
                        path = str(p.get("path") or "").strip()
                        note = str(p.get("note") or "").strip()
                    else:
                        path, note = str(p or "").strip(), ""
                    if path:
                        paths.append({"path": path, "note": note})
                if not paths:
                    continue
                out.append({
                    "id": pid,
                    "name": str(item.get("name") or pid),
                    "match": {str(k): v for k, v in match.items()},
                    "paths": paths,
                })
    except Exception as e:  # noqa: BLE001
        out = [{"_error": str(e)[:200]}]
    _cache["catalog"] = [p for p in out if "id" in p]
    return _cache["catalog"]


def load_catalog() -> List[Dict[str, Any]]:
    """返回清单（深拷贝，调用方可随意改）。"""
    return [
        {"id": p["id"], "name": p["name"], "match": dict(p["match"]),
         "paths": [dict(x) for x in p["paths"]]}
        for p in _load_catalog()
    ]


def product_by_id(pid: str) -> Optional[Dict[str, Any]]:
    want = _norm(pid)
    for p in load_catalog():
        if _norm(p["id"]) == want or _norm(p["name"]) == want:
            return p
    return None


def _any_in(text: str, needles: Iterable[Any]) -> str:
    low = _norm(text)
    if not low:
        return ""
    for n in needles or []:
        s = _norm(n)
        if not s:
            continue
        if s == "*":                      # 只判"头存在"
            return "*"
        if s in low:
            return str(n)
    return ""


def _paths_of(surface: Optional[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    if not isinstance(surface, dict):
        return out
    for r in (surface.get("routes") or []):
        if isinstance(r, dict) and r.get("url"):
            out.append(str(r.get("url")))
    for u in (surface.get("seen_urls") or []):
        out.append(str(u))
    return out


def _cookie_names(cookies: Any) -> List[str]:
    """从 Cookie 串/字典里取 cookie 名（小写），用于按"名前缀"匹配而不是全文子串。

    为什么不用子串：`SESS` 会命中 `laravel_session`、`sessionid` 这类别的框架的
    Cookie；按名字前缀比才符合"sess 开头 = Drupal/PHP 会话"这种真实规律。
    """
    names: List[str] = []
    if isinstance(cookies, dict):
        for k in cookies:
            s = _norm(k)
            if s:
                names.append(s)
        return names
    for part in str(cookies or "").split(";"):
        s = _norm(part.split("=")[0])
        if s:
            names.append(s)
    return names


def _cookie_hit(names: Sequence[str], needles: Any) -> str:
    """cookie_any 里任意一个前缀命中某个 cookie 名即算命中。"""
    for n in (needles or []):
        s = _norm(n)
        if not s:
            continue
        for name in names:
            if name.startswith(s) or (s.startswith(name) and len(name) >= 6):
                return str(n)
    return ""


def match_products(
    *,
    text: str = "",
    headers: Optional[Dict[str, Any]] = None,
    cookies: Any = "",
    server: str = "",
    paths: Optional[Sequence[str]] = None,
    catalog: Optional[List[Dict[str, Any]]] = None,
    max_hits: int = _MAX_PRODUCTS,
) -> List[Dict[str, Any]]:
    """按证据给清单里的产品打分，返回分数最高的若干个。

    text：页面正文（或 title+正文）；headers：响应头 dict；cookies：Cookie 串
    或 cookie dict；server：Server 头；paths：已见到的 URL 列表（路径佐证）。
    """
    catalog = catalog if catalog is not None else _load_catalog()
    low_text = _norm(text)
    hdrs = {_norm(k): str(v or "") for k, v in (headers or {}).items()}
    cookie_names = _cookie_names(cookies)
    srv = _norm(server or hdrs.get("server", ""))
    path_txt = _norm(" ".join(paths or []))

    hits: List[Dict[str, Any]] = []
    for prod in catalog:
        match = prod.get("match") or {}
        score = 0
        signals: List[str] = []
        t = _any_in(low_text, match.get("title_any"))
        if t:
            score += _W_TITLE
            signals.append(f"title:{t}")
        b = _any_in(low_text, match.get("body_any"))
        if b:
            score += _W_BODY
            signals.append(f"body:{b}")
        for hk, hv in (match.get("header_any") or {}).items():
            got = _any_in(hdrs.get(_norm(hk), ""), hv if isinstance(hv, list) else [hv])
            if got:
                score += _W_HEADER
                signals.append(f"header:{hk}")
                break
        c = _cookie_hit(cookie_names, match.get("cookie_any"))
        if c:
            score += _W_COOKIE
            signals.append(f"cookie:{c}")
        if srv and _any_in(srv, match.get("server_any")):
            score += _W_SERVER
            signals.append("server")
        p = _any_in(path_txt, match.get("path_any"))
        if p:
            score += _W_PATH
            signals.append(f"path:{p}")
        if score >= _MIN_SCORE:
            hits.append({"id": prod["id"], "name": prod["name"], "score": score,
                         "signals": signals, "paths": prod["paths"]})
    hits.sort(key=lambda x: (-x["score"], x["id"]))
    return hits[: max(1, int(max_hits or 1))]


def _soft404_baseline(surface: Optional[Dict[str, Any]]) -> int:
    try:
        s = (surface or {}).get("soft404") or {}
        return int(s.get("baseline") or 0) if s.get("known") else 0
    except Exception:  # noqa: BLE001
        return 0


def _like_soft404(status: int, length: int, baseline: int) -> bool:
    """200 或 404 但长度与软 404 基线几乎一致 → 视为不存在（防误报）。"""
    if not baseline or not length:
        return False
    return abs(int(length) - int(baseline)) <= max(8, int(baseline * 0.05))


def _classify(status: int, length: int, baseline: int, body: str) -> str:
    if status <= 0:
        return "error"
    if status in (401, 403):
        return _FORBIDDEN
    if status == 404:
        return "missing" if (not baseline or _like_soft404(status, length, baseline)) else _EXISTS
    if status in (200, 301, 302, 303, 307, 308):
        if _like_soft404(status, length, baseline):
            return "missing"
        if status == 200 and body and _looks_login_page(body) and length < 600:
            return _EXISTS   # 小体积登录页也算存在（后台/管理面）
        return _EXISTS
    if status == 500:
        return _EXISTS       # 500 往往说明路径命中但参数不对
    return "other"


def _looks_login_page(text: str) -> bool:
    low = _norm(text)
    return any(k in low for k in ("password", "密码", "登录", "login", "signin", "username", "用户名"))


def _abs_url(base_url: str, path: str) -> str:
    base = str(base_url or "").rstrip("/")
    p = str(path or "")
    if p.lower().startswith(("http://", "https://")):
        return p
    if not p.startswith("/"):
        p = "/" + p
    return base + p


def probe(
    client: Any,
    base_url: str,
    product: Any,
    *,
    seen_paths: Optional[Iterable[str]] = None,
    max_paths: int = _MAX_PATHS,
    delay: float = 0.05,
    session: str = "fw",
    soft404_baseline: int = 0,
    follow: bool = False,
    sleep=time.sleep,
) -> Dict[str, Any]:
    """对某产品的专属目录逐条 GET，返回命中/禁止/不存在三类结果。

    product 可传产品 dict（`load_catalog()` 的元素）或产品 id 字符串。
    """
    prod = product if isinstance(product, dict) else (product_by_id(str(product)) or {})
    pid = str(prod.get("id") or "")
    name = str(prod.get("name") or pid)
    result: Dict[str, Any] = {
        "ok": bool(base_url and pid), "product": pid, "name": name,
        "base_url": str(base_url or ""), "tried": [], "hits": [], "misses": [],
        "forbidden": [], "probe": "", "stats": {},
    }
    if not base_url:
        result["probe"] = "未提供 base_url"
        return result
    if not pid:
        result["probe"] = "清单里没有这个产品"
        return result

    seen = set()
    for u in (seen_paths or []):
        s = str(u or "")
        if not s:
            continue
        try:
            from urllib.parse import urlparse
            seen.add(urlparse(s).path.rstrip("/").lower() or "/")
        except Exception:  # noqa: BLE001
            seen.add(s.rstrip("/").lower())

    paths = [p for p in (prod.get("paths") or []) if not _DENY_PATH_RE.search(str(p.get("path") or ""))]
    limit = max(1, min(int(max_paths or _MAX_PATHS), _MAX_PATHS))
    for item in paths[:limit]:
        path = str(item.get("path") or "")
        note = str(item.get("note") or "")
        norm = path.split("?")[0].rstrip("/").lower() or "/"
        if norm in seen:
            result["tried"].append({"path": path, "status": None, "skipped": True, "note": note})
            continue
        url = _abs_url(base_url, path)
        row: Dict[str, Any] = {"path": path, "url": url, "note": note}
        try:
            r = client.request("GET", url, session=session, follow=follow,
                               save=False, label="framework_probe")
            status = int(r.get("status") or 0)
            length = int(r.get("len") or len(str(r.get("text") or "")))
            body = str(r.get("text") or "")
            row.update(status=status, len=length)
            kind = _classify(status, length, int(soft404_baseline or 0), body)
            row["existence"] = kind
            if kind == _EXISTS:
                result["hits"].append(row)
            elif kind == "forbidden":
                result["forbidden"].append(row)
            else:
                result["misses"].append(row)
        except Exception as e:  # noqa: BLE001
            row.update(status=0, existence="error", error=str(e)[:120])
            result["misses"].append(row)
        result["tried"].append(row)
        seen.add(norm)
        try:
            if delay:
                sleep(float(delay))
        except Exception:  # noqa: BLE001
            pass

    hit_n, forb_n, miss_n = len(result["hits"]), len(result["forbidden"]), len(result["misses"])
    result["stats"] = {"tried": len(result["tried"]), "hits": hit_n,
                       "forbidden": forb_n, "missing": miss_n, "paths": len(paths)}
    if hit_n:
        brief = "；".join(f"{h['path']}（{h.get('status')}，{h.get('note') or '无说明'}）"
                          for h in result["hits"][:6])
        result["probe"] = (f"{name} 专属目录命中 {hit_n} 条：{brief}。"
                           + (f"另有 {forb_n} 条 401/403（存在但需鉴权）。" if forb_n else ""))
    elif forb_n:
        result["probe"] = (f"{name} 有 {forb_n} 条目录返回 401/403（存在但需鉴权）："
                           + "；".join(f"{h['path']}（{h.get('note')}）" for h in result["forbidden"][:5]))
    else:
        result["probe"] = f"{name} 的 {len(result['tried'])} 条专属目录均未命中（404/软404/错误）"
    return result


def detect_and_probe(
    client: Any,
    base_url: str,
    *,
    text: str = "",
    headers: Optional[Dict[str, Any]] = None,
    cookies: Any = "",
    server: str = "",
    surface: Optional[Dict[str, Any]] = None,
    max_products: int = 1,
    max_paths: int = _MAX_PATHS,
    delay: float = 0.05,
    session: str = "fw",
    sleep=time.sleep,
) -> Dict[str, Any]:
    """识别框架 + 探测专属目录，一次返回（预扫与工具都走它）。

    返回 `{ok, products, probes, hits, forbidden, probe, stats}`：
      - products：命中的框架（按分数降序）
      - probes  ：每个框架的 `probe()` 结果
      - hits    ：所有框架的命中条目（已带上 product 名）
    """
    text = text or ""
    surface = surface if isinstance(surface, dict) else {}
    paths = _paths_of(surface) if surface else []
    products = match_products(text=text, headers=headers, cookies=cookies,
                              server=server, paths=paths)
    out: Dict[str, Any] = {"ok": False, "products": products, "probes": [],
                           "hits": [], "forbidden": [], "probe": "", "stats": {}}
    if not text and not headers and not products:
        out["probe"] = "页面无可用指纹，跳过框架目录探测"
        return out
    if not products:
        out["probe"] = "未识别到已知框架，不做专属目录扫描"
        return out
    baseline = _soft404_baseline(surface)
    for prod in products[: max(1, int(max_products or 1))]:
        r = probe(client, base_url, prod, seen_paths=paths, max_paths=max_paths,
                  delay=delay, session=session, soft404_baseline=baseline, sleep=sleep)
        for h in r.get("hits") or []:
            out["hits"].append({**h, "product": prod["id"], "product_name": prod["name"]})
        for h in r.get("forbidden") or []:
            out["forbidden"].append({**h, "product": prod["id"], "product_name": prod["name"]})
        out["probes"].append(r)
    out["ok"] = bool(out["probes"])
    lines = [p.get("probe") or "" for p in out["probes"] if p.get("probe")]
    out["probe"] = "；".join(lines)[:900]
    out["stats"] = {
        "products": len(products),
        "hits": len(out["hits"]),
        "forbidden": len(out["forbidden"]),
        "paths_tried": sum(int((p.get("stats") or {}).get("tried") or 0) for p in out["probes"]),
    }
    return out


def seeds_from_hits(hits: Sequence[Dict[str, Any]], *, limit: int = 12) -> List[Dict[str, str]]:
    """把探测命中的路径转成测绘种子（给预扫/种子面板用）。"""
    out: List[Dict[str, str]] = []
    seen = set()
    for h in hits or []:
        u = str((h or {}).get("url") or "")
        if not u or u in seen:
            continue
        seen.add(u)
        out.append({"url": u, "kind": "directory",
                    "why": f"框架 {h.get('product') or ''} 专属目录命中（{h.get('note') or '无说明'}）".strip()})
        if len(out) >= max(1, int(limit or 1)):
            break
    return out


def framework_summary(surface: Optional[Dict[str, Any]]) -> str:
    """渲染"已识别框架 + 命中目录"的一行摘要（给 planner hint / 工具返回）。"""
    if not isinstance(surface, dict):
        return ""
    fw = surface.get("framework") or {}
    prods = fw.get("products") or []
    hits = fw.get("hits") or []
    parts: List[str] = []
    if prods:
        parts.append("识别到：" + "、".join(f"{p.get('name') or p.get('id')}({p.get('score')}分)" for p in prods[:3]))
    if hits:
        parts.append("专属目录命中 " + "、".join(str(h.get("path")) for h in hits[:8]))
    return "；".join(parts)


def reset_cache() -> None:
    """测试用：清掉清单缓存。"""
    _cache.clear()


# ── 探测结果登记（预扫写、Planner 读）───────────────────────────────────────
# 为什么放模块级：预扫在 chat_server 里跑，Planner 在 nodes/planner.py 里读；
# 彼此不能互相 import（会成环），而这个结果本身是"目标 → 框架结论"的缓存。

_RECORDS: Dict[str, Dict[str, Any]] = {}
_MAX_RECORDS = 20


def url_key(url: str) -> str:
    """URL → 缓存键（去尾斜杠、小写 host 部分）。"""
    s = str(url or "").strip()
    if not s:
        return ""
    try:
        from urllib.parse import urlparse
        p = urlparse(s)
        if p.scheme and p.netloc:
            return f"{p.scheme.lower()}://{p.netloc.lower()}{(p.path or '/').rstrip('/') or '/'}"
    except Exception:  # noqa: BLE001
        pass
    return s.rstrip("/").lower()


def record(url: str, payload: Dict[str, Any]) -> None:
    """登记一次识别/探测结论（同目标覆盖，最多留 20 条）。"""
    key = url_key(url)
    if not key or not isinstance(payload, dict):
        return
    _RECORDS[key] = {**payload, "target": str(url or ""), "ts": time.time()}
    if len(_RECORDS) > _MAX_RECORDS:
        for old in sorted(_RECORDS, key=lambda k: _RECORDS[k].get("ts") or 0)[: len(_RECORDS) - _MAX_RECORDS]:
            _RECORDS.pop(old, None)


def get_record(url: str) -> Dict[str, Any]:
    """按目标 URL 取最近一次结论（取不到返回空 dict）。"""
    return dict(_RECORDS.get(url_key(url)) or {})


def latest_record() -> Dict[str, Any]:
    """取最近登记的一条（预扫与目标 URL 不完全一致时的兜底）。"""
    if not _RECORDS:
        return {}
    key = max(_RECORDS, key=lambda k: _RECORDS[k].get("ts") or 0)
    return dict(_RECORDS[key])


def records() -> Dict[str, Dict[str, Any]]:
    """当前登记表（只读，测试用）。"""
    return {k: dict(v) for k, v in _RECORDS.items()}


def reset_records() -> None:
    """测试用：清空登记表。"""
    _RECORDS.clear()

