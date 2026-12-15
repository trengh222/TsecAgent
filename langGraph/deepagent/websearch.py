"""网页搜索工具：给 agent 一个通用的公开资料检索入口。

设计原则（对齐 Strix 的 web_search 能力）：
- 不绑定某个搜索引擎/供应商：有 key 用 API（Tavily/Serper），没有 key 依次退到
  Bing / 百度 / DuckDuckGo 的 HTML 结果页；
- 只做"查资料"，不参与漏洞判定；结果由模型自己筛；
- 超时/失败返回结构化 error，不抛异常打断计划。
"""
from __future__ import annotations

import html
import logging
import os
import re
import urllib.parse

import httpx

log = logging.getLogger("deepagent.websearch")

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")
_DDG_URL = "https://html.duckduckgo.com/html/?q={q}"
_BING_URL = "https://www.bing.com/search?q={q}&count=10"
_BAIDU_URL = "https://www.baidu.com/s?wd={q}&rn=10"
_TAVILY_URL = "https://api.tavily.com/search"
_SERPER_URL = "https://google.serper.dev/search"

_DDG_RESULT = re.compile(
    r'<a[^>]+class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.S | re.I)
_DDG_SNIP = re.compile(r'class="result__snippet"[^>]*>(.*?)</a>', re.S | re.I)
_BING_ITEM = re.compile(r'<li class="b_algo".*?</li>', re.S | re.I)
_BING_LINK = re.compile(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S | re.I)
_BING_SNIP = re.compile(r'<p[^>]*>(.*?)</p>', re.S | re.I)
_BAIDU_ITEM = re.compile(r'<h3[^>]*class="t"[^>]*>.*?</h3>.*?(?:<div[^>]*class="c-abstract"[^>]*>.*?</div>)?',
                         re.S | re.I)
_BAIDU_LINK = re.compile(r'<h3[^>]*class="t"[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S | re.I)
_BAIDU_SNIP = re.compile(r'<div[^>]*class="c-abstract"[^>]*>(.*?)</div>', re.S | re.I)


def _clean(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", text or "")).strip()


def _unwrap_url(url: str) -> str:
    """DuckDuckGo 的结果链接是 //duckduckgo.com/l/?uddg=<encoded>，还原真实地址。"""
    u = (url or "").strip()
    if u.startswith("//"):
        u = "https:" + u
    if "duckduckgo.com/l/" in u and "uddg=" in u:
        try:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)
            if qs.get("uddg"):
                return urllib.parse.unquote(qs["uddg"][0])
        except Exception:  # noqa: BLE001
            pass
    return u


def _parse_ddg(body: str, limit: int = 5) -> list:
    results = []
    snips = [_clean(x) for x in _DDG_SNIP.findall(body or "")]
    for i, m in enumerate(_DDG_RESULT.finditer(body or "")):
        url = _unwrap_url(m.group(1))
        title = _clean(m.group(2))
        if not url or not title:
            continue
        results.append({"title": title, "url": url,
                        "snippet": snips[i] if i < len(snips) else ""})
        if len(results) >= max(1, int(limit)):
            break
    return results


def _parse_bing(body: str, limit: int = 5) -> list:
    results = []
    for m in _BING_ITEM.finditer(body or ""):
        block = m.group(0)
        link = _BING_LINK.search(block)
        if not link:
            continue
        url, title = link.group(1), _clean(link.group(2))
        if not title or url.startswith("javascript:"):
            continue
        snip = _BING_SNIP.search(block)
        results.append({"title": title, "url": url,
                        "snippet": _clean(snip.group(1)) if snip else ""})
        if len(results) >= max(1, int(limit)):
            break
    return results


def _parse_baidu(body: str, limit: int = 5) -> list:
    results = []
    snips = [_clean(x) for x in _BAIDU_SNIP.findall(body or "")]
    for i, m in enumerate(_BAIDU_LINK.finditer(body or "")):
        url, title = m.group(1), _clean(m.group(2))
        if not url or not title:
            continue
        results.append({"title": title, "url": url,
                        "snippet": snips[i] if i < len(snips) else ""})
        if len(results) >= max(1, int(limit)):
            break
    return results


def _get(url: str, timeout: float) -> "httpx.Response":
    with httpx.Client(timeout=timeout, headers={"User-Agent": _UA},
                      follow_redirects=True) as c:
        return c.get(url)


def _search_ddg(query: str, limit: int, timeout: float) -> dict:
    r = _get(_DDG_URL.format(q=urllib.parse.quote(query)), timeout)
    if r.status_code != 200:
        return {"success": False, "error": f"duckduckgo status={r.status_code}"}
    return {"success": True, "provider": "duckduckgo", "results": _parse_ddg(r.text, limit)}


def _search_bing(query: str, limit: int, timeout: float) -> dict:
    r = _get(_BING_URL.format(q=urllib.parse.quote(query)), timeout)
    if r.status_code != 200:
        return {"success": False, "error": f"bing status={r.status_code}"}
    rows = _parse_bing(r.text, limit)
    if not rows:
        return {"success": False, "error": "bing 结果解析为空"}
    return {"success": True, "provider": "bing", "results": rows}


def _search_baidu(query: str, limit: int, timeout: float) -> dict:
    r = _get(_BAIDU_URL.format(q=urllib.parse.quote(query)), timeout)
    if r.status_code != 200:
        return {"success": False, "error": f"baidu status={r.status_code}"}
    rows = _parse_baidu(r.text, limit)
    if not rows:
        return {"success": False, "error": "baidu 结果解析为空"}
    return {"success": True, "provider": "baidu", "results": rows}


def _search_tavily(key: str, query: str, limit: int, timeout: float) -> dict:
    with httpx.Client(timeout=timeout) as c:
        r = c.post(_TAVILY_URL, json={"api_key": key, "query": query,
                                      "max_results": max(1, min(10, limit)),
                                      "search_depth": "basic"})
    if r.status_code != 200:
        return {"success": False, "error": f"tavily status={r.status_code}"}
    data = r.json() or {}
    return {"success": True, "provider": "tavily",
            "results": [{"title": x.get("title", ""), "url": x.get("url", ""),
                         "snippet": x.get("content", "")[:300]}
                        for x in (data.get("results") or [])][:limit]}


def _search_serper(key: str, query: str, limit: int, timeout: float) -> dict:
    with httpx.Client(timeout=timeout) as c:
        r = c.post(_SERPER_URL, headers={"X-API-KEY": key},
                   json={"q": query, "num": max(1, min(10, limit))})
    if r.status_code != 200:
        return {"success": False, "error": f"serper status={r.status_code}"}
    data = r.json() or {}
    return {"success": True, "provider": "serper",
            "results": [{"title": x.get("title", ""), "url": x.get("link", ""),
                         "snippet": x.get("snippet", "")[:300]}
                        for x in (data.get("organic") or [])][:limit]}


def search(query: str, max_results: int = 5, timeout: float = 20.0) -> dict:
    """检索公开资料；按 key API → Bing → 百度 → DuckDuckGo 顺序回退。

    返回: {success, query, provider, results:[{title,url,snippet}], error?}
    """
    q = (query or "").strip()
    if not q:
        return {"success": False, "query": q, "error": "query 为空"}
    limit = max(1, min(10, int(max_results or 5)))
    providers = []
    if os.environ.get("TAVILY_API_KEY"):
        providers.append(lambda: _search_tavily(os.environ["TAVILY_API_KEY"], q, limit, timeout))
    if os.environ.get("SERPER_API_KEY"):
        providers.append(lambda: _search_serper(os.environ["SERPER_API_KEY"], q, limit, timeout))
    providers.extend([
        lambda: _search_bing(q, limit, timeout),
        lambda: _search_baidu(q, limit, timeout),
        lambda: _search_ddg(q, limit, timeout),
    ])

    last_err = ""
    for fn in providers:
        try:
            res = fn()
        except Exception as e:  # noqa: BLE001
            last_err = str(e)[:200]
            log.warning("web_search_provider_failed %s", last_err)
            continue
        if res.get("success"):
            res["query"] = q
            return res
        last_err = str(res.get("error") or "")
    return {"success": False, "query": q, "error": last_err or "所有搜索源均失败"}
