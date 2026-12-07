"""响应差分：一次调用比较同一入口的多形态响应，替代"模型手搓 N 个请求再肉眼比"。

2026-12-03：复核 28935 时发现模型对 `theme=` 连试 `/flag`、`%2Fflag`、`L2ZsYWc=` 都
返回 70B 兜底页，却没试去填充的 `L2ZsYWc`；而"哪种编码才对"本来是可以用一台机器
一次问清的事。这个模块就是把"多形态 → 差异表 → 结论"做成一个工具。

判据（与 ``param_probe``/``cred_spray`` 保持同一套语义）：
- ``hit``：正文出现 flag/报错/敏感特征，或状态码从兜底跳到 200 且正文不再等于基线；
- ``different``：状态码或长度与基线不同（超过容差），但还没到 hit；
- ``same``：与基线同长同状态（可能是软404，也可能是参数被忽略）。
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import parse_qs, quote, urlencode, urlsplit, urlunsplit

try:
    import structlog

    logger = structlog.get_logger(__name__)
except Exception:  # pragma: no cover
    logger = logging.getLogger(__name__)

_HIT_RE = re.compile(
    r"(NSSCTF\{|flag\{|CTF\{|root:x:0:0|SQL syntax|You have an error in your SQL|"
    r"Traceback \(most recent call last\)|<title>\s*Index of /)",
    re.I,
)
_SOFT_TOLERANCE_FLOOR = 8
# 目标物形态：命中时要把这串原文带出去，否则"读到了"无法被机器实证。
_FLAG_RE = re.compile(r"(?i)\b(?:flag|[a-z0-9_]{2,16}ctf)\{[^{}\s\"'<>]{4,120}\}")


def baseline_tolerance(baseline_len: int) -> int:
    """与软404 判定一致的容差：基线越大，允许的抖动越大。"""
    return max(_SOFT_TOLERANCE_FLOOR, int((baseline_len or 0) * 0.03))


def set_query(url: str, param: str, value: Any) -> str:
    """把 url 的 param 替换成 value（保持其它参数与原顺序）。"""
    sp = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qs(sp.query, keep_blank_values=True).items()]
    out: List[tuple] = []
    replaced = False
    for k, vals in pairs:
        if k == param:
            out.append((k, str(value)))
            replaced = True
        else:
            for v in vals:
                out.append((k, v))
    if not replaced:
        out.append((param, str(value)))
    query = urlencode(out, doseq=True, safe="/:")
    return urlunsplit((sp.scheme, sp.netloc, sp.path, query, sp.fragment))


def _digest(text: str) -> str:
    return hashlib.sha1(str(text or "")[:20000].encode("utf-8", "replace")).hexdigest()[:10]


def default_variants(value: str = "/flag") -> List[str]:
    """常用编码族（顺序与 param_hunt 一致：safe64 先于标准 base64）。"""
    import base64

    raw = str(value)
    b64 = base64.b64encode(raw.encode("utf-8", "replace")).decode("ascii")
    return [
        raw,
        quote(raw, safe=""),
        b64.replace("+", "-").replace("/", "_").rstrip("="),
        b64,
        "../" * 4 + raw.lstrip("/"),
        raw.lstrip("/"),
    ]


def _send(client: Any, method: str, url: str, session: str, timeout: float) -> Dict[str, Any]:
    try:
        r = client.request(method=method, url=url, session=session or None,
                           follow=False, timeout=timeout)
        return r if isinstance(r, dict) else {"ok": False, "error": "bad_result"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:200]}


def run(
    client: Any,
    url: str,
    variants: Optional[Sequence[str]] = None,
    *,
    param: str = "",
    method: str = "GET",
    session: str = "",
    timeout: float = 15.0,
    tolerance: Optional[int] = None,
    max_variants: int = 8,
) -> Dict[str, Any]:
    """对同一入口跑一组变体，返回差异表与结论。"""
    if not url:
        return {"ok": False, "error": "url 为空"}
    variants = list(variants or default_variants())
    variants = [str(v) for v in variants][:max(1, int(max_variants or 8))]

    base = _send(client, method, url, session, timeout)
    if not base.get("ok") and not base.get("status"):
        return {"ok": False, "error": str(base.get("error") or "基线请求失败")[:200],
                "probe": "基线请求就没发出去（网络/代理问题），不要据此判断参数行为"}
    base_status = int(base.get("status") or 0)
    base_len = int(base.get("len") or 0)
    base_digest = _digest(str(base.get("text") or ""))
    tol = int(tolerance) if tolerance is not None else baseline_tolerance(base_len)

    tried: List[Dict[str, Any]] = []
    hit: Optional[Dict[str, Any]] = None
    artifacts: List[str] = []
    for v in variants:
        target = set_query(url, param, v) if param else url + (("&" if "?" in url else "?") + v if "=" not in v else v)
        r = _send(client, method, target, session, timeout)
        status = int(r.get("status") or 0)
        body = str(r.get("text") or "")
        length = int(r.get("len") or len(body))
        digest = _digest(body)
        if not r.get("ok") and not status:
            verdict = "error"
            delta = 0
        elif _HIT_RE.search(body) or (status == 200 and base_status != 200 and digest != base_digest):
            verdict = "hit"
        elif status != base_status or abs(length - base_len) > tol:
            verdict = "different"
        elif digest == base_digest:
            verdict = "same"
        else:
            verdict = "different"
        delta = length - base_len
        row = {"variant": v, "url": target, "status": status, "len": length,
               "delta": delta, "verdict": verdict, "digest": digest}
        # 命中/有差异时把正文片段带上：目标物是"响应正文里的那串 flag"，
        # 只给长度的话模型和 goal_artifact 扫描都看不到它（2026-12-03 skills1 实测：
        # verdict=hit 却因为没有正文，整轮被判没读到 flag）。
        _hits = _FLAG_RE.findall(body or "")
        if verdict in ("hit", "different") or _hits:
            row["excerpt"] = (body or "")[:800]
        if _hits:
            row["artifacts"] = list(dict.fromkeys(_hits))[:5]
            for _a in row["artifacts"]:
                if _a not in artifacts:
                    artifacts.append(_a)
        tried.append(row)
        if verdict == "hit" and hit is None:
            hit = row

    verdicts = {r["verdict"] for r in tried}
    if hit is not None:
        best = hit
        probe = (f"命中：variant={hit['variant']!r} → {hit['status']}/{hit['len']}B"
                 f"（基线 {base_status}/{base_len}B，delta={hit['delta']:+d}）。"
                 f"下一步：用这个形态做基线对照，并把该形态写进证据。")
        if artifacts:
            probe += f" 命中正文里出现目标物：{artifacts[0]}（直接用这个形态取回即可）。"
        overall = "hit"
    elif "different" in verdicts:
        best = next(r for r in tried if r["verdict"] == "different")
        probe = (f"有差异但没命中：{best['variant']!r} → {best['status']}/{best['len']}B"
                 f"（基线 {base_status}/{base_len}B）。说明参数被解析了，换 payload 或换参数继续。")
        overall = "different"
    elif "error" in verdicts and len(verdicts) == 1:
        probe = "所有变体请求都失败（网络/代理），不能说明参数行为"
        overall = "error"
    else:
        best = tried[0] if tried else None
        probe = (f"全部与基线同长（{base_status}/{base_len}B，容差 {tol}B）："
                 f"该参数可能被忽略，或需要另一种编码/参数名；不要据此判为“不存在”。")
        overall = "same"

    logger.info("response_diff_done", url=url, param=param, baseline=f"{base_status}/{base_len}",
                variants=len(tried), verdict=overall, artifacts=len(artifacts))
    return {"ok": True, "url": url, "param": param, "method": method,
            "baseline": {"status": base_status, "len": base_len, "tolerance": tol},
            "tried": tried, "best": best, "verdict": overall, "probe": probe,
            "artifacts": artifacts[:5],
            "best_text": str((best or {}).get("excerpt") or "")[:800]}


def render(result: Dict[str, Any], max_rows: int = 8) -> str:
    """把结果渲染成给提示词/报告看的一段文本。"""
    if not isinstance(result, dict) or not result.get("ok"):
        return f"响应差分失败：{str((result or {}).get('error'))[:160]}"
    base = result.get("baseline") or {}
    lines = [f"━━━ 响应差分（{result.get('param') or 'variant'}，基线 {base.get('status')}/{base.get('len')}B）━━━"]
    for row in (result.get("tried") or [])[:max_rows]:
        lines.append(f"- {row.get('variant')!r}: {row.get('status')}/{row.get('len')}B "
                     f"delta={row.get('delta'):+d} → {row.get('verdict')}")
    _arts = result.get("artifacts") or []
    if _arts:
        lines.append("目标物：" + "；".join(str(a) for a in _arts[:3]))
    lines.append(str(result.get("probe") or ""))
    return "\n".join(lines)[:1600]
