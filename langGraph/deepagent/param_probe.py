"""参数语义探测：把"这个参数该传什么形态"从模型经验变成服务端矩阵。

背景（2026-11-29 实测）：靶场的 ``theme`` 参数要 base64 路径（``L2ZsYWc``）才读
文件；模型连续两轮传明文 ``../../../../flag``，得到 70 字节提示页后判定"软 404"，
直接放弃。它缺的不是推理能力，而是"同一参数的编码变体全部试一遍"这种笨办法。

本模块只做三件事：
1. ``variants(value)``：生成同一载荷的编码变体（明文/urlencode/base64/去填充
   base64/hex/二次编码/PHP 序列化），并去重；
2. ``probe(client, ...)``：逐个变体发请求，对比基线长度，给出"谁像命中"；
3. ``probe_text(result)``：把结论渲染成一句给模型看的中文。

设计约束：
- 只发 GET/POST 单参数请求，不做爆破、不递归；
- 判定只用"状态码 + 长度差 + 命中词"，不猜业务语义；
- 所有变体都失败时明确说"这个参数不是编码问题"，避免模型反复试。
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote, urlencode

_FLAG_RE = re.compile(r"(?:flag|[a-z0-9_]{2,16}ctf)\{[^{}\s]{4,120}\}", re.I)
_ERROR_RE = re.compile(r"(warning|fatal error|stack trace|sql syntax|undefined index|系统错误)", re.I)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii", "ignore")


def variants(value: str) -> List[Tuple[str, str]]:
    """生成编码变体，保持顺序：明文 → urlencode → base64 → 去填充 → hex → 二次编码 → 序列化。

    只对"看起来像路径/文件名/参数值"的输入生成，空值返回空列表。
    """
    raw = str(value or "")
    if not raw:
        return []
    out: List[Tuple[str, str]] = []

    def add(name: str, text: str) -> None:
        if not text:
            return
        if any(text == v for _, v in out):
            return
        out.append((name, text))

    add("raw", raw)
    add("urlencode", quote(raw, safe=""))
    try:
        add("base64", _b64(raw.encode("utf-8")))
        add("base64_nopad", _b64(raw.encode("utf-8")).rstrip("="))
    except Exception:  # noqa: BLE001
        pass
    add("hex", raw.encode("utf-8").hex())
    add("double_urlencode", quote(quote(raw, safe=""), safe=""))
    if raw.startswith("/") or raw.startswith("."):
        # 常见变体：去掉开头的 / 或 ./，有些实现会自己拼前缀
        add("no_leading_slash", raw.lstrip("/"))
        add("dotdot_slash", raw.replace("/", "\\") if "\\" not in raw else raw.replace("\\", "/"))
    try:
        add("php_serialize", f's:1:"{raw}";')
        add("json", json.dumps(raw, ensure_ascii=False))
    except Exception:  # noqa: BLE001
        pass
    return out


def _len_of(out: Any) -> int:
    if not isinstance(out, dict):
        return 0
    for key in ("len", "length", "size"):
        if out.get(key) is not None:
            try:
                return int(out[key])
            except Exception:  # noqa: BLE001
                pass
    data = out.get("data")
    if isinstance(data, dict):
        return _len_of(data)
    text = out.get("text")
    return len(text) if isinstance(text, str) else 0


def _status_of(out: Any) -> int:
    if not isinstance(out, dict):
        return 0
    for src in (out, out.get("data")):
        if isinstance(src, dict) and src.get("status") is not None:
            try:
                return int(src["status"])
            except Exception:  # noqa: BLE001
                return 0
    return 0


def _text_of(out: Any) -> str:
    if not isinstance(out, dict):
        return ""
    for src in (out, out.get("data")):
        if isinstance(src, dict):
            for key in ("text", "body", "content"):
                if isinstance(src.get(key), str):
                    return src[key]
    return ""


def classify(status: int, length: int, baseline_len: int = 0) -> str:
    """单次响应的分类：hit / error / different / same。"""
    if status in (0, 404):
        return "error" if status == 0 else "same"
    if status >= 500:
        return "error"
    if length and baseline_len and abs(length - baseline_len) <= max(8, int(baseline_len * 0.03)):
        return "same"
    return "different" if length else "same"


def probe_raw(raw: str, param: str, value: str, *, baseline_raw: str = "",
              max_variants: int = 8, timeout: float = 20.0, proxy: str = "",
              direct: bool = False) -> Dict[str, Any]:
    """用 Caido 抓到的**请求原文**做变体矩阵：只替换参数值的字面量，其余字节原样发出。

    这样不依赖客户端对 URL/body/编码的再构造——模型把 base64/safe64 拼错的问题被绕开。
    ``baseline_raw`` 是原值那次请求的原文（用于对齐"同长"基线）；缺省则用 raw 里原值的响应当基线。
    """
    from . import caido_replay as _replay

    rules_base: List[Any] = []
    tried: List[Dict[str, Any]] = []
    base_len = 0
    if baseline_raw:
        try:
            base_out = _replay.send_raw(baseline_raw, proxy=proxy, timeout=timeout, direct=direct)
            base_len = int(base_out.get("len") or 0)
        except Exception:  # noqa: BLE001
            base_len = 0
    for name, text in variants(value)[:max_variants]:
        # 原文里原值可能以多种形态出现（明文/urlencode/base64），逐个换成变体
        candidates = {str(value), quote(str(value), safe=""), quote(str(value)),
                      base64.b64encode(str(value).encode()).decode().rstrip("=")}
        sent = raw
        for cand in candidates:
            if cand and cand in sent:
                sent = sent.replace(cand, text)
        if sent == raw and not baseline_raw:
            continue
        try:
            out = _replay.send_raw(sent, proxy=proxy, timeout=timeout, direct=direct)
        except Exception as exc:  # noqa: BLE001
            tried.append({"encoding": name, "value": text, "status": 0, "len": 0,
                          "kind": "error", "error": str(exc)[:120]})
            continue
        status = int(out.get("status") or 0)
        length = int(out.get("len") or 0)
        body = str(out.get("text") or "")
        kind = classify(status, length, base_len)
        hit = bool(_FLAG_RE.search(body)) or bool(_ERROR_RE.search(body))
        tried.append({"encoding": name, "value": text, "status": status, "len": length,
                      "kind": "hit" if hit and kind != "same" else kind,
                      "snippet": body[:160]})
    best = next((r for r in tried if r["kind"] == "hit"), None) or \
        next((r for r in tried if r["kind"] == "different"), None)
    return {
        "ok": bool(tried),
        "param": param,
        "value": value,
        "baseline_len": base_len,
        "tried": tried,
        "best": best,
        "via": "caido_raw",
        "probe": probe_text(param, value, tried, best),
    }


def probe(client: Any, url: str, param: str, value: str, *,
          method: str = "GET", session: str = "", extra: Optional[dict] = None,
          baseline_len: int = 0, max_variants: int = 8,
          timeout: float = 15.0) -> Dict[str, Any]:
    """对同一参数逐个编码变体发请求；返回变体结果与最佳候选。

    ``client`` 需要提供 ``request(method, url, *, params=..., session=..., timeout=...)``。
    """
    tried: List[Dict[str, Any]] = []
    body_type = "params" if method.upper() == "GET" else "data"
    for name, text in variants(value)[:max_variants]:
        kwargs: Dict[str, Any] = {"session": session or None, "timeout": timeout}
        if body_type == "params":
            kwargs["params"] = {**(extra or {}), param: text}
        else:
            kwargs["data"] = {**(extra or {}), param: text}
        try:
            out = client.request(method, url, **kwargs)
        except Exception as exc:  # noqa: BLE001
            tried.append({"encoding": name, "value": text, "status": 0,
                          "len": 0, "kind": "error", "error": str(exc)[:120]})
            continue
        status = _status_of(out)
        length = _len_of(out)
        text_out = _text_of(out)
        kind = classify(status, length, baseline_len)
        hit = bool(_FLAG_RE.search(text_out)) or bool(_ERROR_RE.search(text_out))
        tried.append({"encoding": name, "value": text, "status": status, "len": length,
                      "kind": "hit" if hit and kind != "same" else kind,
                      "snippet": text_out[:160]})
    best = None
    for row in tried:
        if row["kind"] == "hit":
            best = row
            break
    if not best:
        for row in tried:
            if row["kind"] == "different":
                best = row
                break
    return {
        "ok": bool(tried),
        "param": param,
        "value": value,
        "baseline_len": baseline_len,
        "tried": tried,
        "best": best,
        "probe": probe_text(param, value, tried, best),
    }


def probe_text(param: str, value: str, tried: List[Dict[str, Any]],
               best: Optional[Dict[str, Any]]) -> str:
    if not tried:
        return f"参数 {param} 没有可用变体（空值）。"
    if best and best.get("kind") == "hit":
        return (f"参数 {param} 命中：编码 {best['encoding']}（{best['value'][:40]}）"
                f"返回 {best['status']}/{best['len']}B，正文出现 flag/报错特征。")
    if best and best.get("kind") == "different":
        return (f"参数 {param} 在编码 {best['encoding']} 下响应不同（{best['status']}/"
                f"{best['len']}B，基线 {tried and '对比长度'}）：可能是正确形态，需回抓确认。")
    tried_names = ", ".join(row["encoding"] for row in tried)
    return (f"参数 {param} 的 {len(tried)} 种编码（{tried_names}）响应都与基线同长，"
            f"说明它不是简单的编码/路径问题，换参数或换接口。")
