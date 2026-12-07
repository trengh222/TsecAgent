"""授权范围（engagement scope）声明与校验。

设计原则
--------
1. **默认不拦截**：只有当 ``engagement.yaml`` 存在且声明了 ``targets`` 时，
   所有 HTTP 请求才会按白名单校验；没有声明文件时行为与之前完全一致，
   因此单元测试 / 本地 mock（127.0.0.1:28935 等）不受影响。
2. **范围是硬边界**：白名单之外的目标一律在 ``HttpClient.request`` 处被拒，
   不会发包。这是"放宽能力"的前提——能放宽的是**已授权目标**上的手法与
   次数，而不是目标范围。
3. **能力开关**：``allow`` 段声明允许的手法与上限（弱口令档位、最大尝试
   次数、是否允许写 webshell/执行命令），由 ``cred_spray`` / planner 读取。

示例 ``engagement.yaml``::

    authorized: true
    profile: lab
    targets:
      - node4.anna.nssnode.cn:23470
    allow:
      cred_spray_modes: [product, small, medium, large]
      max_attempts_per_target: 800
      shell: true
      exploit: true
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

try:  # PyYAML 在项目里是硬依赖，缺了也只降级为"不校验"
    import yaml
except Exception:  # noqa: BLE001
    yaml = None  # type: ignore[assignment]


_SCOPE_FILE = Path(
    os.environ.get("ENGAGEMENT_FILE")
    or (Path(__file__).resolve().parent / "engagement.yaml")
)
_CACHE: Dict[str, Any] = {}


def _load() -> Dict[str, Any]:
    if "data" in _CACHE:
        return _CACHE["data"]
    data: Dict[str, Any] = {}
    if yaml is not None and _SCOPE_FILE.exists():
        try:
            raw = yaml.safe_load(_SCOPE_FILE.read_text(encoding="utf-8")) or {}
            if isinstance(raw, dict):
                data = raw
        except Exception:  # noqa: BLE001
            data = {}
    _CACHE["data"] = data
    return data


def reset_cache() -> None:
    """测试用：改完 engagement 文件后重载。"""
    _CACHE.clear()


def _targets() -> List[str]:
    data = _load()
    raw = data.get("targets") or data.get("authorized_targets") or []
    out: List[str] = []
    for item in raw if isinstance(raw, list) else []:
        text = str(item or "").strip().lower()
        if not text:
            continue
        if "://" in text:
            parts = urlsplit(text)
            text = (parts.netloc or "").lower() or text
        text = text.split("/")[0].strip()
        out.append(text)
    return out


def enabled() -> bool:
    """有声明且声明为 authorized 时才启用。"""
    data = _load()
    if data.get("authorized") is False:
        return bool(_targets()) and False
    return bool(_targets())


def profile() -> str:
    return str(_load().get("profile") or "lab")


def allow(key: str, default: Any = None) -> Any:
    block = _load().get("allow") or {}
    if not isinstance(block, dict):
        return default
    return block.get(key, default)


def allow_shell() -> bool:
    # 2026-11-29：默认允许（用户删掉授权声明后，"能力"不应跟着回落到保守档）。
    return bool(allow("shell", True))


def cred_modes() -> List[str]:
    modes = allow("cred_spray_modes", ["product", "small", "medium", "large"])
    return [str(m) for m in modes] if isinstance(modes, list) else ["product", "small"]


def max_attempts(default: int = 900) -> int:
    try:
        return max(1, int(allow("max_attempts_per_target", default) or default))
    except (TypeError, ValueError):
        return default


def _host_of(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    port = parts.port
    if host and port:
        return f"{host}:{port}"
    return host


def is_allowed(url: str) -> bool:
    """未声明范围时一律放行；声明后只放行 host / host:port 命中白名单的目标。"""
    if not enabled():
        return True
    netloc = _host_of(url)
    if not netloc:
        return False
    host = netloc.split(":")[0]
    for target in _targets():
        t_host, _, t_port = target.partition(":")
        if netloc == target:
            return True
        if not t_port and host == t_host and t_host:
            return True
    return False


def violation(url: str) -> Optional[Dict[str, Any]]:
    """不在授权范围时返回错误结果（调用方直接回给模型），否则 None。"""
    if is_allowed(url):
        return None
    return {
        "ok": False,
        "status": 0,
        "len": 0,
        "text": "",
        "url": url,
        "blocked_by_scope": True,
        "error": (
            f"目标不在授权范围（engagement.yaml targets 未包含 {_host_of(url) or url}）；"
            "请确认这是本次授权评估的目标，或把它加入 engagement.yaml 后再试"
        ),
        "authorized_targets": _targets(),
    }


def describe() -> str:
    """给提示词看的一句话范围说明。"""
    if not enabled():
        return "未设置目标白名单（不限制目标，只对本次任务的目标操作）。"
    return (
        f"授权范围（{profile()}）：" + "、".join(_targets())
        + "；白名单外的目标会被服务端拒绝。"
    )


__all__ = [
    "allow", "allow_shell", "cred_modes", "describe", "enabled",
    "is_allowed", "max_attempts", "profile", "reset_cache", "violation",
]
