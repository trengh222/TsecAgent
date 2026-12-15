# -*- coding: utf-8 -*-
"""P0 工具网关：全局唯一工具注册/参数归一/调用统计入口。

与 `MetaToolExecutor._normalize_arguments` 语义保持一致（同一张别名表、
同样只保留签名内参数、同样把缺必填参数变成错误而不是空调用），
因此 P0 接入不改变任何现有工具行为。
"""
from __future__ import annotations

import asyncio
import inspect
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple


class ToolGateway:
    def __init__(
        self,
        tools: Mapping[str, Callable],
        *,
        aliases: Optional[Dict[str, Dict[str, str]]] = None,
        default_timeout: Optional[float] = None,
        preserve_var_kwargs: bool = False,
    ):
        # 持有引用而不是副本：旧代码在运行期往 tools 里加工具时网关也能看到
        self.tools: Mapping[str, Callable] = tools
        self.aliases = dict(aliases or {})
        self.default_timeout = default_timeout
        # 与旧实现保持一致：**kwargs 函数按签名只保留名为 kwargs 的参数。
        # 新 agent 可显式开启 preserve_var_kwargs（P0 默认关闭=行为不变）。
        self.preserve_var_kwargs = preserve_var_kwargs
        self._calls: Dict[str, int] = {}
        self._errors: Dict[str, int] = {}
        self._elapsed: Dict[str, float] = {}
        self._last_error: Dict[str, str] = {}

    # ── 注册表 ──────────────────────────────────────────────
    def get(self, name: str) -> Optional[Callable]:
        return self.tools.get(name)

    def has(self, name: str) -> bool:
        return name in self.tools

    def names(self) -> List[str]:
        return sorted(self.tools.keys())

    def subset(self, names: List[str]) -> "ToolGateway":
        """给单个子代理的工具子集（共享同一别名表与统计槽）。"""
        sub = ToolGateway(
            {n: self.tools[n] for n in names if n in self.tools},
            aliases=self.aliases,
            default_timeout=self.default_timeout,
            preserve_var_kwargs=self.preserve_var_kwargs,
        )
        sub._calls = self._calls
        sub._errors = self._errors
        sub._elapsed = self._elapsed
        sub._last_error = self._last_error
        return sub

    # ── 参数归一 ────────────────────────────────────────────
    def signature(self, name: str) -> Dict[str, Dict[str, Any]]:
        fn = self.get(name)
        if fn is None:
            return {}
        out: Dict[str, Dict[str, Any]] = {}
        for pname, p in inspect.signature(fn).parameters.items():
            if pname in ("self", "cls"):
                continue
            out[pname] = {
                "required": p.default is inspect.Parameter.empty
                and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                               inspect.Parameter.KEYWORD_ONLY),
                "kind": str(p.kind),
                "default": None if p.default is inspect.Parameter.empty else p.default,
            }
        return out

    def normalize(self, name: str, arguments: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
        fn = self.get(name)
        if fn is None:
            return {}, f"Tool '{name}' not found"
        sig = inspect.signature(fn)
        params = {n: p for n, p in sig.parameters.items() if n not in ("self", "cls")}
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())

        raw = dict(arguments or {})
        for alias, canonical in (self.aliases.get(name) or {}).items():
            if alias in raw and canonical not in raw:
                raw[canonical] = raw[alias]

        if has_var_kw and self.preserve_var_kwargs:
            args = {
                k: v for k, v in raw.items()
                if k in params or k not in ("self", "cls")
            }
        else:
            args = {k: v for k, v in raw.items() if k in params}

        missing = [
            n for n, p in params.items()
            if p.default is inspect.Parameter.empty
            and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                           inspect.Parameter.KEYWORD_ONLY)
            and n not in args
        ]
        if missing:
            return {}, (
                f"参数错误：{name} 缺少必填参数 `{'`、`'.join(missing)}`；"
                f"实际收到 {sorted(raw) or '空'}。请按工具 schema 的参数名重写本条任务。"
            )
        return args, None

    # ── 调用与统计 ──────────────────────────────────────────
    def record(self, name: str, ok: bool, elapsed_ms: int = 0, error: str = "") -> None:
        self._calls[name] = self._calls.get(name, 0) + 1
        self._elapsed[name] = self._elapsed.get(name, 0.0) + max(0, int(elapsed_ms)) / 1000.0
        if not ok:
            self._errors[name] = self._errors.get(name, 0) + 1
            self._last_error[name] = str(error or "")[:300]

    async def call(
        self,
        name: str,
        arguments: Dict[str, Any],
        *,
        timeout: Optional[float] = None,
        preserve_var_kwargs: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """直连调用（供新子代理使用）；返回 {ok, output|error, elapsed_ms}。"""
        fn = self.get(name)
        start = time.time()
        if fn is None:
            return {"ok": False, "error": f"Tool '{name}' not found", "elapsed_ms": 0}

        prev = self.preserve_var_kwargs
        if preserve_var_kwargs is not None:
            self.preserve_var_kwargs = preserve_var_kwargs
        try:
            args, err = self.normalize(name, arguments)
        finally:
            self.preserve_var_kwargs = prev
        if err:
            self.record(name, False, 0, err)
            return {"ok": False, "error": err, "elapsed_ms": 0}

        limit = timeout if timeout is not None else self.default_timeout
        try:
            result = fn(**args)
            if inspect.isawaitable(result):
                result = await (asyncio.wait_for(result, timeout=limit) if limit else result)
            self.record(name, True, int((time.time() - start) * 1000))
            return {"ok": True, "output": result, "elapsed_ms": int((time.time() - start) * 1000)}
        except asyncio.TimeoutError:
            msg = f"Tool execution timed out after {limit} seconds"
            self.record(name, False, int((time.time() - start) * 1000), msg)
            return {"ok": False, "error": msg, "elapsed_ms": int((time.time() - start) * 1000)}
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            self.record(name, False, int((time.time() - start) * 1000), msg)
            return {"ok": False, "error": msg, "elapsed_ms": int((time.time() - start) * 1000)}

    def stats(self) -> Dict[str, Any]:
        used = set(self._calls)
        return {
            "tool_count": len(self.tools),
            "calls": sum(self._calls.values()),
            "errors": sum(self._errors.values()),
            "tools": {
                n: {
                    "calls": self._calls.get(n, 0),
                    "errors": self._errors.get(n, 0),
                    "elapsed_s": round(self._elapsed.get(n, 0.0), 3),
                    "last_error": self._last_error.get(n, ""),
                }
                for n in sorted(used)
            },
            "never_used": sorted(set(self.tools) - used),
        }
