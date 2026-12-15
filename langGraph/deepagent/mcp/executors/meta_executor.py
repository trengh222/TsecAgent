# src/mcp/meta_executor.py
import asyncio
import base64
import hashlib
import json
import os
import re
import time
from typing import Any, Dict, Callable, Optional
from tenacity import retry, stop_after_attempt, wait_exponential_jitter, retry_if_exception
import structlog

logger = structlog.get_logger(__name__)

# 快照保存目录（相对于本文件的上两级 data/snapshots/）
_SNAPSHOT_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data", "snapshots",
)

# 原始输出目录：证据校验必须能回读「未截断原文」。否则 _smart_trim 裁掉的
# 关键片段会让证伪者以"无法逐字回读"为由把真漏洞判假（实测 4 次 3:0 全灭）。
_RAW_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data", "raw",
)
_RAW_MAX_BYTES = 2 * 1024 * 1024


def _save_raw_output(tool_name: str, output: Any) -> Optional[str]:
    """把工具原始输出落盘，返回绝对路径（失败返回 None）。

    单文件上限 2MB；超限截断并标注。base64 图片单独入 snapshots/，不进原文。
    """
    try:
        if isinstance(output, dict):
            payload = {k: v for k, v in output.items() if k != "image_base64"}
            text = json.dumps(payload, ensure_ascii=False, default=str, indent=1)
        else:
            text = str(output or "")
        if not text:
            return None
        truncated = False
        if len(text) > _RAW_MAX_BYTES:
            text = text[:_RAW_MAX_BYTES] + "\n…[原始输出超出 2MB，已截断]"
            truncated = True
        out_dir = os.path.join(_RAW_DIR, time.strftime("%Y%m%d"))
        os.makedirs(out_dir, exist_ok=True)
        digest = hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:8]
        safe_tool = re.sub(r"[^A-Za-z0-9_.-]", "_", str(tool_name or "tool"))
        path = os.path.join(
            out_dir, f"{safe_tool}_{int(time.time() * 1000)}_{digest}.json"
        )
        with open(path, "w", encoding="utf-8", errors="replace") as f:
            f.write(text)
        logger.info(
            "raw_output_saved", tool=tool_name, path=path,
            chars=len(text), truncated=truncated,
        )
        return path
    except Exception as e:
        logger.warning("raw_output_save_failed", tool=tool_name, error=str(e))
        return None


# 安全测试高价值关键词——出现时优先保留上下文
_VULN_KEYWORDS = (
    # SQL 注入
    "syntax error", "mysql_", "ora-0", "sqlstate", "you have an error in your sql",
    "unclosed quotation", "unterminated string", "warning: mysql", "pg_query",
    "sqlite_", "mssql", "odbc", "jdbc", "sql syntax",
    # 通用错误/调试
    "exception", "traceback", "stack trace", "fatal error",
    "undefined variable", "null pointer", "index out of range",
    # 认证/访问控制
    "access denied", "unauthorized", "permission denied",
    # 文件包含/路径穿越
    "failed to open stream", "no such file or directory",
    # XSS
    "alert(", "onerror=", "<script>",
    # SSRF / 内网
    "169.254.169.254", "connection refused", "internal server error",
)


def _smart_trim(text: str, max_chars: int) -> str:
    """
    智能截断：头部(40%) + 关键词上下文(30%) + 尾部(30%)。
    比纯头部截断多保留中部和末尾的错误信息、SQL 报错等诊断线索。
    """
    if len(text) <= max_chars:
        return text

    original_len = len(text)
    head_sz  = max_chars * 2 // 5   # 40%
    tail_sz  = max_chars * 3 // 10  # 30%
    kw_sz    = max_chars - head_sz - tail_sz  # 30%

    head_part = text[:head_sz]
    tail_part = text[-tail_sz:] if len(text) - tail_sz > head_sz else ""

    # 扫描关键词，提取周边片段（避免与头部重叠）
    lower = text.lower()
    kw_snippets = []
    kw_used = 0
    seen_buckets: set = set()

    for kw in _VULN_KEYWORDS:
        pos = lower.find(kw, head_sz)  # 只在头部之后扫描，避免重复
        while pos != -1 and kw_used < kw_sz:
            bucket = pos // 400  # 粗粒度去重：400字符区间内只取一次
            if bucket not in seen_buckets:
                seen_buckets.add(bucket)
                start = max(head_sz, pos - 80)
                end   = min(len(text) - tail_sz, pos + 400)
                if end > start:
                    snippet = f"\n…[pos={start}]…\n{text[start:end]}"
                    kw_snippets.append(snippet)
                    kw_used += len(snippet)
            pos = lower.find(kw, pos + 1)

    kw_part = "".join(kw_snippets)
    result  = head_part + kw_part
    if tail_part:
        result += f"\n…[末尾]…\n{tail_part}"
    if len(result) > max_chars:
        result = result[:max_chars]
    return result + f"\n…[智能截断，原始长度 {original_len} 字符]"


def _extract_html_clues(html: str, max_chars: int) -> str:
    """
    HTML 智能截断：额外提取表单/输入控件结构（注入点），再做智能截断。
    保留 head + 表单结构 + 关键词上下文 + tail。
    """
    if len(html) <= max_chars:
        return html

    # 提取 form 标签（注入点关键）
    forms  = re.findall(r'<form[^>]*>.*?</form>', html, re.IGNORECASE | re.DOTALL)
    inputs = re.findall(r'<(?:input|select|textarea)[^>]*>', html, re.IGNORECASE)
    form_block = ""
    if forms or inputs:
        snippets = [f[:300] for f in forms[:3]] + [i[:150] for i in inputs[:8]]
        form_block = "\n[页面表单/输入结构]:\n" + "\n".join(snippets)
        form_block = form_block[:600]

    # 剩余预算给智能截断
    remaining = max(max_chars - len(form_block), max_chars // 2)
    trimmed = _smart_trim(html, remaining)
    return trimmed + form_block


class MetaToolExecutor:
    """Meta-Tooling 执行器 - 统一工具调用入口"""

    def __init__(self, tools: Dict[str, Callable], max_retries: int = 3, timeout: int = 300):
        self.tools = tools
        self.max_retries = max_retries
        self.timeout = timeout
        # 写守卫：所有 http_request 写（含确定性路径）统一在这里过一遍。
        # 由 ExecutorMixin._executor_node 按当前会话/计划器注入。
        self.write_guard: Optional[Callable[[Dict[str, Any]], str]] = None
        # P0：统一工具网关（持有同一 dict 引用，行为与旧路径一致）
        from ...runtime.tool_gateway import ToolGateway
        self.gateway = ToolGateway(tools, aliases=getattr(self, "_ARG_ALIASES", {}))

    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """执行工具调用

        Args:
            task: 包含 tool 和 arguments 的任务字典

        Returns:
            标准化执行结果
        """
        tool_name = task.get("tool")
        arguments = task.get("arguments", {})
        tool_func = self.gateway.get(tool_name)

        if not tool_func:
            return {
                "success": False,
                "tool": tool_name,
                "error": f"Tool '{tool_name}' not found",
                "execution_time": 0,
                "attribution": {"level": "L1", "reason": "工具不存在"}
            }

        start_time = time.time()

        # 归一参数名并校验必填项：缺参直接回错误，不要把空参数丢给工具
        filtered_args, arg_error = self.gateway.normalize(tool_name, arguments)
        if arg_error:
            logger.warning("tool_arguments_invalid", tool=tool_name, error=arg_error)
            self.gateway.record(tool_name, False, 0, arg_error)
            return {
                "success": False,
                "tool": tool_name,
                "error": arg_error,
                "execution_time": time.time() - start_time,
                "attribution": {"level": "L1", "reason": "参数名不匹配（未执行）"},
            }

        # 写守卫：http_request 的写操作统一在入口拦截（覆盖确定性路径）
        if self.write_guard is not None and str(tool_name or "") == "http_request":
            try:
                _guard_reason = self.write_guard({"tool": tool_name, "arguments": dict(filtered_args)})
            except Exception as _wge:  # noqa: BLE001
                logger.error("write_guard_error", tool=tool_name, error=str(_wge)[:160])
                _guard_reason = ""
            if _guard_reason:
                logger.warning("stored_sink_write_blocked", tool=tool_name,
                               url=str(filtered_args.get("url") or "")[:120],
                               source="gateway_hook")
                self.gateway.record(tool_name, False, 0, _guard_reason)
                return {"success": False, "tool": tool_name, "error": _guard_reason,
                        "skipped_stored_sink": True,
                        "execution_time": time.time() - start_time,
                        "attribution": {"level": "L1", "reason": "存储型 sink 写入保护"}}

        # 创建重试装饰器
        retry_decorator = self._create_retry_decorator()

        @retry_decorator
        async def _call_with_retry():
            return await asyncio.wait_for(
                tool_func(**filtered_args),
                timeout=self.timeout
            )

        try:
            output = await _call_with_retry()
            raw_ref = _save_raw_output(tool_name, output)
            output = self._sanitize_output(tool_name, output)
            execution_time = time.time() - start_time
            self.gateway.record(tool_name, True, int(execution_time * 1000))

            logger.info(
                "Tool executed successfully",
                tool=tool_name,
                execution_time=execution_time
            )

            return {
                "success": True,
                "tool": tool_name,
                "output": output,
                "raw_ref": raw_ref,
                "execution_time": execution_time,
                "error": None
            }

        except asyncio.TimeoutError:
            execution_time = time.time() - start_time
            self.gateway.record(tool_name, False, int(execution_time * 1000),
                                f"timeout after {self.timeout}s")
            logger.error("Tool execution timeout", tool=tool_name, timeout=self.timeout)

            return {
                "success": False,
                "tool": tool_name,
                "error": f"Tool execution timed out after {self.timeout} seconds",
                "execution_time": execution_time,
                "attribution": {"level": "L1", "reason": "执行超时"}
            }

        except Exception as e:
            execution_time = time.time() - start_time
            self.gateway.record(tool_name, False, int(execution_time * 1000), str(e))
            logger.error("Tool execution failed", tool=tool_name, error=str(e))

            return {
                "success": False,
                "tool": tool_name,
                "error": f"Tool execution failed: {str(e)}",
                "execution_time": execution_time,
                "attribution": {"level": "L1", "reason": str(e)}
            }

    def _sanitize_output(self, tool_name: str, output: Any) -> Any:
        """清洗工具输出，截断/替换大体积数据，避免 LLM 上下文膨胀。"""
        if not isinstance(output, dict):
            if isinstance(output, str) and len(output) > 8000:
                return _smart_trim(output, 8000)
            return output

        result = dict(output)

        # ── 截图：将 base64 写入磁盘文件，上下文只保留路径 ──────────────
        if "image_base64" in result:
            img_b64 = result.pop("image_base64")
            size_kb = len(img_b64) * 3 // 4 // 1024
            saved_path = ""
            try:
                os.makedirs(_SNAPSHOT_DIR, exist_ok=True)
                ts = int(time.time() * 1000)
                saved_path = os.path.join(_SNAPSHOT_DIR, f"screenshot_{ts}.png")
                with open(saved_path, "wb") as f:
                    f.write(base64.b64decode(img_b64))
                logger.info("screenshot_saved", path=saved_path, size_kb=size_kb)
            except Exception as e:
                logger.warning("screenshot_save_failed", error=str(e))
            result["image_note"] = (
                f"[截图已保存至 {saved_path}，约 {size_kb}KB，URL={result.get('url', '')}]"
                if saved_path else
                f"[截图完成但保存失败，约 {size_kb}KB，URL={result.get('url', '')}]"
            )

        # ── browser_get_content：智能截断 HTML，保留表单结构和关键片段 ──
        if "content" in result and isinstance(result["content"], str):
            html = result["content"]
            if len(html) > 5000:
                result["content"] = _extract_html_clues(html, 5000)

        # ── 通用大文本截断（stdout / stderr / result / data）──────────────
        _MAX_TEXT = 6000
        for field in ("stdout", "stderr", "result", "data", "output"):
            val = result.get(field)
            if isinstance(val, str) and len(val) > _MAX_TEXT:
                result[field] = _smart_trim(val, _MAX_TEXT)

        # ── proxy_list_traffic 等可能返回大列表 ───────────────────────────
        for field in ("flows", "traffic", "items", "results"):
            val = result.get(field)
            if isinstance(val, list) and len(val) > 30:
                result[field] = val[:30]
                result[f"{field}_note"] = f"[列表已截断，仅展示前 30 条，共 {len(val)} 条]"

        return result

    # 模型偶尔会用错的参数名（实测：一轮里 6 个 execute_python 全写成
    # {"command": ...}，被 _filter_arguments 静默丢掉后执行器报
    # "execute() missing 1 required positional argument: 'code'"，整轮白跑）。
    # 这里做别名归一 + 缺参显式报错，让模型下一轮能自我修正。
    _ARG_ALIASES = {
        "execute_python": {"command": "code", "python": "code", "script": "code",
                           "source": "code", "snippet": "code"},
        "execute_shell": {"cmd": "command", "shell": "command",
                          "script": "command", "code": "command"},
        "browser_execute_js": {"script": "code", "javascript": "code",
                               "js": "code"},
        "browser_navigate": {"link": "url", "target": "url", "uri": "url"},
        "knowledge_search": {"q": "query", "keyword": "query", "keywords": "query"},
    }

    def _normalize_arguments(self, tool_name: str, tool_func, arguments: dict) -> tuple:
        """归一参数名并校验必填项。

        返回 ``(args, error)``：args 为可直接调用的 dict；error 非空时表示
        必填参数缺失，调用方应直接返回错误而不是调用工具。
        """
        import inspect
        sig = inspect.signature(tool_func)
        params = {
            name: p for name, p in sig.parameters.items()
            if name not in ("self", "cls")
        }
        raw = dict(arguments or {})
        aliases = self._ARG_ALIASES.get(tool_name, {})
        for alias, canonical in aliases.items():
            if alias in raw and canonical not in raw:
                raw[canonical] = raw[alias]
        args = {k: v for k, v in raw.items() if k in params}

        missing = [
            name for name, p in params.items()
            if p.default is inspect.Parameter.empty
            and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                           inspect.Parameter.KEYWORD_ONLY)
            and name not in args
        ]
        if missing:
            return {}, (
                f"参数错误：{tool_name} 缺少必填参数 `{'`、`'.join(missing)}`；"
                f"实际收到 {sorted(raw) or '空'}。请按工具 schema 的参数名重写本条任务。"
            )
        return args, None

    def _filter_arguments(self, tool_func, arguments: dict) -> dict:
        """只保留函数签名接受的参数（旧接口，保留给外部调用）。"""
        import inspect
        sig = inspect.signature(tool_func)
        params = set(sig.parameters.keys())
        # 移除 self 和 cls
        params.discard("self")
        params.discard("cls")
        return {k: v for k, v in arguments.items() if k in params}

    def _create_retry_decorator(self):
        """创建重试装饰器"""

        def is_retryable(exception: Exception) -> bool:
            """判断是否可重试。

            只重试「连接没建立起来」类错误。超时不在其中：一次 300s 的超时
            若再重试两轮就是 900s，而命令的副作用（打点、写文件、发起攻击）
            也跟着重复三遍，比直接失败危险得多。
            """
            retryable_types = (
                ConnectionError,
                ConnectionRefusedError,
                ConnectionResetError,
            )

            if isinstance(exception, retryable_types):
                return True

            # 检查 HTTP 错误码
            if hasattr(exception, "status_code"):
                status = exception.status_code
                if status in (408, 429, 500, 502, 503, 504):
                    return True

            return False

        return retry(
            retry=retry_if_exception(is_retryable),
            wait=wait_exponential_jitter(initial=0.3, max=10, jitter=0.5),
            stop=stop_after_attempt(self.max_retries),
            reraise=True,
        )