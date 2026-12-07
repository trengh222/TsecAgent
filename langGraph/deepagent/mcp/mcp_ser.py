# src/mcp/mcp_ser.py
import json
import logging
import os
from typing import Dict, Optional, Callable
from mcp.server import Server, NotificationOptions
from mcp.server.models import InitializationOptions
import mcp.server.stdio
import mcp.types as types

from deepagent.mcp.executors import (
    PythonExecutor,
    TerminalExecutor,
    BrowserExecutor,
    KnowledgeExecutor,
)
from deepagent.mcp.executors.meta_executor import MetaToolExecutor
from deepagent.mcp.failure_attribution import FailureAttributor
from deepagent.mcp.anti_addiction import AntiAddictionGuard

logger = logging.getLogger(__name__)


def _default_dir_hint() -> str:
    """工具 schema 中展示的默认工作目录（与 TerminalExecutor 实际兜底一致）。"""
    return os.environ.get(
        "TERMINAL_DEFAULT_DIR",
        os.path.join(os.environ.get("TEMP", os.path.expanduser("~")), "tsecagent-sandbox")
        if os.name == "nt" else "/home/daytona",
    )


class MCPToolServer:
    """MCP 服务器 - Meta-Tooling 层核心"""

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.server = Server("mcp-tool-server")

        # 初始化执行器
        self.python_executor = PythonExecutor(config.get("python", {}))
        self.terminal_executor = TerminalExecutor(config.get("terminal", {}))
        self.browser_executor = BrowserExecutor(config.get("browser", {}))
        self.knowledge_executor = KnowledgeExecutor(config.get("knowledge", {}))

        # 初始化辅助组件
        self.anti_addiction = AntiAddictionGuard()
        self.failure_attributor = FailureAttributor()

        # 注册所有工具
        self._register_tools()

        logger.info("MCP Tool Server initialized")

    def _register_tools(self):
        """注册所有工具到 MCP 服务器"""

        @self.server.list_tools()
        async def handle_list_tools() -> list[types.Tool]:
            """列出所有可用工具"""
            return [
                # Python 执行工具
                types.Tool(
                    name="execute_python",
                    description="Execute Python code in isolated sandbox",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "code": {"type": "string", "description": "Python code to execute"},
                            "timeout": {"type": "integer", "description": "Timeout in seconds", "default": 120},
                            "session_id": {"type": "string", "description": "Session ID to share state across calls"}
                        },
                        "required": ["code"]
                    }
                ),
                # Shell 命令工具
                types.Tool(
                    name="execute_shell",
                    description="Execute shell command in isolated terminal session",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "command": {"type": "string", "description": "Shell command to execute"},
                            "working_dir": {"type": "string", "description": "Working directory",
                                            "default": _default_dir_hint()},
                            "timeout": {"type": "integer", "description": "Timeout in seconds", "default": 300},
                            "session_id": {"type": "string", "description": "Session ID to persist CWD and env vars across calls"}
                        },
                        "required": ["command"]
                    }
                ),
                # 浏览器自动化工具
                types.Tool(
                    name="browser_navigate",
                    description="Navigate to URL using browser automation",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "url": {"type": "string", "description": "Target URL"},
                            "wait_ms": {"type": "integer", "description": "Wait milliseconds after load",
                                        "default": 2000},
                            "session_id": {"type": "string", "description": "Browser session ID (shares cookies/state)", "default": "default"}
                        },
                        "required": ["url"]
                    }
                ),
                types.Tool(
                    name="browser_execute_js",
                    description="Execute JavaScript in browser context",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "code": {"type": "string", "description": "JavaScript code to execute"},
                            "timeout": {"type": "integer", "description": "Timeout in seconds", "default": 30},
                            "session_id": {"type": "string", "description": "Browser session ID (shares cookies/state)", "default": "default"}
                        },
                        "required": ["code"]
                    }
                ),
                types.Tool(
                    name="browser_get_content",
                    description="Get full HTML source of current browser page",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "session_id": {"type": "string", "description": "Browser session ID", "default": "default"}
                        }
                    }
                ),
                types.Tool(
                    name="browser_screenshot",
                    description="Take a screenshot of the current browser page, returns base64 PNG",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "full_page": {"type": "boolean", "description": "Capture full scrollable page", "default": False},
                            "session_id": {"type": "string", "description": "Browser session ID", "default": "default"}
                        }
                    }
                ),
                # HTTP 请求工具（SDK 后端：会话/cookie/证据落盘/可选代理）
                types.Tool(
                    name="http_request",
                    description=(
                        "Send one HTTP request through the built-in SDK. Returns status/len/headers/"
                        "text plus evidence id and raw_ref (原文落盘，可回读). Use this instead of "
                        "hand-writing httpx code for normal probing. Sensitive params are kept verbatim."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "method":  {"type": "string", "description": "GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS"},
                            "url":     {"type": "string", "description": "Absolute URL"},
                            "params":  {"type": "object", "description": "Query parameters (string values)"},
                            "headers": {"type": "object", "description": "Extra request headers"},
                            "data":    {"type": "object", "description": "Form body (x-www-form-urlencoded)"},
                            "json":    {"type": "object", "description": "JSON body"},
                            "body":    {"type": "string", "description": "Raw body string (overrides data/json)"},
                            "session": {"type": "string", "description": "Named session to share cookies across calls"},
                            "follow":  {"type": "boolean", "description": "Follow redirects", "default": False},
                            "timeout": {"type": "number", "description": "Timeout seconds", "default": 10},
                            "label":   {"type": "string", "description": "Short label for this request (appears in evidence)"}
                        },
                        "required": ["method", "url"]
                    }
                ),
                types.Tool(
                    name="http_fuzz",
                    description=(
                        "Fuzz one parameter with a payload list against a baseline and judge anomalies "
                        "(oracle: diff/error/time/any). Returns hits with evidence ids, so a finding can "
                        "引用真实响应原文而不是复述。"
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "url":        {"type": "string", "description": "Absolute URL"},
                            "param":      {"type": "string", "description": "Parameter name to fuzz"},
                            "payloads":   {"type": "array", "items": {"type": "string"}, "description": "Payload list (max 30)"},
                            "method":     {"type": "string", "default": "GET"},
                            "body_type":  {"type": "string", "description": "params|data", "default": "params"},
                            "oracle":     {"type": "string", "description": "diff|error|time|any", "default": "any"},
                            "baseline":   {"type": "string", "description": "Baseline value", "default": "tsecagent_baseline"},
                            "session":    {"type": "string", "description": "Named session"},
                            "extra":      {"type": "object", "description": "Other fixed parameters"},
                            "delay":      {"type": "number", "description": "Delay between requests (s)", "default": 0}
                        },
                        "required": ["url", "param", "payloads"]
                    }
                ),
                types.Tool(
                    name="http_history",
                    description=(
                        "只读查询 Caido 历史流量（本地工程库，不需要 token/GraphQL）。"
                        "返回最近请求的 id/时间/方法/url/状态码/长度，可按 host/method/status/path 过滤；"
                        "拿到 id 后用 http_history_detail 取原始报文。"
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "limit":         {"type": "integer", "default": 20, "description": "返回条数，最大 200"},
                            "host":          {"type": "string", "description": "主机名包含匹配"},
                            "method":        {"type": "string", "description": "GET/POST/..."},
                            "status":        {"type": "integer", "description": "响应状态码"},
                            "path_contains": {"type": "string", "description": "路径包含匹配"},
                            "since_minutes": {"type": "integer", "description": "只看最近 N 分钟"},
                        },
                    },
                ),
                types.Tool(
                    name="http_history_detail",
                    description=(
                        "按 id 取 Caido 历史请求的原始请求/响应报文（含请求头、Cookie、响应头与正文前 20000 字符），"
                        "用于把真实交互作为证据引用。"
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "id": {"type": "integer", "description": "http_history 返回的 id"},
                            "include_body": {"type": "boolean", "default": True},
                        },
                        "required": ["id"],
                    },
                ),
                types.Tool(
                    name="http_surface",
                    description=(
                        "结构化测绘任意 URL：首页指纹（title/generator/Server/Cookie）、同源入口、"
                        "表单与参数、m= 动作路由（actions：url/m/f/params）、m= 模块、以及软 404 判定"
                        "（任意路径都回首页时 200 不等于存在）。depth=1 会再抓少量同源入口补全表单与动作。"
                        "传 session=登录时用的同名会话可测绘认证后的后台/会员页面（Cookie 自动复用）。"
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "url":       {"type": "string", "description": "Absolute URL"},
                            "depth":     {"type": "integer", "default": 1, "description": "0=只看首页，1=再抓同源入口"},
                            "max_pages": {"type": "integer", "default": 6, "description": "depth=1 时最多抓几个入口"},
                            "session":   {"type": "string", "description": "Named session（复用登录 Cookie）"},
                            "headers":   {"type": "object", "description": "Extra request headers"},
                        },
                        "required": ["url"],
                    },
                ),
                types.Tool(
                    name="filter_profile",
                    description=(
                        "过滤器/WAF 指纹：对同一参数依次灌入多组语法族（引号、布尔、注释、编码、模板），"
                        "输出 被拦/放行/变化 矩阵与基线，用于判断\"什么被拦、什么放行\"，再设计绕过。"
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "url":       {"type": "string", "description": "Absolute URL"},
                            "param":     {"type": "string", "description": "Parameter name"},
                            "method":    {"type": "string", "default": "GET"},
                            "body_type": {"type": "string", "default": "params", "description": "params|data"},
                            "payloads":  {"type": "array", "items": {"type": "string"}, "description": "Custom payload list (max 20)"},
                            "session":   {"type": "string", "description": "Named session"},
                            "delay":     {"type": "number", "default": 0.2},
                        },
                        "required": ["url", "param"],
                    },
                ),
                types.Tool(
                    name="known_chain",
                    description=(
                        "查询离线已知攻击链情报（不发请求）：给产品或版本，返回链名/前提/入口/sink/需要的证据/置信度。"
                        "用它把\"版本识别\"接上\"链路假设\"；每条都必须在现场验证，不能当结论。"
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "product": {"type": "string", "description": "产品名（如 chanzhi / yzmcms / wordpress）"},
                            "version": {"type": "string", "description": "版本号，可空"},
                            "limit":   {"type": "integer", "default": 5},
                        },
                        "required": ["product"],
                    },
                ),
                # 知识库工具
                types.Tool(
                    name="knowledge_search",
                    description=(
                        "Search penetration testing knowledge base. "
                        "category options: "
                        "payloads/PayloadsAllTheThings (attack payloads & exploits), "
                        "howtohunt/HowToHunt (bug hunting methodology), "
                        "experience (past successful STE experiences), "
                        "general (general security knowledge), "
                        "task_memory (current task findings). "
                        "Leave category empty to search all sources."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "query":    {"type": "string",  "description": "Search query or natural language description"},
                            "category": {"type": "string",  "description": "Knowledge category (see description)"},
                            "limit":    {"type": "integer", "description": "Maximum results", "default": 5}
                        },
                        "required": ["query"]
                    }
                ),
                types.Tool(
                    name="knowledge_get_detail",
                    description="Get full content of a knowledge entry by its ID from search results",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "entry_id": {"type": "string", "description": "Entry ID from knowledge_search results"}
                        },
                        "required": ["entry_id"]
                    }
                ),
                types.Tool(
                    name="knowledge_save",
                    description=(
                        "Save a finding, experience, or insight to the dynamic knowledge base. "
                        "Use this to persist what you learned during the current task so future tasks can benefit."
                    ),
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "content":  {"type": "string", "description": "Knowledge content (Markdown supported)"},
                            "title":    {"type": "string", "description": "Short descriptive title"},
                            "category": {"type": "string", "description": "experience | general | task_memory", "default": "experience"},
                            "tags":     {"type": "array",  "items": {"type": "string"}, "description": "Optional tags for filtering"}
                        },
                        "required": ["content", "title"]
                    }
                ),
            ]

        @self.server.call_tool()
        async def handle_call_tool(
                name: str,
                arguments: dict
        ) -> list[types.TextContent]:
            """处理工具调用请求"""

            # 1. 防沉迷检查
            is_looping, warning = self.anti_addiction.check_and_record({
                "tool": name,
                "arguments": arguments
            })
            if is_looping:
                return [types.TextContent(
                    type="text",
                    text=warning
                )]

            # 2. 路由到对应执行器
            executor_map = {
                "execute_python": self._execute_python,
                "execute_shell": self._execute_shell,
                "browser_navigate": self._browser_navigate,
                "browser_execute_js": self._browser_execute_js,
                "browser_get_content": self._browser_get_content,
                "browser_screenshot": self._browser_screenshot,
                "http_request": self._http_request,
                "http_fuzz": self._http_fuzz,
                "http_history": self._http_history,
                "http_history_detail": self._http_history_detail,
                "http_surface": self._http_surface,
                "filter_profile": self._filter_profile,
                "known_chain": self._known_chain,
                "knowledge_search": self._knowledge_search,
                "knowledge_get_detail": self._knowledge_get_detail,
                "knowledge_save": self._knowledge_save,
            }

            executor = executor_map.get(name)
            if not executor:
                return [types.TextContent(
                    type="text",
                    text=f"Unknown tool: {name}"
                )]

            # 3. 执行工具（带重试和超时）
            result = await self._execute_with_meta(executor, name, arguments)

            # 4. 失败归因（如果失败）
            if not result.get("success"):
                attribution = self.failure_attributor.attribute(
                    tool_name=name,
                    arguments=arguments,
                    error=result.get("error", ""),
                    output=result.get("output", "")
                )
                result["attribution"] = attribution

            # 5. 返回标准化结果
            return [types.TextContent(
                type="text",
                text=json.dumps(result, indent=2, ensure_ascii=False)
            )]

    async def _execute_with_meta(self, executor: Callable, tool_name: str, arguments: dict) -> dict:
        """使用 Meta-Tooling 层执行工具"""
        meta_executor = MetaToolExecutor({tool_name: executor})
        task = {"tool": tool_name, "arguments": arguments}
        return await meta_executor.execute(task)

    async def _execute_python(self, code: str, timeout: int = 120, session_id: str = None) -> dict:
        """执行 Python 代码"""
        return await self.python_executor.execute(code, timeout, session_id)

    async def _execute_shell(self, command: str, working_dir: str = None, timeout: int = 300, session_id: str = None) -> dict:
        """执行 Shell 命令"""
        return await self.terminal_executor.execute(command, working_dir, timeout, session_id)

    async def _browser_navigate(self, url: str, wait_ms: int = 2000, session_id: str = "default") -> dict:
        """浏览器导航"""
        return await self.browser_executor.navigate(url, wait_ms, session_id)

    async def _browser_execute_js(self, code: str = None, script: str = None, timeout: int = 30, session_id: str = "default") -> dict:
        """执行 JavaScript"""
        return await self.browser_executor.execute_js(code=code, script=script, timeout=timeout, session_id=session_id)

    async def _browser_get_content(self, session_id: str = "default") -> dict:
        """获取页面 HTML 源码"""
        return await self.browser_executor.get_content(session_id)

    async def _browser_screenshot(self, full_page: bool = False, session_id: str = "default") -> dict:
        """截图当前页面"""
        return await self.browser_executor.screenshot(full_page, session_id)

    async def _http_request(self, method: str, url: str, params: dict = None,
                            headers: dict = None, data: dict = None, json: dict = None,
                            body: str = None, session: str = None, follow: bool = None,
                            timeout: float = None, label: str = "") -> dict:
        """http_request 工具：走 SDK，证据自动落盘。"""
        import asyncio
        from functools import partial

        client = self.python_executor.http
        fn = partial(
            client.request, method, url,
            params=params, headers=headers, data=data, json_body=json,
            content=body, session=session, follow=follow, timeout=timeout, label=label,
        )
        return await asyncio.get_running_loop().run_in_executor(None, fn)

    async def _http_fuzz(self, url: str, param: str, payloads: list,
                         method: str = "GET", body_type: str = "params",
                         oracle: str = "any", baseline: str = "tsecagent_baseline",
                         session: str = None, extra: dict = None, delay: float = 0) -> dict:
        """http_fuzz 工具：批量投 payload + oracle 判定。"""
        import asyncio
        from functools import partial

        client = self.python_executor.http
        fn = partial(
            client.fuzz, url, param, payloads,
            method=method, body_type=body_type, oracle=oracle, baseline=baseline,
            session=session, extra_params=extra, delay=delay,
        )
        return await asyncio.get_running_loop().run_in_executor(None, fn)

    async def _http_history(self, limit: int = 20, host: str = "",
                            method: str = "", status: int = None,
                            path_contains: str = "", since_minutes: int = None) -> dict:
        """http_history 工具：只读列 Caido 历史流量。"""
        import asyncio
        from functools import partial

        fn = partial(
            self.python_executor.caido.recent,
            limit=limit, host=host, method=method, status=status,
            path_contains=path_contains, since_minutes=since_minutes,
        )
        rows = await asyncio.get_running_loop().run_in_executor(None, fn)
        return {"count": len(rows), "requests": rows}

    async def _http_history_detail(self, id: int, include_body: bool = True) -> dict:
        """http_history_detail 工具：取原始请求/响应报文。"""
        import asyncio
        from functools import partial

        fn = partial(self.python_executor.caido.get, id, include_body=include_body)
        return await asyncio.get_running_loop().run_in_executor(None, fn)

    async def _http_surface(self, url: str, depth: int = 1, max_pages: int = 6,
                            session: str = None, headers: dict = None) -> dict:
        """http_surface 工具：结构化测绘（入口/表单/动作/参数/软404）。"""
        import asyncio
        from functools import partial

        fn = partial(self.python_executor.http.surface, url, depth=depth,
                     max_pages=max_pages, session=session, headers=headers)
        return await asyncio.get_running_loop().run_in_executor(None, fn)

    async def _filter_profile(self, url: str, param: str, method: str = "GET",
                              body_type: str = "params", payloads: list = None,
                              session: str = None, delay: float = 0.2) -> dict:
        """filter_profile 工具：被拦/放行矩阵。"""
        import asyncio
        from functools import partial

        fn = partial(
            self.python_executor.http.filter_profile, url, param, method=method,
            body_type=body_type, payloads=payloads, session=session, delay=delay,
        )
        return await asyncio.get_running_loop().run_in_executor(None, fn)

    async def _known_chain(self, product: str, version: str = "", limit: int = 5) -> dict:
        """known_chain 工具：离线已知链情报（不发请求）。"""
        import asyncio
        from functools import partial

        from ..knowledge.known_chains import lookup

        fn = partial(lookup, product, version=version, limit=limit)
        return await asyncio.get_running_loop().run_in_executor(None, fn)

    async def _knowledge_search(self, query: str, category: str = None, limit: int = 5) -> dict:
        """搜索知识库"""
        return await self.knowledge_executor.search(query, category, limit)

    async def _knowledge_get_detail(self, entry_id: str) -> dict:
        """获取知识条目详情"""
        return await self.knowledge_executor.get_detail(entry_id)

    async def _knowledge_save(self, content: str, title: str = "", category: str = "experience", tags: list = None) -> dict:
        """保存知识到动态知识库"""
        return await self.knowledge_executor.save(content, title, category, tags)

    async def run(self):
        """启动 MCP 服务器"""
        async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream,
                write_stream,
                InitializationOptions(
                    server_name="mcp-tool-server",
                    server_version="1.0.0",
                    capabilities=self.server.get_capabilities(
                        notification_options=NotificationOptions(),
                        experimental_capabilities={},
                    ),
                ),
            )