#!/usr/bin/env python3
"""
DeepAgent 启动脚本

用法:
    python run_agent.py --goal "对 http://target.com 进行渗透测试"
    python run_agent.py --goal "..." --thread-id pentest_01
    python run_agent.py --check              # 仅健康检查，不执行任务
    python run_agent.py --stream --goal "..." # 流式输出每轮节点状态
    python run_agent.py --max-iter 20 --goal "..."

健康检查说明:
    [✓] OK   — 组件正常
    [!] WARN — 可选组件不可用，任务仍可运行
    [✗] FAIL — 关键组件故障，阻断启动
    [?] SKIP — 依赖未安装，跳过
"""

import argparse
import asyncio
import os
import platform
import sys
import time

# Windows GBK 控制台兼容：健康检查输出含 ✓/✗ 等符号，强制 UTF-8 输出避免 UnicodeEncodeError
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# 将 deepagent 的父目录（langGraph/）加入 sys.path，使 `import deepagent` 可用
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# 优先加载 .env（override=True：.env 中的值覆盖系统环境变量，避免残留旧配置干扰）
try:
    from dotenv import load_dotenv
    _env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    load_dotenv(_env_path, override=True)
except ImportError:
    pass  # python-dotenv 未安装时直接使用系统环境变量

# 关闭 ChromaDB 匿名遥测：
#   1. 环境变量方式（chromadb 0.4 及以下读取）
os.environ["ANONYMIZED_TELEMETRY"] = "false"
#   2. 直接静默 posthog logger（版本不兼容时的兜底，不依赖 chromadb 内部逻辑）
import logging as _logging
_logging.getLogger("chromadb.telemetry.product.posthog").setLevel(_logging.CRITICAL)

import structlog

# ──────────────────────────────────────────────────────────────
# 健康检查数据结构
# ──────────────────────────────────────────────────────────────

class _Status:
    OK   = "OK  "
    WARN = "WARN"
    FAIL = "FAIL"
    SKIP = "SKIP"


class CheckResult:
    def __init__(
        self,
        status: str,
        name: str,
        detail: str = "",
        elapsed: float = 0.0,
        critical: bool = False,
    ):
        self.status   = status
        self.name     = name
        self.detail   = detail
        self.elapsed  = elapsed
        self.critical = critical   # FAIL 时是否阻断启动

    def __str__(self) -> str:
        icons = {
            _Status.OK:   "✓",
            _Status.WARN: "!",
            _Status.FAIL: "✗",
            _Status.SKIP: "?",
        }
        icon    = icons.get(self.status.strip(), "?")
        ms_str  = f" ({self.elapsed * 1000:.0f}ms)" if self.elapsed > 0.01 else ""
        name_w  = f"{self.name:<26}"
        detail  = f"  {self.detail}" if self.detail else ""
        return f"  [{icon}] {name_w} {self.status.strip()}{ms_str}{detail}"


# ──────────────────────────────────────────────────────────────
# LLM 构建
# ──────────────────────────────────────────────────────────────

def _build_llm():
    """从环境变量构建 LangChain Chat 模型（按 LLM_PROVIDER 选 Anthropic / OpenAI 兼容）。

    优先级:
      Provider → LLM_PROVIDER（默认 anthropic；openai 覆盖所有 OpenAI 兼容端点）
      API Key  → LLM_API_KEY > ANTHROPIC_API_KEY > ANTHROPIC_AUTH_TOKEN
      Base URL → LLM_BASE_URL > ANTHROPIC_BASE_URL（支持中转代理）
    """
    # strip() + 去掉可能由 linter 加入的引号
    def _clean(val: str) -> str:
        return (val or "").strip().strip("'\"")

    provider  = (_clean(os.getenv("LLM_PROVIDER", "anthropic")) or "anthropic").lower()
    api_key   = _clean(os.getenv("LLM_API_KEY", "")) or _clean(os.getenv("ANTHROPIC_API_KEY", "")) or _clean(os.getenv("ANTHROPIC_AUTH_TOKEN", ""))
    base_url  = _clean(os.getenv("LLM_BASE_URL", "")) or _clean(os.getenv("ANTHROPIC_BASE_URL", ""))
    model     = os.getenv("LLM_MODEL",       "claude-sonnet-4-6")
    temp      = float(os.getenv("LLM_TEMPERATURE", "0.7"))
    max_tok   = int(os.getenv("LLM_MAX_TOKENS",    "25000"))
    streaming  = os.getenv("LLM_STREAMING", "true").lower() in ("1", "true", "yes")

    if provider == "openai":
        # OpenAI 兼容端点：OpenAI 本家 + DeepSeek/Qwen/GLM/Kimi/Yi/MiniMax/Doubao/Baichuan/Gemini/xAI
        from langchain_openai import ChatOpenAI
        if not base_url:
            base_url = "https://api.openai.com/v1"
        return ChatOpenAI(
            model=model,
            api_key=api_key,
            base_url=base_url,
            temperature=temp,
            max_tokens=max_tok,
            streaming=streaming,
            timeout=120,
        ), model

    # 默认 anthropic（原生 Anthropic SDK）
    from langchain_anthropic import ChatAnthropic
    if not base_url:
        base_url = "https://api.anthropic.com"
    return ChatAnthropic(
        model=model,
        anthropic_api_key=api_key,
        anthropic_api_url=base_url,
        temperature=temp,
        max_tokens=max_tok,
        streaming=streaming,
        timeout=120,
    ), model


# ──────────────────────────────────────────────────────────────
# 各组件健康检查
# ──────────────────────────────────────────────────────────────

async def _check_llm(llm) -> CheckResult:
    t = time.monotonic()
    try:
        resp = await asyncio.wait_for(
            llm.ainvoke("Reply with one word: OK"),
            timeout=60,
        )
        # 兼容新版本返回 dict 和旧版本返回 AIMessage
        if isinstance(resp, dict):
            content = resp.get("content", str(resp))
        else:
            content = resp.content if hasattr(resp, "content") else str(resp)
        # content 可能是 list[dict]（Anthropic API 返回格式）
        if isinstance(content, list):
            content = " ".join(
                item.get("text", "") for item in content if isinstance(item, dict) and item.get("type") == "text"
            ) or str(content)
        content = str(content).strip()[:40]
        return CheckResult(_Status.OK, "LLM", content, time.monotonic() - t, critical=True)
    except asyncio.TimeoutError:
        return CheckResult(_Status.FAIL, "LLM", "请求超时（>60s），检查 LLM_BASE_URL / 网络", time.monotonic() - t, critical=True)
    except Exception as e:
        return CheckResult(_Status.FAIL, "LLM", str(e)[:70], time.monotonic() - t, critical=True)


async def _check_python(executor) -> CheckResult:
    t = time.monotonic()
    try:
        r = await asyncio.wait_for(
            executor.execute("import sys; print(f'Python {sys.version_info.major}.{sys.version_info.minor}')", timeout=10),
            timeout=12,
        )
        elapsed = time.monotonic() - t
        if r.get("success"):
            return CheckResult(_Status.OK, "Python Executor", r.get("output", "").strip(), elapsed, critical=True)
        return CheckResult(_Status.FAIL, "Python Executor", r.get("error", "")[:60], elapsed, critical=True)
    except Exception as e:
        return CheckResult(_Status.FAIL, "Python Executor", str(e)[:60], time.monotonic() - t, critical=True)


async def _check_terminal(executor) -> CheckResult:
    t = time.monotonic()
    try:
        if sys.platform == "win32":
            # Windows PowerShell 无 uname，系统信息本地获取，会话只做冒烟
            r = await asyncio.wait_for(
                executor.execute("$PSVersionTable.PSVersion.Major", timeout=15),
                timeout=18,
            )
            sysinfo = f"Windows {platform.machine()}"
        else:
            r = await asyncio.wait_for(
                executor.execute("echo $(uname -s) $(uname -m)", timeout=10),
                timeout=12,
            )
            sysinfo = ""
        elapsed = time.monotonic() - t
        if r.get("success"):
            out = (r.get("stdout", r.get("output", "")) or "").strip()
            detail = sysinfo if not out or out.startswith("PS>") else f"{sysinfo} PS {out}".strip()
            return CheckResult(_Status.OK, "Terminal Executor", detail[:40], elapsed, critical=True)
        return CheckResult(_Status.FAIL, "Terminal Executor", r.get("error", "")[:60], elapsed, critical=True)
    except Exception as e:
        return CheckResult(_Status.FAIL, "Terminal Executor", str(e)[:60], time.monotonic() - t, critical=True)


async def _check_browser(_executor) -> CheckResult:
    t = time.monotonic()
    try:
        from playwright.async_api import async_playwright  # noqa: F401
        return CheckResult(_Status.OK, "Browser (Playwright)", "已安装，按需启动", time.monotonic() - t)
    except ImportError:
        return CheckResult(
            _Status.SKIP, "Browser (Playwright)",
            "pip install playwright && playwright install chromium",
            time.monotonic() - t,
        )
    except Exception as e:
        return CheckResult(_Status.WARN, "Browser (Playwright)", str(e)[:60], time.monotonic() - t)


def _http_request_tool(client):
    async def _call(method: str, url: str, params: dict = None, headers: dict = None,
                    data: dict = None, json: dict = None, body: str = None,
                    session: str = None, follow: bool = None, timeout: float = None,
                    label: str = "") -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(client.request, method, url, params=params, headers=headers,
                     data=data, json_body=json, content=body, session=session,
                     follow=follow, timeout=timeout, label=label)
        return await loop.run_in_executor(None, fn)
    return _call


def _http_history_tool(history):
    async def _call(limit: int = 20, host: str = "", method: str = "",
                    status: int = None, path_contains: str = "",
                    since_minutes: int = None) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(history.recent, limit=limit, host=host, method=method,
                     status=status, path_contains=path_contains,
                     since_minutes=since_minutes)
        rows = await loop.run_in_executor(None, fn)
        return {"count": len(rows), "requests": rows}
    return _call


def _http_history_detail_tool(history):
    async def _call(id: int, include_body: bool = True) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(history.get, id, include_body=include_body)
        return await loop.run_in_executor(None, fn)
    return _call


def _http_fuzz_tool(client):
    async def _call(url: str, param: str, payloads: list, method: str = "GET",
                    body_type: str = "params", oracle: str = "any",
                    baseline: str = "tsecagent_baseline", session: str = None,
                    extra: dict = None, delay: float = 0) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(client.fuzz, url, param, payloads, method=method,
                     body_type=body_type, oracle=oracle, baseline=baseline,
                     session=session, extra_params=extra, delay=delay)
        return await loop.run_in_executor(None, fn)
    return _call


async def _check_http(executor) -> CheckResult:
    """HTTP SDK 自检：探活可选代理，不通就标记为直连。"""
    start_t = time.time()
    client = executor.http
    target = client.proxy
    if not target:
        elapsed = time.time() - start_t
        return CheckResult(_Status.OK, "HTTP SDK", "直连（未配置代理）", elapsed)
    ok = probe_proxy(target)
    elapsed = time.time() - start_t
    if ok:
        return CheckResult(_Status.OK, "HTTP SDK", f"代理可用 {target}", elapsed)
    return CheckResult(_Status.WARN, "HTTP SDK", f"代理不可达 {target}，已回退直连", elapsed)


async def _check_knowledge(executor) -> CheckResult:
    t = time.monotonic()
    try:
        r = await asyncio.wait_for(executor.search("test", limit=1), timeout=15)
        elapsed = time.monotonic() - t
        if r.get("success") is not False:
            return CheckResult(_Status.OK, "Knowledge (ChromaDB)", "已就绪", elapsed)
        return CheckResult(_Status.WARN, "Knowledge (ChromaDB)", r.get("error", "")[:60], elapsed)
    except Exception as e:
        return CheckResult(_Status.WARN, "Knowledge (ChromaDB)", str(e)[:60], time.monotonic() - t)


async def _check_recon() -> CheckResult:
    t = time.monotonic()
    import shutil
    tools_ok   = [t_ for t_ in ("nmap",) if shutil.which(t_)]
    tools_dir  = [t_ for t_ in ("gobuster", "ffuf") if shutil.which(t_)]
    elapsed    = time.monotonic() - t

    found_all  = tools_ok + tools_dir
    if tools_ok and tools_dir:
        return CheckResult(_Status.OK, "Recon Tools", f"已安装: {', '.join(found_all)}", elapsed)
    if found_all:
        missing = ([] if tools_ok else ["nmap"]) + ([] if tools_dir else ["gobuster/ffuf"])
        return CheckResult(_Status.WARN, "Recon Tools", f"已安装: {', '.join(found_all)}  缺少: {', '.join(missing)}", elapsed)
    return CheckResult(_Status.WARN, "Recon Tools", "nmap / gobuster / ffuf 均未安装（apt install nmap gobuster）", elapsed)


async def run_all_checks(executors: dict, llm) -> list[CheckResult]:
    """并发执行所有健康检查，返回有序结果列表。"""
    results = await asyncio.gather(
        _check_llm(llm),
        _check_python(executors["python"]),
        _check_terminal(executors["terminal"]),
        _check_browser(executors["browser"]),
        _check_http(executors["python"]),
        _check_knowledge(executors["knowledge"]),
        _check_recon(),
        return_exceptions=True,
    )
    out = []
    names = ["LLM", "Python Executor", "Terminal Executor",
             "Browser", "HTTP SDK", "Knowledge", "Recon"]
    for i, r in enumerate(results):
        if isinstance(r, BaseException):
            out.append(CheckResult(_Status.FAIL, names[i], str(r)[:70]))
        else:
            out.append(r)
    return out


# ──────────────────────────────────────────────────────────────
# 工具字典构建
# ──────────────────────────────────────────────────────────────

def _skill_get_tool():
    """skill_get：读技能手册，可选把步骤展开成本轮任务。"""
    async def _call(id: str = "", apply: bool = False, ctx: dict = None) -> dict:
        from deepagent import skill_lib
        sid = str(id or "").strip()
        out = skill_lib.describe(sid)
        if out.get("ok"):
            out["catalog"] = skill_lib.catalog(600)
            if apply:
                out["tasks"] = skill_lib.expand(sid, dict(ctx or {}))
        return out
    return _call


def _verify_session_tool(client):
    async def _call(url: str = "", session: str = "auth", candidates: list = None) -> dict:
        from deepagent import semantics
        loop = asyncio.get_running_loop()
        from functools import partial
        return await loop.run_in_executor(None, partial(
            semantics.verify_session, client, url, session or "auth",
            candidates=[str(c) for c in (candidates or [])] or None))
    return _call


def _enumerate_actions_tool(client):
    async def _call(url: str = "", session: str = "", follow: bool = True) -> dict:
        from deepagent import semantics
        loop = asyncio.get_running_loop()
        from functools import partial
        return await loop.run_in_executor(None, partial(
            semantics.enumerate_actions, client, url, session or "", follow=bool(follow)))
    return _call


def _http_surface_tool(client):
    async def _call(url: str, depth: int = 1, max_pages: int = 6) -> dict:
        import asyncio
        from functools import partial
        return await asyncio.get_running_loop().run_in_executor(
            None, partial(client.surface, url, depth=depth, max_pages=max_pages))
    return _call


def _param_discover_tool(client):
    """参数发现：对已知端点探测隐藏参数（GET/POST），并从页面/JS 收集候选名。"""
    async def _call(url: str, method: str = "GET", session: str = None,
                    extra_names: list = None, max_candidates: int = 48) -> dict:
        from deepagent import param_discover
        import asyncio
        from functools import partial
        return await asyncio.get_running_loop().run_in_executor(
            None, partial(param_discover.discover, client, url,
                          method=str(method or "GET"), session=str(session or ""),
                          extra_names=list(extra_names or []),
                          max_candidates=int(max_candidates or 48)))
    return _call


def _probe_param_tool(client):
    """参数编码变体矩阵：明文/urlencode/base64/hex/序列化逐个试。"""
    async def _call(url: str, param: str, value: str = "", method: str = "GET",
                    session: str = None, extra: dict = None,
                    baseline_len: int = 0, max_variants: int = 8,
                    raw: str = "", baseline_raw: str = "") -> dict:
        from deepagent import param_probe
        import asyncio
        from functools import partial
        if str(raw or "").strip():
            fn = partial(param_probe.probe_raw, raw, param, value,
                         baseline_raw=str(baseline_raw or ""),
                         max_variants=int(max_variants or 8))
        else:
            fn = partial(param_probe.probe, client, url, param, value or "",
                         method=method, session=session or "", extra=extra,
                         baseline_len=int(baseline_len or 0),
                         max_variants=int(max_variants or 8))
        return await asyncio.get_running_loop().run_in_executor(None, fn)
    return _call


def _caido_replay_tool(client):
    """用 Caido 原文重放（可字面替换字段），保留 Cookie/CSRF/编码。"""
    async def _call(url: str, raw: str = "", replace_from: str = "",
                    replace_to: str = "", method: str = "", since_minutes: int = 240,
                    direct: bool = False, timeout: float = 25.0) -> dict:
        from deepagent import caido_replay
        import asyncio
        from functools import partial
        rules = [(replace_from, replace_to)] if replace_from else []
        return await asyncio.get_running_loop().run_in_executor(
            None, partial(caido_replay.replay, url, raw=str(raw or ""),
                          replace=rules, method=str(method or ""),
                          since_minutes=int(since_minutes or 240),
                          direct=bool(direct), timeout=float(timeout or 25.0)))
    return _call


def _flow_query_tool():
    """查 Caido 真实流量，并把响应解析成事实入库（认证态/兜底页基线/参数名/错误签名）。"""
    async def _call(path_contains: str = "", method: str = "", status: int = 0,
                    host: str = "", limit: int = 10, since_minutes: int = 0,
                    with_raw: bool = False) -> dict:
        from deepagent import caido_facts
        from deepagent.mcp.executors.caido_history import CaidoHistory
        import asyncio

        def _sync() -> dict:
            hist = CaidoHistory()
            rows = hist.recent(limit=max(1, min(int(limit or 10), 40)), host=host,
                               method=method, status=int(status or 0) or None,
                               path_contains=path_contains,
                               since_minutes=int(since_minutes or 0) or None)
            if not rows:
                return {"ok": True, "flows": [], "facts": [], "probe": "没有匹配的 Caido 流量"}
            flows = []
            for row in rows:
                raw = hist.get(int(row["id"])) if (with_raw or len(rows) <= 6) else {}
                flows.append(caido_facts.parse_raw_pair(
                    str((raw or {}).get("request") or ""),
                    str((raw or {}).get("response") or ""), flow_id=row.get("id")))
            store = caido_facts.for_session()
            added = store.ingest_flows(flows)
            store.save()
            return {"ok": True, "flows": rows[:12],
                    "facts": [f.to_dict() for f in store.all()[:12]],
                    "facts_added": added,
                    "probe": f"查到 {len(flows)} 条流量，新增 {added} 条事实"}
        return await asyncio.get_running_loop().run_in_executor(None, _sync)
    return _call


def _response_diff_tool(client):
    """一次比较同一入口的多形态响应，给出哪种编码/路径有效。"""
    async def _call(url: str = "", param: str = "", variants: list = None,
                    method: str = "GET", session: str = "", tolerance: int = -1,
                    max_variants: int = 8, timeout: float = 15.0) -> dict:
        from deepagent import response_diff
        import asyncio
        from functools import partial
        out = await asyncio.get_running_loop().run_in_executor(
            None, partial(response_diff.run, client, url,
                          [str(v) for v in (variants or [])] or None,
                          param=str(param or ""), method=str(method or "GET"),
                          session=str(session or ""), timeout=float(timeout or 15.0),
                          tolerance=int(tolerance) if int(tolerance) >= 0 else None,
                          max_variants=int(max_variants or 8)))
        if isinstance(out, dict):
            out["render"] = response_diff.render(out)
        return out
    return _call




def _login_session_tool(client):
    """login_session：登录并用「新 Cookie + 受保护页 200」判定会话是否真的建立。"""
    async def _call(login_url: str = "", user: str = "", password: str = "",
                    session: str = "auth", verify_url: str = "",
                    user_field: str = "", pass_field: str = "") -> dict:
        from deepagent import session_login
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(session_login.login, client,
                     login_url=str(login_url or ""), user=str(user or ""),
                     password=str(password or ""), session=str(session or "auth"),
                     verify_url=str(verify_url or ""),
                     user_field=str(user_field or ""), pass_field=str(pass_field or ""))
        return await loop.run_in_executor(None, fn)
    return _call


def _inject_tool(client, kind: str):
    """注入类确证工具工厂：cmdi / ssti / xss / redirect（显式签名，MetaExecutor 会按签名过滤）。"""
    from deepagent import confirm as _confirm

    async def _call(url: str = "", param: str = "", value: str = "1",
                    method: str = "GET", session: str = "") -> dict:
        import asyncio
        from functools import partial
        fn_map = {
            "cmdi": _confirm.confirm_cmdi,
            "ssti": _confirm.confirm_ssti,
            "xss": _confirm.confirm_xss,
            "redirect": _confirm.confirm_redirect,
        }
        fn = partial(fn_map[kind], client, str(url or ""), str(param or ""),
                     method=str(method or "GET"), session=str(session or ""))
        out = await asyncio.get_running_loop().run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = _confirm.render(out)
        return out
    return _call


def _ssrf_tool(client):
    """SSRF 确证：参数改成内网/回连地址，响应必须出现回连标记。"""
    async def _call(url: str = "", param: str = "", probe_url: str = "",
                    method: str = "GET", session: str = "") -> dict:
        import asyncio
        from functools import partial
        from deepagent import confirm as _confirm
        probes = [("自定义回连", probe_url.strip())] if probe_url.strip() else None
        fn = partial(_confirm.confirm_ssrf, client, str(url or ""), str(param or ""),
                     probes=probes, method=str(method or "GET"), session=str(session or ""))
        out = await asyncio.get_running_loop().run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = _confirm.render(out)
        return out
    return _call


def _xxe_tool(client):
    """XXE 确证：外部实体读 /etc/passwd 或 win.ini，回显文件内容才算确认。"""
    async def _call(url: str = "", param: str = "xml", body: str = "",
                    method: str = "POST", session: str = "") -> dict:
        import asyncio
        from functools import partial
        from deepagent import confirm as _confirm
        fn = partial(_confirm.confirm_xxe, client, str(url or ""), param=str(param or "xml"),
                     body=str(body or ""), method=str(method or "POST"), session=str(session or ""))
        out = await asyncio.get_running_loop().run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = _confirm.render(out)
        return out
    return _call


def _jwt_tool(client):
    """JWT 弱校验确证：alg=none 重签后访问受保护页成功才确认。"""
    async def _call(url: str = "", token: str = "", header: str = "Authorization",
                    scheme: str = "Bearer ", protected_url: str = "",
                    session: str = "") -> dict:
        import asyncio
        from functools import partial
        from deepagent import confirm as _confirm
        fn = partial(_confirm.confirm_jwt, client, str(url or ""), str(token or ""),
                     header=str(header or "Authorization"),
                     scheme=str(scheme if scheme is not None else "Bearer "),
                     protected_url=str(protected_url or ""), session=str(session or ""))
        out = await asyncio.get_running_loop().run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = _confirm.render(out)
        return out
    return _call


def _gadget_scan_tool():
    """gadget_scan（run_agent 版）：扫源码里的 POP gadget 候选，只读。"""

    async def _call(root: str = "", limit: int = 8, command: str = "id",
                    paths: list = None, language: str = "auto") -> dict:
        import asyncio
        from functools import partial
        from deepagent import gadget as _gadget
        return await asyncio.get_running_loop().run_in_executor(
            None, partial(_gadget.scan, str(root or ""),
                          limit=int(limit or 8), command=str(command or "id"),
                          paths=[str(p) for p in (paths or []) if str(p)],
                          language=str(language or "auto")))

    return _call


def _code_audit_scan_tool():
    """code_audit_scan（run_agent 版）：审计本地源码里的 PHP/Python 危险 sink，只读。"""

    async def _call(root: str = "", limit: int = 12, paths: list = None,
                    languages: list = None) -> dict:
        import asyncio
        from functools import partial
        from deepagent import audit as _audit
        return await asyncio.get_running_loop().run_in_executor(
            None, partial(_audit.scan, str(root or ""), limit=int(limit or 12),
                          paths=[str(p) for p in (paths or []) if str(p)],
                          languages=[str(x) for x in (languages or []) if str(x)] or None))

    return _call


def _list_subagent_skills_tool():
    """list_subagent_skills（run_agent 版）：列出可派发的动态子代理技能。"""

    def _call() -> dict:
        from deepagent.subagents import skill_registry as _skills
        rows = _skills.load_all()
        return {"ok": True,
                "skills": [{"name": s["name"], "description": s["description"],
                            "tools": s.get("tools") or []} for s in rows],
                "render": _skills.catalog() or "没有可用技能"}

    return _call


def _confirm_tool(client, kind: str):
    """确证工具工厂（run_agent 版）：返回 confirmed/refuted/inconclusive + 证据。

    参数必须写成显式签名——MetaExecutor 按签名过滤参数，`**kw` 会让参数全被丢掉。
    """
    from deepagent import confirm as _confirm

    async def _call(url: str = "", param: str = "", value: str = "/flag",
                    method: str = "GET", session: str = "", session_auth: str = "auth",
                    session_anon: str = "", field: str = "file",
                    write_url: str = "", write_param: str = "data",
                    payload: str = "", mode: str = "object",
                    marker: str = "", username: str = "",
                    password: str = "", login_url: str = "",
                    freeze: bool = False) -> dict:
        import asyncio
        from functools import partial
        if kind == "file_read":
            fn = partial(_confirm.confirm_file_read, client, str(url or ""),
                         str(param or ""), str(value or "/flag"),
                         method=str(method or "GET"), session=str(session or ""))
        elif kind == "deser":
            fn = partial(_confirm.confirm_deser, client, str(url or ""),
                         str(param or ""), write_url=str(write_url or ""),
                         write_param=str(write_param or "data"),
                         method=str(method or "POST"), session=str(session or ""),
                         payload=str(payload or ""), mode=str(mode or "object"),
                         marker=str(marker or ""),
                         username=str(username or ""), password=str(password or ""),
                         login_url=str(login_url or ""), freeze=bool(freeze))
        elif kind == "sqli":
            fn = partial(_confirm.confirm_sqli, client, str(url or ""),
                         str(param or ""), method=str(method or "GET"),
                         session=str(session or ""))
        elif kind == "idor":
            fn = partial(_confirm.confirm_idor, client, str(url or ""),
                         str(param or "id"), method=str(method or "GET"),
                         session_auth=str(session_auth or "auth"),
                         session_anon=str(session_anon or ""))
        else:
            fn = partial(_confirm.confirm_upload, client, str(url or ""),
                         field=str(field or "file"), method=str(method or "POST"),
                         session=str(session or ""))
        out = await asyncio.get_running_loop().run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = _confirm.render(out)
        return out
    return _call


def _cred_spray_tool(client):
    """弱口令/字典爆破：产品默认口令 → 小字典 → 中字典，命中/锁定即停。"""
    async def _call(url: str = "", mode: str = "small", product: str = "",
                    max_attempts: int = 50, delay: float = 0.4,
                    session: str = "cred_spray") -> dict:
        import asyncio
        from functools import partial
        from deepagent import cred_spray

        def _run() -> dict:
            surface = {}
            if url:
                try:
                    res = client.surface(url, depth=1, max_pages=3) or {}
                    surface = {
                        "target": url,
                        "forms": [f for f in (res.get("forms") or []) if isinstance(f, dict)],
                        "routes": [{"url": str(e.get("url") or ""), "method": "GET"}
                                   for e in (res.get("verified_entries") or []) if isinstance(e, dict)],
                        "actions": list(res.get("actions") or []),
                    }
                except Exception:  # noqa: BLE001
                    surface = {}
            if not surface or not (surface.get("forms") or surface.get("routes")):
                surface = {"target": url,
                           "routes": [{"url": url, "method": "GET"}] if url else [],
                           "forms": []}
            return cred_spray.spray_surface(
                client, surface, mode=mode, product=product,
                delay=max(0.0, float(delay or 0.4)),
                max_attempts=int(max_attempts or 50), session=session or "cred_spray",
            )

        return await asyncio.get_running_loop().run_in_executor(None, _run)
    return _call


def _webshell_exec_tool(client):
    """webshell_exec：在已落地的 webshell 上执行命令（授权范围内使用）。"""
    async def _call(url: str, cmd: str = "id", param: str = "cmd",
                    method: str = "GET", session: str = "", timeout: float = 20) -> dict:
        import asyncio
        from functools import partial
        from urllib.parse import quote

        def _run() -> dict:
            if (method or "GET").upper() == "POST":
                res = client.request("POST", url, data={param or "cmd": cmd},
                                     session=session or None, timeout=timeout)
            else:
                sep = "&" if "?" in url else "?"
                res = client.request("GET", f"{url}{sep}{quote(param or 'cmd')}={quote(cmd)}",
                                     session=session or None, timeout=timeout)
            out = dict(res or {})
            out["cmd"] = cmd
            out["output"] = str(out.get("text") or "")[:4000]
            return out

        return await asyncio.get_running_loop().run_in_executor(None, partial(_run))
    return _call


def _framework_probe_tool(client):
    """框架专属目录探测：识别框架后只打它的特征路径（不是通用字典盲扫）。"""
    async def _call(url: str = "", product: str = "", max_paths: int = 24) -> dict:
        import asyncio
        from functools import partial
        from deepagent import framework_paths as fp

        def _run() -> dict:
            from urllib.parse import urlparse
            import uuid

            home: dict = {}
            try:
                home = client.request("GET", url, follow=True, save=False,
                                      label="framework_detect") or {}
            except Exception:  # noqa: BLE001
                home = {}
            base = ""
            for cand in (str(home.get("final_url") or ""), url):
                p = urlparse(cand or "")
                if p.scheme and p.netloc:
                    base = f"{p.scheme}://{p.netloc}"
                    break
            base = base or url
            baseline = 0
            try:
                r0 = client.request("GET", f"{base}/__dsec_{uuid.uuid4().hex[:8]}__",
                                    follow=True, save=False, label="framework_soft404")
                if int(r0.get("status") or 0) == 200 and int(r0.get("len") or 0) > 0:
                    baseline = int(r0.get("len") or 0)
            except Exception:  # noqa: BLE001
                baseline = 0
            headers = home.get("headers") if isinstance(home.get("headers"), dict) else {}
            cookie_hdr = ""
            for k, v in (headers or {}).items():
                if str(k).lower() == "set-cookie":
                    cookie_hdr = v if isinstance(v, str) else "; ".join(str(x) for x in v)

            if product:
                r = fp.probe(client, base, product, max_paths=max_paths, delay=0.05,
                             session="fw", soft404_baseline=baseline)
                out = {
                    "ok": bool(r.get("ok")),
                    "products": [{"id": r.get("product"), "name": r.get("name"),
                                  "score": 0, "signals": ["manual"]}],
                    "probes": [r],
                    "hits": [{**h, "product": r.get("product"),
                              "product_name": r.get("name")} for h in (r.get("hits") or [])],
                    "forbidden": [{**h, "product": r.get("product"),
                                   "product_name": r.get("name")}
                                  for h in (r.get("forbidden") or [])],
                    "probe": r.get("probe") or "",
                    "stats": {**(r.get("stats") or {}), "products": 1,
                              "paths_tried": int((r.get("stats") or {}).get("tried") or 0)},
                }
            else:
                out = fp.detect_and_probe(
                    client, base, text=str(home.get("text") or ""), headers=headers,
                    cookies=cookie_hdr, server=str((headers or {}).get("server") or ""),
                    surface={"target": base, "routes": [],
                             "soft404": {"known": baseline > 0, "baseline": baseline,
                                         "note": "framework"}},
                    max_products=2, max_paths=max_paths, session="fw",
                )
            try:
                fp.record(url, out)
            except Exception:  # noqa: BLE001
                pass
            return out

        return await asyncio.get_running_loop().run_in_executor(None, _run)
    return _call


def _filter_profile_tool(client):
    async def _call(url: str, param: str, method: str = "GET", body_type: str = "params",
                    payloads: list = None, session: str = None, delay: float = 0.2) -> dict:
        import asyncio
        from functools import partial
        fn = partial(client.filter_profile, url, param, method=method, body_type=body_type,
                     payloads=payloads, session=session, delay=delay)
        return await asyncio.get_running_loop().run_in_executor(None, fn)
    return _call


def _web_search_tool():
    """网页搜索（公开资料检索）。"""
    from deepagent import websearch
    def tool(query: str, max_results: int = 5) -> dict:
        return websearch.search(query, max_results=max_results)
    return tool


def _think_tool():
    def _call(thought: str = "", next_step: str = "") -> dict:
        text = (thought or "").strip()
        if not text:
            return {"ok": False, "error": "thought 为空"}
        return {"ok": True, "thought": text[:1200],
                "next_step": (next_step or "").strip()[:400],
                "note": "已记录思考；下一步请直接调用工具验证。"}
    return _call


def _spawn_agent_tool():
    def _spawn(agent: str = "deser", goal: str = "", steps: list = None,
               success: str = "", parent: str = "", skills: list = None) -> dict:
        """派发一个子代理独立执行（有自己的轮次和预算）；goal 写清任务与验收标准；steps 可选，给出已拆好的具体工具调用（该代理工具集外的普通网关工具也会执行，未知工具和编排工具丢弃）；失败重派时 parent 填旧 spec id；skills 可选（先 list_subagent_skills 看清单，最多 5 个），给了就创建 LLM 驱动的动态代理。"""
        return {"ok": True, "spawned": True, "agent": (agent or "deser").strip(),
                "goal": goal or "", "skills": skills or [],
                "note": "已派发；用 wait_agents 查看进度"}
    return _spawn


def _wait_agents_tool():
    def _wait(agent: str = "") -> dict:
        """查看子代理会话状态：status/rounds/steps/findings/最近一步。"""
        return {"ok": True, "agents": [], "note": "由 executor 拦截读取 agent_sessions"}
    return _wait


def _finish_scan_tool():
    def _finish(summary: str = "") -> dict:
        """请求收尾：提交最终报告要点。"""
        return {"ok": True, "finished": True, "summary": summary or ""}
    return _finish


def _build_tools(executors: dict) -> dict:
    """将执行器方法映射为 DeepAgent 工具字典。"""
    py = executors["python"]
    sh = executors["terminal"]
    br = executors["browser"]
    kn = executors["knowledge"]

    return {
        # Python 沙箱
        "execute_python":       py.execute,
        # Shell 终端（持久 session）
        "execute_shell":        sh.execute,
        # 浏览器自动化
        "browser_navigate":     br.navigate,
        "browser_execute_js":   br.execute_js,
        "browser_get_content":  br.get_content,
        "browser_screenshot":   br.screenshot,
        # 代理流量分析
        "http_request":         _http_request_tool(executors["python"].http),
        "http_fuzz":            _http_fuzz_tool(executors["python"].http),
        "http_history":         _http_history_tool(executors["python"].caido),
        "http_history_detail":  _http_history_detail_tool(executors["python"].caido),
        "http_surface":         _http_surface_tool(executors["python"].http),
        "param_discover":       _param_discover_tool(executors["python"].http),
        "probe_param":          _probe_param_tool(executors["python"].http),
        "verify_session":       _verify_session_tool(executors["python"].http),
        "login_session":        _login_session_tool(executors["python"].http),
        "enumerate_actions":    _enumerate_actions_tool(executors["python"].http),
        "cred_spray":           _cred_spray_tool(executors["python"].http),
        "caido_replay":         _caido_replay_tool(executors["python"].http),
        "flow_query":           _flow_query_tool(),
        "response_diff":        _response_diff_tool(executors["python"].http),
        "skill_get":            _skill_get_tool(),
        "think":                _think_tool(),
        "gadget_scan":          _gadget_scan_tool(),
        "code_audit_scan":      _code_audit_scan_tool(),
        "spawn_agent":          _spawn_agent_tool(),
        "wait_agents":          _wait_agents_tool(),
        "finish_scan":          _finish_scan_tool(),
        "list_subagent_skills": _list_subagent_skills_tool(),
        "confirm_file_read":    _confirm_tool(executors["python"].http, "file_read"),
        "confirm_sqli":         _confirm_tool(executors["python"].http, "sqli"),
        "confirm_idor":         _confirm_tool(executors["python"].http, "idor"),
        "confirm_upload":       _confirm_tool(executors["python"].http, "upload"),
        "confirm_deser":        _confirm_tool(executors["python"].http, "deser"),
        "confirm_cmdi":         _inject_tool(executors["python"].http, "cmdi"),
        "confirm_ssti":         _inject_tool(executors["python"].http, "ssti"),
        "confirm_xss":          _inject_tool(executors["python"].http, "xss"),
        "confirm_redirect":     _inject_tool(executors["python"].http, "redirect"),
        "confirm_ssrf":         _ssrf_tool(executors["python"].http),
        "confirm_xxe":          _xxe_tool(executors["python"].http),
        "confirm_jwt":          _jwt_tool(executors["python"].http),
        "framework_probe":      _framework_probe_tool(executors["python"].http),
        "webshell_exec":        _webshell_exec_tool(executors["python"].http),
        "filter_profile":       _filter_profile_tool(executors["python"].http),
        "web_search":           _web_search_tool(),
        # 知识库
        "knowledge_search":     kn.search,
        "knowledge_get_detail": kn.get_detail,
        "knowledge_save":       kn.save,
    }


# ──────────────────────────────────────────────────────────────
# 主函数
# ──────────────────────────────────────────────────────────────

async def main() -> None:
    parser = argparse.ArgumentParser(
        description="DeepAgent 渗透测试 AI Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--goal",      type=str,  help="任务目标描述（不提供则进入交互输入）")
    parser.add_argument("--thread-id", type=str,  default="default", help="会话 ID，用于多任务隔离，默认 default")
    parser.add_argument("--check",     action="store_true", help="仅执行健康检查，不启动 Agent")
    parser.add_argument("--stream",    action="store_true", help="流式输出，逐节点打印状态（默认关）")
    parser.add_argument("--max-iter",  type=int,  default=50, help="最大迭代轮次，默认 50")
    parser.add_argument("--debug",     action="store_true", help="启用 DEBUG 日志")
    args = parser.parse_args()

    # ── 日志配置 ────────────────────────────────────────────
    import logging
    log_level = logging.DEBUG if args.debug else logging.INFO
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        level=log_level,
        stream=sys.stderr,
    )
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="%H:%M:%S"),
            structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty()),
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # ── Banner ────────────────────────────────────────────────
    print("=" * 62)
    print("  DeepAgent  —  渗透测试 AI Agent")
    print("  PER 架构 (Planner → Executor → Reflector)")
    print("=" * 62)

    # ── 加载配置 ─────────────────────────────────────────────
    from deepagent.mcp.config import load_config
    from deepagent.mcp.executors import probe_proxy
    config = load_config()

    # ── 构建 LLM ─────────────────────────────────────────────
    try:
        llm, model_name = _build_llm()
    except Exception as e:
        print(f"\n[✗] LLM 构建失败: {e}")
        print("    请检查 .env 中 LLM_PROVIDER / LLM_API_KEY（或 ANTHROPIC_API_KEY）/ LLM_BASE_URL")
        sys.exit(1)

    _provider = (os.getenv("LLM_PROVIDER") or "anthropic").strip().lower() or "anthropic"
    _base_url = os.getenv("LLM_BASE_URL") or os.getenv("ANTHROPIC_BASE_URL", "https://api.anthropic.com")
    _key = os.getenv("LLM_API_KEY") or os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN") or ""
    _key_masked = (_key[:6] + "***" + _key[-4:]) if len(_key) > 12 else ("***" if _key else "未设置")
    print(f"\n  Provider: {_provider}")
    print(f"  模型   : {model_name}")
    print(f"  接入点 : {_base_url}")
    print(f"  Key    : {_key_masked}")
    print(f"  代理   : {config['http'].get('proxy') or '未启用'}")
    print(f"  知识库 : {config['knowledge']['chroma_path']}")
    print(f"  线程ID : {args.thread_id}  最大轮次: {args.max_iter}")

    # ── 初始化执行器 ─────────────────────────────────────────
    from deepagent.mcp.executors import (
        PythonExecutor, TerminalExecutor, BrowserExecutor,
        KnowledgeExecutor,
    )
    executors = {
        "python":    PythonExecutor({**config["python"], "http": config["http"]}),
        "terminal":  TerminalExecutor(config["terminal"]),
        "browser":   BrowserExecutor(config["browser"]),
        "knowledge": KnowledgeExecutor(config["knowledge"]),
    }

    # ── 健康检查 ─────────────────────────────────────────────
    print("\n  健康检查 ...")
    t0 = time.monotonic()
    check_results = await run_all_checks(executors, llm)
    check_elapsed = time.monotonic() - t0

    print()
    critical_fail = False
    for r in check_results:
        print(str(r))
        if r.status.strip() == "FAIL" and r.critical:
            critical_fail = True

    print(f"\n  检查耗时 {check_elapsed:.1f}s")

    if critical_fail:
        print("\n[✗] 关键组件检查失败，请根据上方提示修复后重试。")
        sys.exit(1)

    warn_count = sum(1 for r in check_results if r.status.strip() == "WARN")
    if warn_count:
        print(f"  [{warn_count} 个可选组件不可用，不影响核心功能]")

    if args.check:
        print("\n  --check 模式：健康检查完成，退出。")
        return

    # ── 获取任务目标 ─────────────────────────────────────────
    goal = args.goal
    if not goal:
        print("\n  请输入任务目标（Ctrl+C 退出）:")
        try:
            goal = input("  Goal > ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n  已取消。")
            return
        if not goal:
            print("  [✗] 目标不能为空。")
            return

    print("\n" + "=" * 62)
    print(f"  目标: {goal}")
    print("=" * 62 + "\n")

    # ── 初始化 KnowledgeRouter（用于 STE 经验回写）───────────
    knowledge_router = None
    try:
        knowledge_router = executors["knowledge"]._get_router()
    except Exception:
        pass   # 可选，失败不阻断

    # ── 构建并运行 Agent ─────────────────────────────────────
    from deepagent.agent import DeepAgent

    agent = DeepAgent(
        llm=llm,
        tools=_build_tools(executors),
        max_iterations=args.max_iter,
        mcp_config=config,
        knowledge_router=knowledge_router,
    )

    try:
        if args.stream:
            # 流式模式：每个节点完成后立即打印
            async for event in agent.stream(goal, thread_id=args.thread_id):
                for node_name, state in event.items():
                    ts    = time.strftime("%H:%M:%S")
                    round_ = getattr(state, "execution_round", "?")
                    tasks  = getattr(state, "current_tasks",  [])
                    print(f"  [{ts}] ▶ {node_name:<12} round={round_}  tasks={len(tasks)}")
        else:
            # 批量模式：等待最终结果
            result = await agent.run(goal, thread_id=args.thread_id)

            print("\n" + "=" * 62)
            if result.get("success"):
                state  = result.get("state") or {}
                rounds = state.get("execution_round", "?")
                print(f"  ✓ 任务完成  共执行 {rounds} 轮")

                # 优先打印收尾总结报告
                final_report = state.get("final_report")
                if final_report:
                    print("\n" + "=" * 62)
                    print("  【测试总结报告】")
                    print("=" * 62)
                    print(final_report)
                else:
                    # 无总结报告时回退到最后一次反思摘要
                    reflector   = state.get("reflector") or {}
                    reflections = reflector.get("reflection_log", [])
                    if reflections:
                        last = reflections[-1]
                        print(f"\n  摘要: {last.get('summary', '')}")
                        findings = last.get("key_findings", [])
                        if findings:
                            print("  关键发现:")
                            for f in findings[:5]:
                                print(f"    · {f}")
            else:
                print(f"  ✗ 任务失败: {result.get('error')}")
            print("=" * 62)

    except KeyboardInterrupt:
        print("\n\n  已中断。")
    finally:
        # 释放浏览器资源
        try:
            await executors["browser"].close()
        except Exception:
            pass
        # 关闭持久终端会话（powershell.exe / tmux）
        try:
            executors["terminal"].close()
        except Exception:
            pass
        # 停止托管的 mitmproxy（若为 auto_start 模式）
        try:
            executors["python"].http.close()
        except Exception:
            pass


if __name__ == "__main__":
    asyncio.run(main())
