#!/usr/bin/env python3
"""
DeepAgent 聊天服务器

启动:
    cd /path/to/langGraph
    python deepagent/chat_server.py
    python deepagent/chat_server.py --port 8888 --debug

访问:
    http://localhost:8000
"""

import argparse
import asyncio
import hmac
import json
import logging as _logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

# ── 路径 ──────────────────────────────────────────────────────────────────────
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

# Windows 控制台默认 GBK，structlog 输出 emoji/特殊符号会 UnicodeEncodeError，
# 导致 agent 节点崩溃。方案：配置 structlog 同时写文件（UTF-8）和控制台（replace 容错）。
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent / ".env", override=True)
except ImportError:
    pass

os.environ["ANONYMIZED_TELEMETRY"] = "false"
_logging.getLogger("chromadb.telemetry.product.posthog").setLevel(_logging.CRITICAL)

import structlog
from fastapi import FastAPI, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

logger = structlog.get_logger(__name__)

from . import dialogue_store as _dlg
from . import event_log as _event_log

# ── 全局组件（启动时初始化一次，所有会话共享）────────────────────────────────
_llm = None
_executors: Optional[Dict[str, Any]] = None
_config: Optional[Dict[str, Any]] = None

# ── 会话记忆：session_id -> 对话历史列表 [{"goal", "summary", "findings"}]
_session_memory: Dict[str, list] = {}

# ── 会话记忆磁盘持久化：服务重启后仍能恢复"同窗口对话的记忆"──────────────
_CHAT_STATE_DIR = Path(__file__).parent / ".chat_state"
_SESSION_MEMORY_FILE = _CHAT_STATE_DIR / "session_memory.json"


def _load_session_memory() -> None:
    """启动时从磁盘恢复会话记忆（服务重启/崩溃后继续可用）。"""
    try:
        if _SESSION_MEMORY_FILE.exists():
            data = json.loads(_SESSION_MEMORY_FILE.read_text(encoding="utf-8"))
            for k, v in (data or {}).items():
                if isinstance(v, list):
                    _session_memory[str(k)] = [t for t in v if isinstance(t, dict)][-10:]
    except Exception as e:
        logger.warning("session_memory_load_failed", error=str(e))


def _save_session_memory() -> None:
    try:
        _CHAT_STATE_DIR.mkdir(parents=True, exist_ok=True)
        # L8：先写临时文件再原子替换。原实现直接 write_text，进程在写入中途
        # 被杀会留下半个 JSON，下次启动 _load_session_memory 静默丢弃全部记忆。
        tmp = _SESSION_MEMORY_FILE.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(_session_memory, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        os.replace(tmp, _SESSION_MEMORY_FILE)
    except Exception as e:
        logger.warning("session_memory_save_failed", error=str(e))


def _append_session_memory(session_id: str, goal: str, summary: str, findings: list, attack_state: Optional[dict] = None) -> None:
    """任务完成后记账：写入内存 + 磁盘，供同会话的下一轮提问携带记忆。

    attack_state: 本轮任务的结构化战果（确认漏洞/资产面板/未破门槛等），
    让下一轮提问"结合上次测试结果"而非仅凭摘要文本从零开始。
    """
    mem = _session_memory.setdefault(session_id, [])
    turn = {
        "goal": goal,
        "summary": summary or f"（第 {len(mem) + 1} 轮任务已完成）",
        "findings": findings,
    }
    if attack_state:
        turn["attack_state"] = attack_state
    mem.append(turn)
    # 最多保留最近 10 轮
    if len(mem) > 10:
        _session_memory[session_id] = mem[-10:]
    _save_session_memory()


_load_session_memory()

# ── 正在运行的任务：session_id -> asyncio.Task（用于打断）
_running_tasks: Dict[str, asyncio.Task] = {}

# ── 正在运行的 agent 实例：session_id -> DeepAgent（用于运行时注入 steer 纠偏指令）
_running_agents: Dict[str, Any] = {}

# ── 协作式停止标志：session_id -> asyncio.Event（打断时置位，_run_agent 在
#    每个流事件处检查并主动退出，配合 task.cancel() 双保险）
_session_stops: Dict[str, asyncio.Event] = {}

# ── 卡点提问：session_id -> {Q1: 问题文本}；session_id -> [{id, question, answer}]
#    回答在任务运行中经 steering 注入下一轮；任务结束后作为下轮 goal 的"用户前提"注入。
_QUESTION_BANK: Dict[str, Dict[str, str]] = {}
_SESSION_ANSWERS: Dict[str, list] = {}
# 卡点问题完整元信息：session_id -> {Q1: {id, question, reason, next_step,
# needed_for, chain, node, round}}。用于"空闲态回答"时把问题上下文带回续跑 goal。
_QUESTION_META: Dict[str, Dict[str, dict]] = {}
# 会话最近一次任务的原始目标与停止原因：空闲态收到回答时据此自动续跑。
_SESSION_GOALS: Dict[str, str] = {}
_SESSION_STOP: Dict[str, str] = {}
# 敏感动作确认（consent）：session_id -> {brute/shell/fuzz: {status, cap, note}}
# 用户允许过一次就记住，续跑/新任务都带着走；没有记录 = 未批准 = 先问后做。
_SESSION_CONSENTS: Dict[str, Dict[str, dict]] = {}
# 运行中收到的敏感动作确认回答：这一轮往往已经决定收尾，回答吃不到 steering，
# 所以先存这里，等这轮结束后自动续跑一次（2026-12-01：GUI 里用户看到提问立刻点
# "允许"，若只注入 steering，任务会在同一轮收尾，表现成"答了没反应"）。
_SESSION_DEFERRED: Dict[str, Dict[str, Any]] = {}
# 用户回答里解析出的结构化前提（账号口令/Cookie/URL/参数）：session_id -> facts。
# 落盘到 data/sessions/facts.json —— 新 run 的 Planner 是全新的，光把回答拼进 goal
# 文本不够（模型会重问、还会拿后台口令去试前台登录，2026-12-02 实测）。
_SESSION_FACTS: Dict[str, Dict[str, Any]] = {}
# 已经问过的问题文本（跨 run 去重）：session_id -> [question, ...]。
# 实测同一件事会换个 blocked_at 措辞反复问，用户只能一遍遍点"跳过"。
_SESSION_ASKED: Dict[str, list] = {}


def _sessions_dir() -> Path:
    """会话级落盘目录（与 suspend.py 同一处，测试可用 SESSIONS_DIR 换目录）。"""
    d = os.environ.get("SESSIONS_DIR")
    return Path(d) if d else (Path(__file__).resolve().parent / "data" / "sessions")


def _facts_path() -> Path:
    p = _sessions_dir() / "facts.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _asked_path() -> Path:
    p = _sessions_dir() / "asked.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _load_json_map(path: Path) -> Dict[str, Any]:
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8") or "{}")
            return data if isinstance(data, dict) else {}
    except Exception as e:  # noqa: BLE001
        logger.warning("session_store_load_failed", path=str(path), error=str(e)[:120])
    return {}


def _save_json_map(path: Path, data: Dict[str, Any]) -> None:
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(path)
    except Exception as e:  # noqa: BLE001
        logger.warning("session_store_save_failed", path=str(path), error=str(e)[:120])


def _merge_facts(session_id: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """把新解析出的前提合并进会话级事实并落盘（按值去重）。"""
    if not isinstance(facts, dict):
        return {}
    cur = dict(_SESSION_FACTS.get(session_id) or {})
    for key in ("credentials", "cookies", "urls", "params"):
        merged = list(cur.get(key) or [])
        for item in (facts.get(key) or []):
            if isinstance(item, dict) and item not in merged:
                merged.append(item)
            elif isinstance(item, str) and item not in merged:
                merged.append(item)
        cur[key] = merged[-12:]
    if facts.get("admin_hint"):
        cur["admin_hint"] = True
    if any(cur.get(k) for k in ("credentials", "cookies", "urls", "params")):
        _SESSION_FACTS[session_id] = cur
        store = _load_json_map(_facts_path())
        store[session_id] = cur
        _save_json_map(_facts_path(), store)
    return cur


def _remember_asked(session_id: str, texts) -> None:
    cur = list(_SESSION_ASKED.get(session_id) or [])
    for t in (texts or []):
        t = str(t or "").strip()
        if t and t not in cur:
            cur.append(t[:400])
    if cur:
        _SESSION_ASKED[session_id] = cur[-30:]
        store = _load_json_map(_asked_path())
        store[session_id] = _SESSION_ASKED[session_id]
        _save_json_map(_asked_path(), store)


def _http_client_for_session(session_id: str):
    """取当前的 HttpClient（python 执行器里共享的那一个）。"""
    try:
        return _executors["python"].http
    except Exception:  # noqa: BLE001
        return _executors["http"]


def _apply_cookie_facts(session_id: str, facts: Dict[str, Any], url: str = "") -> int:
    """把用户给的会话 Cookie 注入 http 客户端，让后续请求真的带上它。"""
    cookies = {c.get("name"): c.get("value") for c in (facts.get("cookies") or [])
               if isinstance(c, dict) and c.get("name")}
    if not cookies:
        return 0
    try:
        _res = _http_client_for_session(session_id).set_cookies("user_cookie", cookies, url or "")
        _n = int((_res or {}).get("set") or 0) if isinstance(_res, dict) else int(_res or 0)
        logger.info("answer_cookies_injected", session_id=session_id, count=_n,
                    names=sorted(cookies)[:6])
        return _n
    except Exception as e:  # noqa: BLE001
        logger.warning("answer_cookies_inject_failed", error=str(e)[:120])
        return 0


# ── 会话级事件广播（解决"刷新后任务进度丢失/重连后卡住"）───────────────────
#   _session_events: session_id -> 累积的进度事件列表（start/progress/test_plan/done）
#   _session_subs:   session_id -> set[WebSocket]（该会话当前所有活跃连接）
# 设计：agent 进度事件广播到会话的所有连接并写入缓冲；新连接建立时回放缓冲，
#       WebSocket 断开不再 cancel 任务，任务继续跑完、结果留痕。
def _lookup_stored_answer(session_id: str, qid: str) -> str:
    """按 qid 找该会话已记录的回答（供 interaction.pause 回放）。"""
    for item in reversed(_SESSION_ANSWERS.get(session_id, []) or []):
        if str((item or {}).get("id") or "") == str(qid or ""):
            return str((item or {}).get("answer") or "")
    return ""


def _remember_answer(session_id: str, rec: dict) -> None:
    """回答既进内存也进磁盘：重启后同一件事不再重复问。"""
    _SESSION_ANSWERS.setdefault(session_id, []).append(rec)
    _dlg.add_answer(session_id, rec)


def _remember_consent(session_id: str, klass: str, grant: dict) -> None:
    _SESSION_CONSENTS.setdefault(session_id, {})[klass] = grant
    _dlg.add_consent(session_id, klass, grant)


def _hydrate_answers(session_id: str) -> list:
    if session_id not in _SESSION_ANSWERS:
        _SESSION_ANSWERS[session_id] = _dlg.load_answers(session_id)
    return _SESSION_ANSWERS.get(session_id) or []


def _hydrate_consents(session_id: str) -> dict:
    if session_id not in _SESSION_CONSENTS:
        _SESSION_CONSENTS[session_id] = _dlg.load_consents(session_id)
    return _SESSION_CONSENTS.get(session_id) or {}


_session_events: Dict[str, list] = {}
_session_subs: Dict[str, set] = {}

_EVENT_HISTORY_MAX = 600  # 历史事件上限，超出滚动保留（防止长任务内存膨胀）


async def _broadcast(session_id: str, event: dict) -> None:
    """将事件广播给该会话所有活跃连接，并写入 session 级缓冲供新连接回放。"""
    # 落盘：刷新页面/重启服务后仍能回放这段过程（pong/delta 在 event_log 内部跳过）
    try:
        _event_log.append(session_id, event)
    except Exception:  # noqa: BLE001
        pass

    payload = json.dumps(event, ensure_ascii=False)
    buf = _session_events.setdefault(session_id, [])
    buf.append(event)
    if len(buf) > _EVENT_HISTORY_MAX:
        _session_events[session_id] = buf[-_EVENT_HISTORY_MAX // 2:]

    subs = _session_subs.get(session_id)
    if not subs:
        return
    # L8：并行发送。原实现逐个 await，一个卡住的连接会拖慢整轮事件推送
    # （浏览器半死连接、慢网），进度条因此一顿一顿。
    targets = list(subs)
    results = await asyncio.gather(
        *(ws.send_text(payload) for ws in targets), return_exceptions=True
    )
    for ws, res in zip(targets, results):
        if isinstance(res, BaseException):
            subs.discard(ws)


# ── 会话级任务互斥 ────────────────────────────────────────────────────────────
# 旧实现："查 _running_tasks 空闲" → 多次 await（拼 goal、发 start）→ 最后才
# 注册任务。两条 start 消息可以同时通过检查，于是同一会话跑起两个 agent 共享
# 同一套 executor（浏览器/终端），事件也混流。改成持锁完成"检查 + 注册"。
_session_locks: Dict[str, asyncio.Lock] = {}


def _session_lock(session_id: str) -> asyncio.Lock:
    lock = _session_locks.get(session_id)
    if lock is None:
        lock = asyncio.Lock()
        _session_locks[session_id] = lock
    return lock


def _release_task(session_id: str, task: "asyncio.Task") -> None:
    """只清理本次任务自己注册的记录。

    旧实现无条件 pop：被打断的旧任务迟到收尾时，会把刚注册的新任务登记抹掉，
    于是新任务还在跑而服务端以为空闲，又放进来第三个任务。
    """
    if _running_tasks.get(session_id) is task:
        _running_tasks.pop(session_id, None)
        _running_agents.pop(session_id, None)
        _session_stops.pop(session_id, None)


def _coerce_max_iterations(raw) -> int:
    """把客户端传来的轮数收敛到 [1, 50]，非法值退回默认 8。

    旧实现 `min(int(...), 50)` 没包 try：前端传 "abc" 会抛 ValueError，
    直接把 WebSocket 连接打掉。

    默认从 3 提到 8：12/8 的提前截断就是前端 select 默认 3 被原样接受
    （3 轮打不完源码审计+链推进）。显式传 1~2 仍尊重用户选择。
    """
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return 8
    return max(1, min(value, 50))



# ──────────────────────────────────────────────────────────────────────────────
# 组件构建
# ──────────────────────────────────────────────────────────────────────────────

def _build_llm():
    """从环境变量构建 LangChain Chat 模型（按 LLM_PROVIDER 选 Anthropic / OpenAI 兼容）。

    与 run_agent.py 的 _build_llm 保持一致：
      Provider → LLM_PROVIDER（默认 anthropic；openai 覆盖所有 OpenAI 兼容端点）
      API Key  → LLM_API_KEY > ANTHROPIC_API_KEY > ANTHROPIC_AUTH_TOKEN
      Base URL → LLM_BASE_URL > ANTHROPIC_BASE_URL（支持中转代理）
    """
    def _clean(val: str) -> str:
        return (val or "").strip().strip("'\"")

    provider  = (_clean(os.getenv("LLM_PROVIDER", "anthropic")) or "anthropic").lower()
    api_key   = _clean(os.getenv("LLM_API_KEY", "")) or _clean(os.getenv("ANTHROPIC_API_KEY", "")) or _clean(os.getenv("ANTHROPIC_AUTH_TOKEN", ""))
    base_url  = _clean(os.getenv("LLM_BASE_URL", "")) or _clean(os.getenv("ANTHROPIC_BASE_URL", ""))
    model     = os.getenv("LLM_MODEL",       "claude-sonnet-4-6")
    temp      = float(os.getenv("LLM_TEMPERATURE", "0.7"))
    max_tok   = int(os.getenv("LLM_MAX_TOKENS",    "25000"))
    streaming = os.getenv("LLM_STREAMING", "true").lower() in ("1", "true", "yes")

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
        )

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
    )


def _http_request_tool(client):
    """http_request：显式签名，meta_executor 才能按 schema 校验必填参数。"""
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


def _http_fuzz_tool(client):
    """http_fuzz：显式签名，oracle 判定 + 证据落盘。"""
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


def _probe_param_tool(client):
    """probe_param：同一参数的编码变体矩阵（明文/urlencode/base64/hex/序列化…）。

    显式签名（meta_executor 按 schema 校验）。模型经常把"参数形态"当成"接口不存在"
    ——例如 2026-11-29 实测里 theme 需要 base64 路径，模型传明文得到 70 字节提示页就
    判定软 404。这个工具把变体矩阵变成一次调用，用"状态码 + 长度差 + flag/报错特征"
    给结论，而不是让模型逐轮猜。
    """
    async def _call(url: str, param: str, value: str = "", method: str = "GET",
                    session: str = None, extra: dict = None,
                    baseline_len: int = 0, max_variants: int = 8,
                    raw: str = "", baseline_raw: str = "") -> dict:
        from deepagent import param_probe
        loop = asyncio.get_running_loop()
        from functools import partial
        if str(raw or "").strip():
            # 有 Caido 原文时优先走原文重放：模型不用自己拼 URL/body/编码，
            # 只替换参数值——直接绕开"变体拼错"这一类失败（2026-12-01）。
            fn = partial(param_probe.probe_raw, raw, param, value,
                         baseline_raw=str(baseline_raw or ""),
                         max_variants=int(max_variants or 8))
        else:
            fn = partial(param_probe.probe, client, url, param, value or "",
                         method=method, session=session or "", extra=extra,
                         baseline_len=int(baseline_len or 0),
                         max_variants=int(max_variants or 8))
        return await loop.run_in_executor(None, fn)
    return _call


def _caido_replay_tool(client):
    """caido_replay：用 Caido 抓到的同一请求原文重放（可字面替换字段）。

    Cookie/Referer/CSRF token/字段编码全部原样，只换指定字符串——这是"把浏览器里
    真正成功的那个请求复现出来"的手段，比让模型重新拼参数可靠。
    """
    async def _call(url: str, raw: str = "", replace_from: str = "",
                    replace_to: str = "", method: str = "", since_minutes: int = 240,
                    direct: bool = False, timeout: float = 25.0) -> dict:
        from deepagent import caido_replay
        loop = asyncio.get_running_loop()
        from functools import partial
        rules = [(replace_from, replace_to)] if replace_from else []
        fn = partial(caido_replay.replay, url, raw=str(raw or ""),
                     replace=rules, method=str(method or ""),
                     since_minutes=int(since_minutes or 240),
                     direct=bool(direct), timeout=float(timeout or 25.0))
        return await loop.run_in_executor(None, fn)
    return _call


def _flow_query_tool():
    """flow_query：查 Caido 里真实走过的请求，并把响应解析成事实入库。

    与 ``http_history`` 的区别：这里返回的是"可判定的事实"（认证态、兜底页基线、
    参数名、错误签名），而不是一串裸摘要；查到的流量会顺带灌进当前会话的事实仓库。
    """
    async def _call(path_contains: str = "", method: str = "", status: int = 0,
                    host: str = "", limit: int = 10, since_minutes: int = 0,
                    with_raw: bool = False) -> dict:
        from deepagent import caido_facts
        from deepagent.mcp.executors.caido_history import CaidoHistory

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
                req = str((raw or {}).get("request") or "")
                resp = str((raw or {}).get("response") or "")
                flows.append(caido_facts.parse_raw_pair(req, resp, flow_id=row.get("id")))
            store = caido_facts.for_session()
            added = store.ingest_flows(flows)
            store.save()
            facts = [f.to_dict() for f in store.all()[:12]]
            logger.info("flow_query_done", flows=len(flows), facts_added=added,
                        path_contains=path_contains)
            return {"ok": True, "flows": rows[:12], "facts": facts,
                    "facts_added": added,
                    "probe": f"查到 {len(flows)} 条流量，新增 {added} 条事实；"
                             f"事实里认证态/兜底页基线可直接用于后续判定"}

        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, _sync)
    return _call


def _response_diff_tool(client):
    """response_diff：一次比较同一入口的多形态响应，给出"哪种编码/路径有效"。"""
    async def _call(url: str = "", param: str = "", variants: list = None,
                    method: str = "GET", session: str = "", tolerance: int = -1,
                    max_variants: int = 8, timeout: float = 15.0) -> dict:
        from deepagent import response_diff
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(response_diff.run, client, url,
                     [str(v) for v in (variants or [])] or None,
                     param=str(param or ""), method=str(method or "GET"),
                     session=str(session or ""), timeout=float(timeout or 15.0),
                     tolerance=int(tolerance) if int(tolerance) >= 0 else None,
                     max_variants=int(max_variants or 8))
        out = await loop.run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = response_diff.render(out)
        return out
    return _call


def _skill_get_tool():
    """skill_get：读技能手册（步骤/判据/成本），可选把步骤展开成本轮任务。"""
    async def _call(id: str = "", apply: bool = False, ctx: dict = None) -> dict:
        from deepagent import skill_lib
        sid = str(id or "").strip()
        out = skill_lib.describe(sid)
        if out.get("ok"):
            out["catalog"] = skill_lib.catalog(600)
            if apply:
                out["tasks"] = skill_lib.expand(sid, dict(ctx or {}))
                if not out["tasks"]:
                    out["note"] = "步骤里的占位符（url/param/session）缺值，服务端无法展开；请先补齐事实或用工具直接打。"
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
    """注入类确证工具工厂：confirm_cmdi / confirm_ssti / confirm_xss / confirm_redirect。

    与 _confirm_tool 一样必须写显式参数签名（MetaExecutor 会按签名过滤参数）。
    """
    from deepagent import confirm as _confirm

    async def _call(url: str = "", param: str = "", value: str = "1",
                    method: str = "GET", session: str = "") -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn_map = {
            "cmdi": _confirm.confirm_cmdi,
            "ssti": _confirm.confirm_ssti,
            "xss": _confirm.confirm_xss,
            "redirect": _confirm.confirm_redirect,
        }
        fn = partial(fn_map[kind], client, str(url or ""), str(param or ""),
                     method=str(method or "GET"), session=str(session or ""))
        out = await loop.run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = _confirm.render(out)
        return out
    return _call


def _confirm_tool(client, kind: str):
    """确证工具工厂：confirm_file_read / confirm_sqli / confirm_idor / confirm_upload。

    返回值是"结论"而不是"响应"：confirmed / refuted / inconclusive + 证据 + 下一步。

    注意：这里必须写**显式参数签名**，不能用 `**kw`——MetaExecutor._normalize_arguments
    会按签名过滤参数（`k in params`），`**kw` 时 params 里只有 kw 本身，所有参数都会被
    丢掉（2026-12-03 实测：模型/服务端都传了 url，工具收到空参数，连打 3 次 "url 为空"）。
    """
    from deepagent import confirm as _confirm

    async def _call(url: str = "", param: str = "", value: str = "/flag",
                    method: str = "GET", session: str = "", session_auth: str = "auth",
                    session_anon: str = "", baseline_url: str = "", field: str = "file",
                    max_variants: int = 8, write_url: str = "",
                    write_param: str = "data", payload: str = "",
                    mode: str = "object", marker: str = "",
                    username: str = "", password: str = "",
                    login_url: str = "", freeze: bool = False) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        if kind == "file_read":
            fn = partial(_confirm.confirm_file_read, client, str(url or ""),
                         str(param or ""), str(value or "/flag"),
                         method=str(method or "GET"), session=str(session or ""),
                         baseline_url=str(baseline_url or ""),
                         max_variants=int(max_variants or 8))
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
        out = await loop.run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = _confirm.render(out)
        return out
    return _call


def _jwt_tool(client):
    """JWT 弱校验确证：alg=none 重签后访问受保护页成功才确认。"""
    from deepagent import confirm as _confirm

    async def _call(url: str = "", token: str = "", header: str = "Authorization",
                    scheme: str = "Bearer ", protected_url: str = "",
                    session: str = "") -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(_confirm.confirm_jwt, client, str(url or ""), str(token or ""),
                     header=str(header or "Authorization"),
                     scheme=str(scheme if scheme is not None else "Bearer "),
                     protected_url=str(protected_url or ""),
                     session=str(session or ""))
        out = await loop.run_in_executor(None, fn)
        if isinstance(out, dict):
            out["render"] = _confirm.render(out)
        return out

    return _call


def _gadget_scan_tool():
    """gadget_scan：反序列化确认后，从源码里扫「魔术方法 → 危险调用」的 POP 候选。

    只读源码，不碰目标；输出类名/入口/sink/可控属性/候选 payload。
    真正的利用验证由 confirm_deser(payload=...) 完成，证据只认回显。
    """

    async def _call(root: str = "", limit: int = 8, command: str = "id",
                    paths: list = None, language: str = "auto") -> dict:
        from deepagent import gadget as _gadget
        loop = asyncio.get_running_loop()
        from functools import partial
        r = await loop.run_in_executor(None, partial(
            _gadget.scan, str(root or ""), limit=int(limit or 8),
            command=str(command or "id"),
            paths=[str(p) for p in (paths or []) if str(p)],
            language=str(language or "auto")))
        if isinstance(r, dict):
            logger.info("gadget_scan", root=str(root)[-60:], ok=bool(r.get("ok")),
                        total=str(r.get("total") or 0),
                        candidates=[c.get("class") for c in (r.get("candidates") or [])][:6])
        return r

    return _call


def _code_audit_scan_tool():
    """code_audit_scan：审计本地源码（zip/目录）里的 PHP/Python 危险 sink，只读。"""

    async def _call(root: str = "", limit: int = 12, paths: list = None,
                    languages: list = None) -> dict:
        from deepagent import audit as _audit
        loop = asyncio.get_running_loop()
        from functools import partial
        r = await loop.run_in_executor(None, partial(
            _audit.scan, str(root or ""), limit=int(limit or 12),
            paths=[str(p) for p in (paths or []) if str(p)],
            languages=[str(x) for x in (languages or []) if str(x)] or None))
        logger.info("code_audit_scan", root=str(root)[-60:], ok=bool(r.get("ok")),
                    total=str(r.get("total") or 0),
                    candidates=[c.get("vuln_class") for c in (r.get("candidates") or [])][:6])
        return r

    return _call


def _list_subagent_skills_tool():
    """list_subagent_skills：列出可派发的动态子代理技能名与说明。"""

    def _call() -> dict:
        from deepagent.subagents import skill_registry as _skills
        rows = _skills.load_all()
        return {"ok": True,
                "skills": [{"name": s["name"], "description": s["description"],
                            "tools": s.get("tools") or []} for s in rows],
                "render": _skills.catalog() or "没有可用技能"}

    return _call


def _verify_session_tool(client):
    """verify_session：回访后台候选页，确认某个 session 是否真的进了后台。"""
    async def _call(url: str = "", session: str = "auth", candidates: list = None) -> dict:
        from deepagent import semantics
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(semantics.verify_session, client, url, session or "auth",
                     candidates=[str(c) for c in (candidates or [])] or None)
        return await loop.run_in_executor(None, fn)
    return _call


def _enumerate_actions_tool(client):
    """enumerate_actions：抓页面 → 动作路由 + 表单字段（把数链接变成一次调用）。"""
    async def _call(url: str = "", session: str = "", follow: bool = True) -> dict:
        from deepagent import semantics
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(semantics.enumerate_actions, client, url, session or "",
                     follow=bool(follow))
        return await loop.run_in_executor(None, fn)
    return _call


def _http_surface_tool(client):
    """http_surface：结构化测绘（入口/表单/参数/软404）。"""
    async def _call(url: str, depth: int = 1, max_pages: int = 6) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        return await loop.run_in_executor(None, partial(client.surface, url, depth=depth, max_pages=max_pages))
    return _call


def _cred_spray_tool(client):
    """cred_spray：弱口令/字典爆破（产品默认口令 → 小字典 → 中字典）。

    显式签名（meta_executor 按 schema 校验）；真正的候选选择/锁定判定在
    deepagent/cred_spray.py，这里只做"取 surface → 逐个登录口试 → 汇总"。
    """
    async def _call(url: str = "", mode: str = "small", product: str = "",
                    max_attempts: int = 50, delay: float = 0.4,
                    session: str = "cred_spray") -> dict:
        from deepagent import cred_spray
        loop = asyncio.get_running_loop()
        from functools import partial

        def _run() -> dict:
            surface = {}
            if url:
                # 没给 surface 时现场抓一次登录面（只取表单/入口，不展开目录）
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

        return await loop.run_in_executor(None, _run)
    return _call


def _framework_probe_tool(client):
    """framework_probe：识别框架 → 打它专属目录（而不是拿通用字典盲扫）。

    与预扫里的同名通道共用 `_framework_probe_sync`；给 product 时只探该产品，
    否则先按首页指纹识别再探（最多两个产品）。
    """
    async def _call(url: str = "", product: str = "", max_paths: int = 24) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(_framework_probe_sync, url or "", product or "", int(max_paths or 24))
        return await loop.run_in_executor(None, fn)
    return _call


def _webshell_exec_tool(client):
    """webshell_exec：对已落地的 webshell 执行命令。

    为什么要有它：拿到后台之后，"写 PHP 文件"和"通过 PHP 执行命令"是两步；
    只靠 http_request 手拼 query 容易把 payload 编码搞坏（实测多次把 `;`、`|`
    写成了字面量），这一步交给结构化工具更稳。返回 `output` 是命令回显，
    供 reflector 直接判"命令执行已确认"。
    """
    async def _call(url: str, cmd: str = "id", param: str = "cmd",
                    method: str = "GET", session: str = "", timeout: float = 20) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        from urllib.parse import quote

        def _run() -> dict:
            _m = (method or "GET").upper()
            if _m == "POST":
                res = client.request("POST", url, data={param or "cmd": cmd},
                                     session=session or None, timeout=timeout)
            else:
                sep = "&" if "?" in url else "?"
                full = f"{url}{sep}{quote(param or 'cmd')}={quote(cmd)}"
                res = client.request("GET", full, session=session or None, timeout=timeout)
            out = dict(res or {})
            text = str(out.get("text") or "")
            out["cmd"] = cmd
            out["output"] = text[:4000]
            return out

        return await loop.run_in_executor(None, partial(_run))
    return _call


def _filter_profile_tool(client):
    """filter_profile：被拦/放行矩阵。"""
    async def _call(url: str, param: str, method: str = "GET", body_type: str = "params",
                    payloads: list = None, session: str = None, delay: float = 0.2) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(client.filter_profile, url, param, method=method, body_type=body_type,
                     payloads=payloads, session=session, delay=delay)
        return await loop.run_in_executor(None, fn)
    return _call


def _http_history_tool(history):
    """http_history：只读列 Caido 历史流量。"""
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
    """http_history_detail：按 id 取原始请求/响应报文。"""
    async def _call(id: int, include_body: bool = True, ) -> dict:
        loop = asyncio.get_running_loop()
        from functools import partial
        fn = partial(history.get, id, include_body=include_body)
        return await loop.run_in_executor(None, fn)
    return _call


def _think_tool():
    """In-band planning: record a thought without touching the target."""

    def _call(thought: str = "", next_step: str = "") -> dict:
        text = (thought or "").strip()
        if not text:
            return {"ok": False, "error": "thought 为空"}
        return {
            "ok": True,
            "thought": text[:1200],
            "next_step": (next_step or "").strip()[:400],
            "note": "已记录思考；下一步请直接调用工具验证，不要只输出文字。",
        }

    return _call


def _spawn_agent_tool():
    def _spawn(agent: str = "deser", goal: str = "", steps: list = None,
               success: str = "", parent: str = "", skills: list = None) -> dict:
        """派发一个子代理独立执行（它有自己的轮次和预算，下一轮优先跑）。agent 取 deser/auth/recon/source/deser/file/access/injection/rce/code_audit 或自定义名；goal 写清要它完成什么；steps 可选，给你已拆好的具体工具调用（[{"tool":"execute_python","arguments":{"code":"..."}}]，该代理工具集外的普通网关工具也会执行，未知工具和编排工具丢弃）；success 写验收标准；失败重派时 parent 填旧 spec id；skills 可选（先 list_subagent_skills 看清单，最多 5 个），给了就创建 LLM 驱动的动态代理。"""
        return {
            "ok": True,
            "spawned": True,
            "agent": (agent or "deser").strip(),
            "goal": goal or "",
            "skills": skills or [],
            "note": "已派发；下一轮优先执行，用 wait_agents 查看进度与结论",
        }

    return _spawn


def _wait_agents_tool():
    def _wait(agent: str = "") -> dict:
        """查看子代理会话状态：status/rounds/steps/findings/最近一步；agent 留空看全部。"""
        return {"ok": True, "agents": [],
                "note": "由 executor 拦截并读取 planner.agent_sessions"}

    return _wait


def _finish_scan_tool():
    def _finish(summary: str = "") -> dict:
        """请求收尾：提交最终报告要点，结束本次扫描。确认没有未覆盖的高价值入口时用它。"""
        return {"ok": True, "finished": True, "summary": summary or ""}

    return _finish


def _build_tools(executors: dict) -> dict:
    py = executors["python"]
    sh = executors["terminal"]
    br = executors["browser"]
    kn = executors["knowledge"]

    return {
        "execute_python":       py.execute,
        "execute_shell":        sh.execute,
        "browser_navigate":     br.navigate,
        "browser_execute_js":   br.execute_js,
        "browser_get_content":  br.get_content,
        "browser_screenshot":   br.screenshot,
        "http_request":         _http_request_tool(py.http),
        "http_fuzz":            _http_fuzz_tool(py.http),
        "http_history":         _http_history_tool(py.caido),
        "http_history_detail":  _http_history_detail_tool(py.caido),
        "http_surface":         _http_surface_tool(py.http),
        "probe_param":          _probe_param_tool(py.http),
        "verify_session":       _verify_session_tool(py.http),
        "login_session":        _login_session_tool(py.http),
        "enumerate_actions":    _enumerate_actions_tool(py.http),
        "cred_spray":           _cred_spray_tool(py.http),
        "caido_replay":         _caido_replay_tool(py.http),
        "flow_query":           _flow_query_tool(),
        "response_diff":        _response_diff_tool(py.http),
        "skill_get":            _skill_get_tool(),
        "think":                _think_tool(),
        "gadget_scan":          _gadget_scan_tool(),
        "code_audit_scan":      _code_audit_scan_tool(),
        "spawn_agent":          _spawn_agent_tool(),
        "wait_agents":          _wait_agents_tool(),
        "finish_scan":          _finish_scan_tool(),
        "list_subagent_skills": _list_subagent_skills_tool(),
        "confirm_file_read":    _confirm_tool(py.http, "file_read"),
        "confirm_sqli":         _confirm_tool(py.http, "sqli"),
        "confirm_idor":         _confirm_tool(py.http, "idor"),
        "confirm_upload":       _confirm_tool(py.http, "upload"),
        "confirm_deser":        _confirm_tool(py.http, "deser"),
        "confirm_cmdi":         _inject_tool(py.http, "cmdi"),
        "confirm_ssti":         _inject_tool(py.http, "ssti"),
        "confirm_jwt":          _jwt_tool(py.http),
        "confirm_xss":          _inject_tool(py.http, "xss"),
        "confirm_redirect":     _inject_tool(py.http, "redirect"),
        "framework_probe":      _framework_probe_tool(py.http),
        "webshell_exec":        _webshell_exec_tool(py.http),
        "filter_profile":       _filter_profile_tool(py.http),
        "knowledge_search":     kn.search,
        "knowledge_get_detail": kn.get_detail,
        "knowledge_save":       kn.save,
    }


async def _init_components():
    global _llm, _executors, _config

    from deepagent.mcp.config import load_config
    from deepagent.mcp.executors import (
        PythonExecutor, TerminalExecutor, BrowserExecutor,
        KnowledgeExecutor,
    )

    _config = load_config()
    _llm = _build_llm()
    _executors = {
        "python":      PythonExecutor({**_config["python"], "http": _config["http"]}),
        "terminal":    TerminalExecutor(_config["terminal"]),
        "browser":     BrowserExecutor(_config["browser"]),
        "knowledge":   KnowledgeExecutor(_config["knowledge"]),
    }
    logger.info("components_initialized")

    # 启动能力体检：把"跑不起来的东西"显式记录下来，避免后续把环境问题当成
    # "目标没有漏洞"（2026-11-27 的 onnx 崩溃与 shell 权限拒绝就是这样被吞掉的）。
    try:
        from deepagent import capabilities
        _cap = await asyncio.to_thread(capabilities.probe, True)
        logger.info(
            "capability_report",
            missing=_cap.get("missing"),
            shell=_cap.get("shell", {}).get("ok"),
            knowledge=_cap.get("knowledge", {}).get("ok"),
            wordlist=_cap.get("wordlist", {}).get("files"),
            http=_cap.get("http", {}).get("ok"),
            model=_cap.get("llm", {}).get("model"),
        )
    except Exception as e:  # noqa: BLE001
        logger.warning("capability_probe_failed", error=str(e)[:160])


def _make_agent(max_iterations: int = 50):
    from deepagent.agent import DeepAgent

    knowledge_router = None
    try:
        knowledge_router = _executors["knowledge"]._get_router()
    except Exception:
        pass

    return DeepAgent(
        llm=_llm,
        tools=_build_tools(_executors),
        max_iterations=max_iterations,
        mcp_config=_config,
        knowledge_router=knowledge_router,
    )


# ──────────────────────────────────────────────────────────────────────────────
# FastAPI App
# ──────────────────────────────────────────────────────────────────────────────

from contextlib import asynccontextmanager


@asynccontextmanager
async def lifespan(app: FastAPI):
    await _init_components()
    logger.info("deepagent_chat_ready", url=f"http://localhost:{_SERVER_PORT}")
    yield
    if _executors:
        try:
            await _executors["browser"].close()
        except Exception:
            pass
        try:
            _executors["terminal"].close()
        except Exception:
            pass
        try:
            _executors["python"].http.close()
        except Exception:
            pass


# 当前进程监听的端口（`__main__` 里按 --port 覆盖；供 /health 的运行时身份上报）
_SERVER_PORT = int(os.environ.get("DEEPAGENT_PORT") or 8012)

app = FastAPI(title="DeepAgent Chat", docs_url="/docs", redoc_url="/redoc", lifespan=lifespan)

# Serve static files
_CHAT_HTML = Path(__file__).parent / "chat.html"
# 新前端静态资源（无构建 ES 模块）。缺失时 / 会回退到 chat.html。
_WEB_DIR = Path(__file__).parent / "web"
if _WEB_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(_WEB_DIR)), name="static")

# ── 访问控制 ──────────────────────────────────────────────────────────────────
# 本服务能直接执行 shell/python，等同本机 RCE 入口：
#   1) 默认只监听 127.0.0.1（需对外时显式 --host，并自行承担风险）；
#   2) WS 握手校验 Origin（浏览器必带），只放行同源或 CHAT_ALLOWED_ORIGINS；
#   3) 设置 CHAT_TOKEN 后，WS 必须携带 ?token=...（或 X-Chat-Token 头）。
_AUTH_TOKEN = os.environ.get("CHAT_TOKEN", "").strip()
_ALLOWED_ORIGINS = {
    o.strip().rstrip("/")
    for o in os.environ.get("CHAT_ALLOWED_ORIGINS", "").split(",")
    if o.strip()
}


def _ws_auth_error(
    origin: Optional[str], host: Optional[str], token: Optional[str]
) -> Optional[str]:
    """校验 WS 握手的来源与令牌：通过返回 None，否则返回拒绝原因。

    无 Origin 的客户端（curl / 脚本）视为非浏览器调用，放行——
    它们无法被跨站页面伪造，且仍受 CHAT_TOKEN 约束。
    """
    if _AUTH_TOKEN and not hmac.compare_digest(str(token or ""), _AUTH_TOKEN):
        return "invalid_token"
    if not origin:
        return None
    origin = origin.rstrip("/")
    if origin in _ALLOWED_ORIGINS:
        return None
    parsed = urlparse(origin)
    if parsed.netloc and host and parsed.netloc.lower() == str(host).lower():
        return None
    return "origin_not_allowed"


@app.get("/")
async def index():
    """新前端（web/）；缺失时回退到单文件 chat.html，保证服务永远可打开。"""
    _p = _WEB_DIR / "index.html"
    if _p.is_file():
        return HTMLResponse(_p.read_text(encoding="utf-8"))
    return HTMLResponse(_CHAT_HTML.read_text(encoding="utf-8"))


@app.get("/legacy")
async def legacy_index():
    """旧单文件界面（排查/对照用）。"""
    return HTMLResponse(_CHAT_HTML.read_text(encoding="utf-8"))


@app.get("/api/sessions/{session_id}/events")
async def session_events(session_id: str, since: int = 0, limit: int = 2000):
    """按 seq 增量读取某会话的事件流（刷新/重连后回放用）。"""
    events = _event_log.read(session_id, since=since, limit=max(1, min(int(limit), 5000)))
    return {
        "ok": True,
        "session_id": session_id,
        "events": events,
        "count": len(events),
        "last_seq": _event_log.last_seq(session_id),
    }


@app.get("/favicon.ico")
async def favicon():
    """空图标：避免浏览器控制台每次刷新都报 404。"""
    return Response(status_code=204)


@app.get("/health")
def health_check():
    """Health check endpoint to verify the server is running.

    同时返回运行时身份（端口/PID/启动时间/代码指纹）：外部脚本与前端可以
    据此判断"现在跑的是不是刚改的这份代码"（2026-12-05 旧进程事故）。
    """
    try:
        from deepagent import runtime_info as _rt
        _ident = _rt.identity(port=_SERVER_PORT)
    except Exception:  # noqa: BLE001
        _ident = {}
    return {"status": "healthy", "timestamp": time.time(), "identity": _ident}


@app.get("/api/sessions/{session_id}/state")
async def api_session_state(session_id: str):
    """会话快照（只读）：目标/停止原因/轮数/报告长度/待答问题。

    给外部脚本与页面刷新后的"上次跑到哪"用，不触发任何执行。
    """
    snap = _session_snapshot(session_id)
    try:
        from deepagent import suspend as _susp_mod
        _rec = _susp_mod.load(session_id)
        snap["suspended"] = bool(_rec)
        snap["suspended_questions"] = (_rec or {}).get("questions") or []
    except Exception:  # noqa: BLE001
        snap["suspended"] = False
    snap["session_id"] = session_id
    return snap


@app.get("/api/sessions/{session_id}/report.sarif")
async def api_session_sarif(session_id: str):
    """SARIF 2.1.0 导出（只读，供 CI/Code Scanning 消费）。"""
    import json as _json
    from deepagent import report_export as _rex
    from deepagent import session_state as _ss
    data = _ss.load(session_id)
    doc = _rex.to_sarif(data.get("findings") or [],
                        target=str(data.get("target") or ""))
    return Response(content=_json.dumps(doc, ensure_ascii=False),
                    media_type="application/sarif+json")


@app.get("/api/sessions/{session_id}/report.csv")
async def api_session_csv(session_id: str):
    """CSV 导出：一行一条 finding（只读）。"""
    from deepagent import report_export as _rex
    from deepagent import session_state as _ss
    data = _ss.load(session_id)
    return Response(content=_rex.to_csv_flat(data.get("findings") or []),
                    media_type="text/csv; charset=utf-8")


@app.websocket("/ws/{session_id}")
async def websocket_endpoint(websocket: WebSocket, session_id: str):
    token = websocket.query_params.get("token") or websocket.headers.get("x-chat-token")
    deny = _ws_auth_error(
        websocket.headers.get("origin"), websocket.headers.get("host"), token
    )
    if deny:
        logger.warning("ws_rejected", session_id=session_id, reason=deny)
        # 未 accept 前 close 会回 HTTP 403，浏览器侧表现为握手失败
        await websocket.close(code=4401 if deny == "invalid_token" else 4403)
        return
    await websocket.accept()
    logger.info("ws_connected", session_id=session_id)

    # 会话级广播：agent 进度事件发到该会话所有连接，并写入缓冲
    async def send(data: dict):
        await _broadcast(session_id, data)

    # ── 连接建立：先告知前端本会话是否有事件缓冲，再回放历史 ────────────
    #   has_history=true  → 前端清空界面，等待随后回放的事件重建（运行中刷新场景）
    #   has_history=false → 服务重启、无缓冲，前端回退到本地 localStorage 快照
    history_buf = _session_events.get(session_id) or _event_log.read(session_id, since=0, limit=2000)
    if history_buf and session_id not in _session_events:
        # 磁盘回放的事件也放进内存缓冲，后续广播才能接着累积
        _session_events[session_id] = list(history_buf)
    try:
        await websocket.send_text(json.dumps(
            {"type": "session_state", "has_history": bool(history_buf),
             "snapshot": _session_snapshot(session_id)}, ensure_ascii=False
        ))
        for ev in history_buf:
            await websocket.send_text(json.dumps(ev, ensure_ascii=False))

        # ── 挂起现场恢复：上次是"卡点提问没答就收尾"，把提问卡片补发回来 ──
        #   页面刷新 / 服务重启后都能看到待答问题（回答即续跑），链维持挂起。
        #   注意：缓冲里已经回放过的问题不重发（避免重复卡片），只在缺卡时补发；
        #   但无论有无缓冲都发一条 suspended 标记，让界面显示"挂起中"。
        try:
            from deepagent import suspend as _susp_mod
            _rec = _susp_mod.load(session_id)
        except Exception:  # noqa: BLE001
            _rec = None
        if _rec:
            _qs = [q for q in (_rec.get("questions") or []) if isinstance(q, dict)]
            _buf_qids: set = set()
            for _ev in history_buf:
                if isinstance(_ev, dict) and _ev.get("type") == "question":
                    for _q0 in (_ev.get("questions") or []):
                        if isinstance(_q0, dict) and _q0.get("id"):
                            _buf_qids.add(str(_q0.get("id")))
            _missing = [q for q in _qs if str(q.get("id") or "") not in _buf_qids]
            _SESSION_GOALS.setdefault(session_id, str(_rec.get("goal") or ""))
            _QUESTION_META.setdefault(session_id, {})
            for _q in _missing:
                _qid = str(_q.get("id") or "").strip()
                if not _qid:
                    continue
                _QUESTION_META[session_id].setdefault(_qid, {
                    "question": str(_q.get("question") or ""),
                    "reason": str(_q.get("reason") or ""),
                    "next_step": str(_q.get("next_step") or ""),
                    "options": list(_q.get("options") or []),
                    "kind": str(_q.get("kind") or ""),
                    "consent_class": str(_q.get("consent_class") or ""),
                    "case_id": str(_q.get("case_id") or ""),
                    "direction": str(_q.get("direction") or ""),
                    "scenario": str(_q.get("scenario") or ""),
                })
            if _qs:
                await websocket.send_text(json.dumps({
                    "type": "suspended",
                    "questions": _qs if _missing else [],
                    "pending_ids": [q.get("id") for q in _qs],
                    "stop_reason": _rec.get("stop_reason") or "",
                    "chains": _rec.get("chains") or [],
                }, ensure_ascii=False))
                if _missing:
                    await websocket.send_text(json.dumps({
                        "type": "question",
                        "questions": _missing,
                        "restored": True,
                        "suspended": True,
                        "stop_reason": _rec.get("stop_reason") or "",
                        "chains": _rec.get("chains") or [],
                    }, ensure_ascii=False))
                logger.info("session_suspend_restored", session_id=session_id,
                            questions=len(_qs), resent=len(_missing),
                            history=len(history_buf))
    except Exception:
        # 回放过程中连接断开则直接结束
        return

    # 回放完成后加入订阅者，开始接收实时广播
    _session_subs.setdefault(session_id, set()).add(websocket)

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                await send({"type": "error", "message": "消息格式错误（需 JSON）"})
                continue

            # ── 心跳保活：pong 只回给当前连接，不广播、不缓冲 ──────
            if msg.get("type") == "ping":
                try:
                    await websocket.send_text(json.dumps({"type": "pong"}, ensure_ascii=False))
                except Exception:
                    break
                continue

            # ── 打断请求 ──────────────────────────────────────
            if msg.get("type") == "interrupt":
                task = _running_tasks.get(session_id)
                if task and not task.done():
                    # 双保险：协作式停止标志（让 astream 循环主动退出）+ 强制 cancel
                    stop = _session_stops.get(session_id)
                    if stop:
                        stop.set()
                    task.cancel()
                    logger.info("task_interrupted", session_id=session_id)
                    # 最多等 2 秒确认任务退出，避免 interrupted 之后旧任务事件继续涌入
                    for _ in range(20):
                        if task.done():
                            break
                        await asyncio.sleep(0.1)
                    # 取消是"请求"不是"事实"：python 代码会被注入异常停掉，但
                    # 阻塞在 socket 上的调用、以及已派发的系统命令要等系统调用返回，
                    # 任务可能还在收尾。此时若谎报"已打断"，前端会以为空闲、
                    # 允许再发新任务。如实回报，并让登记继续保留到真正结束。
                    settled = task.done()
                    await send({
                        "type": "interrupted",
                        "message": "已打断" if settled else
                                   "已请求打断，任务仍在收尾（阻塞中的系统调用无法立即终止）",
                        "settled": settled,
                    })
                else:
                    await send({"type": "interrupted", "message": "无正在运行的任务"})
                continue

            # ── 清除会话记忆 ──────────────────────────────────
            if msg.get("type") == "clear_memory":
                _session_memory.pop(session_id, None)
                # 记忆清了，卡点上下文也一并清：否则下一次回答会把已清除任务的目标
                # 拼成续跑 goal，用户以为从零开始却又看到旧目标。
                _SESSION_ANSWERS.pop(session_id, None)
                try:
                    _dlg.clear(session_id)
                except Exception:  # noqa: BLE001
                    pass
                _QUESTION_BANK.pop(session_id, None)
                _QUESTION_META.pop(session_id, None)
                _SESSION_GOALS.pop(session_id, None)
                _SESSION_STOP.pop(session_id, None)
                _SESSION_CONSENTS.pop(session_id, None)
                _SESSION_DEFERRED.pop(session_id, None)
                await send({"type": "memory_cleared"})
                continue

            # ── 实时纠偏/补充信息（steer）：不打断任务，注入后续轮次 ──
            if msg.get("type") == "steer":
                _steer = (msg.get("content") or "").strip()
                if not _steer:
                    await send({"type": "error", "message": "补充内容不能为空"})
                    continue
                _agent = _running_agents.get(session_id)
                _task = _running_tasks.get(session_id)
                if _agent and _task and not _task.done():
                    _agent.graph.steering.append(_steer)
                    logger.info("steer_injected", session_id=session_id, content=_steer[:60])
                    await send({"type": "steer_ack", "content": _steer})
                else:
                    await send({"type": "error", "message": "当前没有运行中的任务，请直接输入问题"})
                continue

            # ── 回答卡点提问（answer）：运行中注入 steering；空闲时自动续跑 ──
            if msg.get("type") == "answer":
                _qid = str(msg.get("id") or "").strip()
                _ans = str(msg.get("answer") or "").strip()
                if not _qid or not _ans:
                    await send({"type": "error", "message": "回答缺少 id 或内容"})
                    continue
                _qmeta = (_QUESTION_META.get(session_id) or {}).get(_qid) or {}
                _qtext = str(_qmeta.get("question") or
                             (_QUESTION_BANK.get(session_id) or {}).get(_qid, ""))
                # 敏感动作确认：回答先落成"本会话的允许"，再照常注入/续跑。
                # 这样无论任务是运行中还是已结束，批准都不会丢（consent.py 默认先问后做）。
                if str(_qmeta.get("kind") or "") == "consent":
                    _ck = str(_qmeta.get("consent_class") or "")
                    if _ck:
                        try:
                            from deepagent import consent as _consent_mod
                            _grant = _consent_mod.note_answer(_ans, _ck)
                            _remember_consent(session_id, _ck, _grant)
                            _ag = _running_agents.get(session_id)
                            if _ag is not None:
                                _cur = getattr(_ag.graph, "consents", None)
                                _ag.graph.consents = {**(_cur or {}), _ck: _grant}
                            logger.info("consent_answer_recorded", session_id=session_id,
                                        qid=_qid, klass=_ck,
                                        status=_grant.get("status"), cap=_grant.get("cap"))
                        except Exception as _ecq:  # noqa: BLE001
                            logger.warning("consent_answer_failed", error=str(_ecq)[:120])
                _remember_answer(session_id, {"id": _qid, "question": _qtext, "answer": _ans[:1200]})
                # 回答里的账号/口令/Cookie/URL 必须是"事实"，不能只当一段自由文本：
                # 否则下一轮 Planner 的 credentials 还是空的，模型会重问、或拿后台口令
                # 去试前台登录（2026-12-02 sess_vewqon19 实测）。
                _af = None
                _af_block = ""
                try:
                    from deepagent import answer_facts as _af_mod

                    _af = _af_mod.extract(_ans)
                    _fresh = _af_mod.is_empty(_af) is False
                    if _fresh:
                        _af = _merge_facts(session_id, _af)
                        _af_block = _af_mod.render_block(_af)
                        _cookies_n = _apply_cookie_facts(
                            session_id, _af,
                            url=((_af.get("urls") or [""])[0] or ""))
                        logger.info("answer_facts_extracted", session_id=session_id, qid=_qid,
                                    credentials=len(_af.get("credentials") or []),
                                    cookies=len(_af.get("cookies") or []),
                                    urls=len(_af.get("urls") or []),
                                    params=len(_af.get("params") or []),
                                    cookies_injected=_cookies_n)
                except Exception as _eaf:  # noqa: BLE001
                    logger.warning("answer_facts_failed", error=str(_eaf)[:120])
                # S5：这次 run 若正暂停在 pause 节点，答案直接交给它——
                # 同一张图继续跑，不新开 run、不重新测绘、不重读会话记忆。
                _inline = False
                try:
                    from deepagent import interaction as _inter
                    _inline = _inter.deliver(session_id, _qid, _ans)
                except Exception as _ei:  # noqa: BLE001
                    logger.warning("interaction_deliver_failed", error=str(_ei)[:120])
                if _inline:
                    logger.info("answer_inline_resume", session_id=session_id, qid=_qid,
                                chars=len(_ans))
                    await send({"type": "answer_ack", "id": _qid, "answer": _ans,
                                "inline": True,
                                "message": "已恢复同一轮，agent 从卡点继续"})
                    continue

                _agent = _running_agents.get(session_id)
                _task = _running_tasks.get(session_id)
                if _agent and _task and not _task.done():
                    try:
                        _steer = (f"【用户已回答 {_qid}】问题：{_qtext or '（见上一轮提问）'}；"
                                  f"回答：{_ans}。" + (f"\n{_af_block}" if _af_block else "") +
                                  "\n请据此推进：更新对应场景状态与链的 blocked_at，"
                                  "不要重复提问。")
                        _agent.graph.steering.append(_steer)
                    except Exception as _e:
                        logger.warning("answer_inject_failed", error=str(_e)[:120])
                    logger.info("answer_injected", session_id=session_id, qid=_qid)
                    # 敏感动作确认：这一轮通常已决定收尾（consent 闸门会置
                    # should_continue=False），steering 吃不到，记下来等本轮结束补续跑。
                    if str(_qmeta.get("kind") or "") == "consent":
                        _SESSION_DEFERRED[session_id] = {
                            "id": _qid, "answer": _ans, "question": _qtext,
                            "meta": dict(_qmeta), "ts": time.time(),
                        }
                        logger.info("consent_answer_deferred", session_id=session_id, qid=_qid)
                    await send({"type": "answer_ack", "id": _qid, "answer": _ans})
                    continue

                # 空闲态：不能只存档——用户答了卡点就是给出继续所需的前提，
                # 用「原目标 + 卡点上下文 + 回答」拼成新目标自动续跑。
                _resume_goal = _build_resume_goal(session_id, _qid, _ans, _qmeta, _qtext)
                if _resume_goal:
                    msg = dict(msg)
                    msg["type"] = "goal"
                    msg["goal"] = _resume_goal
                    msg["_resume"] = True
                    logger.info("answer_resume", session_id=session_id, qid=_qid,
                                goal_len=len(_resume_goal))
                    await send({"type": "answer_ack", "id": _qid, "answer": _ans,
                                "resumed": True,
                                "message": "任务未在运行，已用该回答自动续跑上次卡住的任务"})
                    # 不 continue：落到下方 goal 处理，按新任务启动
                else:
                    await send({"type": "answer_saved", "id": _qid,
                                "message": "任务未在运行，回答已记录，下次提问会作为前提带入"})
                    continue

            goal = (msg.get("goal") or "").strip()
            if not goal:
                await send({"type": "error", "message": "目标不能为空"})
                continue

            # ── 会话内追问 / 新任务 分流（2026-12-03 重构）─────────────────────
            # 旧实现只有 test/query 两路，且「利用/flag」等词一律判 test：用户追问
            # "还有什么接口可以利用" 会被当成新一轮测试（重新预扫），而"继续测"又
            # 因为不含测试词被判成知识问答。现在先看会话状态：
            #   有新目标 → test；有会话的追问 → 就事实回答；明确"继续" → 带上下文续跑。
            _orig_goal = goal
            _continue_extra = ""
            _intent = None
            if not msg.get("_resume"):
                _snap: dict = {}
                _route: dict = {"mode": "legacy", "reason": "route_failed"}
                try:
                    from deepagent import session_chat as _schat
                    _snap = _schat.snapshot(session_id)
                    _route = _schat.classify(goal, _snap)
                except Exception as _e:  # noqa: BLE001
                    logger.warning("session_route_failed", error=str(_e)[:120])
                _mode = str(_route.get("mode") or "legacy")
                if _mode == "answer":
                    logger.info("session_chat_dispatch", session_id=session_id,
                                goal=goal[:60], target=_route.get("target"))
                    await _answer_session(session_id, goal, send, _snap)
                    continue
                if _mode == "progress":
                    logger.info("session_progress_dispatch", session_id=session_id,
                                goal=goal[:60], target=_route.get("target"))
                    await _answer_progress(session_id, goal, send)
                    continue
                if _mode == "report":
                    logger.info("session_report_dispatch", session_id=session_id,
                                goal=goal[:60], target=_route.get("target"))
                    await _answer_report(session_id, goal, send)
                    continue
                if _mode == "continue":
                    try:
                        _continue_extra = _schat.build_continue_goal(_snap, goal)
                    except Exception as _e:  # noqa: BLE001
                        logger.warning("session_continue_goal_failed", error=str(_e)[:120])
                        _continue_extra = ""
                    logger.info("session_continue_dispatch", session_id=session_id,
                                goal=goal[:60], extra=len(_continue_extra))
                    _intent = {"intent": "attack", "confidence": 1.0}
                elif _mode == "test":
                    _intent = {"intent": "attack", "confidence": 1.0}
            if _intent is None:
                _intent = ({"intent": "attack", "confidence": 1.0}
                           if msg.get("_resume") else _classify_intent(goal))
            if _intent["intent"] == "query":
                logger.info("query_dispatch", session_id=session_id, goal=goal[:60],
                            confidence=_intent["confidence"])
                await _answer_query(session_id, goal, send)
                continue

            # 防并发：同会话同时只允许一个 agent 任务，避免两个任务共享 executor
            # 交叉污染、事件混流（旧 bug：打断失效时旧任务继续跑 + 新任务并发）。
            # 注意：检查与注册必须在同一把锁里完成，直到 agent_task 落地才放行。
            lock = _session_lock(session_id)
            async with lock:
                _prev = _running_tasks.get(session_id)
                if _prev and not _prev.done():
                    await send({"type": "error",
                                "message": "已有任务在运行中，请先打断或等待完成"})
                    continue

                thread_id = (msg.get("thread_id") or "").strip() or session_id
                max_iter = _coerce_max_iterations(msg.get("max_iterations", 8))
                logger.info("max_iter_resolved", session_id=session_id, max_iter=max_iter,
                            requested=msg.get("max_iterations"))

                # 构建携带历史记忆的完整 goal
                # 先把磁盘上的回答/授权回灌进会话内存——否则服务重启后
                # 已允许的爆破会被 consent 门再问一遍（2026-12-04 histB 实测）。
                _hydrate_answers(session_id)
                _hydrate_consents(session_id)
                history = _session_memory.get(session_id, [])
                enriched_goal = _build_goal_with_memory(_orig_goal, history)
                if _continue_extra:
                    enriched_goal = _continue_extra + "\n\n" + enriched_goal
                _prev_answers = _hydrate_answers(session_id)
                if _prev_answers:
                    _alines = ["【用户此前已回答的卡点问题（可直接使用，不要再问）】"]
                    for _a in _prev_answers[-6:]:
                        _alines.append(
                            f"  · {_a.get('id')} 问: {str(_a.get('question') or '')[:80]}"
                            f"｜答: {str(_a.get('answer') or '')[:200]}")
                    enriched_goal = "\n".join(_alines) + "\n" + enriched_goal

                # 已获允许的敏感动作：显式写进目标，避免模型以为"还不能爆破"
                _grants = _SESSION_CONSENTS.get(session_id) or {}
                if _grants:
                    _glines = ["【服务端已获得的敏感动作允许（可直接执行，不必再问）】"]
                    for _k, _g in _grants.items():
                        if not isinstance(_g, dict):
                            continue
                        _glines.append(
                            f"  · {_k}: {_g.get('status')}（上限 {_g.get('cap')}）— {_g.get('note') or ''}")
                    enriched_goal = "\n".join(_glines) + "\n" + enriched_goal

                # 新任务开始：清空本会话事件缓冲，避免刷新重连回放时旧任务的
                # progress/done 事件混入新任务流（→ 前端旧轮卡片与新卡片交错、
                # 两份总结报告）。任务互斥已保证此刻无旧任务在跑。
                _session_events[session_id] = []
                logger.info("task_start", session_id=session_id, goal=_orig_goal[:80])
                # 记录本轮目标：空闲态收到卡点回答时，用它拼续跑 goal。
                # 续跑不改写最初目标，否则多轮续跑会把 goal 层层套娃、越来越长。
                if not (msg.get("_resume") and _SESSION_GOALS.get(session_id)):
                    _SESSION_GOALS[session_id] = _orig_goal
                # start 必须在创建任务之前发完：先创建任务的话，agent 的
                # progress 可能抢在 start 前面到达前端，卡片顺序就乱了。
                # run_id：前端用来把"这一轮"的 delta/进度归组（协议 v2）。
                await send({"type": "start", "goal": _orig_goal,
                            "run_id": f"{session_id}:{int(time.time() * 1000)}",
                            "resumed": bool(msg.get("_resume")),
                            "mode": "task"})

                # 在独立 Task 中运行 agent；主循环【不 await】——继续处理 receive，
                # 打断/新消息可即时响应（旧实现阻塞在 await agent_task 上，interrupt
                # 消息排队到任务结束才被处理，打断形同虚设）
                stop = asyncio.Event()
                _session_stops[session_id] = stop
                agent_task = asyncio.ensure_future(
                    _run_agent(session_id, _orig_goal, enriched_goal, thread_id, max_iter, send, stop)
                )
                _running_tasks[session_id] = agent_task

                def _on_agent_done(t: asyncio.Task, sid: str = session_id):
                    _release_task(sid, t)
                    try:
                        from deepagent import interaction as _inter_done
                        _inter_done.close(sid)
                    except Exception:  # noqa: BLE001
                        pass
                    # 取出异常避免 "exception was never retrieved"（内部已处理并广播 error）
                    if not t.cancelled() and t.exception():
                        logger.error("agent_task_crashed", session_id=sid,
                                     error=str(t.exception()))
                agent_task.add_done_callback(_on_agent_done)

    except WebSocketDisconnect:
        logger.info("ws_disconnected", session_id=session_id)
    except Exception as e:
        logger.error("ws_error", session_id=session_id, error=str(e))
    finally:
        # 连接断开仅移除订阅，不取消运行中的任务（任务继续跑完，结果缓冲供新连接回放）
        _session_subs.get(session_id, set()).discard(websocket)


def _build_goal_with_memory(goal: str, history: list) -> str:
    """将历史对话摘要 + 最近一次结构化战果拼接到当前 goal 前，让 agent 感知上下文。

    除逐轮摘要外，额外注入"上次测试战果"（确认漏洞/资产面板/未破门槛），
    使 agent 能站在上次测试结果基础上继续或纠偏，而非仅凭摘要从零开始。
    """
    if not history:
        return goal
    lines = ["【本次会话历史记录（请结合上下文理解当前目标）】"]
    for i, turn in enumerate(history, 1):
        lines.append(f"第{i}次提问 目标: {turn['goal']}")
        if turn.get("summary"):
            lines.append(f"第{i}次提问 收尾概括: {turn['summary'][:500]}")
        if turn.get("findings"):
            lines.append(f"第{i}次提问 发现: {'; '.join(str(f) for f in turn['findings'][:5])}")

    # 最近一次携带结构化战果的任务：作为"上次战果"紧贴当前目标注入
    _last_attack = None
    for turn in reversed(history):
        if turn.get("attack_state"):
            _last_attack = turn["attack_state"]
            break
    if _last_attack:
        _as = _last_attack
        _battle_lines = []
        for v in (_as.get("confirmed_vulns") or [])[:5]:
            _battle_lines.append(
                f"  · 已确认[{v.get('vuln_type')}]: {str(v.get('proof_brief', ''))[:80]}"
                + (f" payload={str(v.get('payload', ''))[:80]}" if v.get('payload') else "")
            )
        for a in (_as.get("assets") or [])[:10]:
            _battle_lines.append(f"  · 资产[{a.get('kind')}]: {str(a.get('desc'))[:90]}")
        for b in (_as.get("blockers") or [])[:5]:
            _battle_lines.append(f"  · 未破门槛: {str(b.get('desc'))[:120]}")
        if _battle_lines:
            lines.append("【上次测试战果（本轮必须结合继续，禁止重复已确认内容）】")
            lines.extend(_battle_lines)
    lines.append(f"\n【当前目标】{goal}")
    return "\n".join(lines)


_STOP_LABEL = {
    "blocked_by_user": "卡在用户前提（缺凭据/验证码/OOB/授权）",
    "no_threat_model": "威胁模型缺失（拒绝开测）",
    "blocked_partial": "部分完成、部分卡在用户前提",
    "coverage_complete": "覆盖完成",
    "rounds_exhausted": "轮数耗尽",
    "goal_achieved": "目标达成",
    "target_unreachable": "目标不可达（端口关闭/拒绝）",
}


def _build_resume_goal(session_id: str, qid: str, answer: str,
                       qmeta: dict, qtext: str) -> str:
    """空闲态收到卡点回答时，拼出「继续上次任务」的 goal；无上下文则返回 ""。

    回答卡点不是普通闲聊：用户给出的是继续测试所需的前提（凭据/路径/OOB 域名等）。
    旧实现只存档并提示"下次提问再带入"，用户答完什么也没发生，任务永远停在卡点。
    这里把原目标 + 卡点问题（含原因/下一步）+ 回答拼成新一轮目标，直接续跑。
    """
    goal = (_SESSION_GOALS.get(session_id) or "").strip()
    if not goal:
        # 进程重启后内存丢失，退化到会话记忆里最近一轮的目标
        for turn in reversed(_session_memory.get(session_id) or []):
            goal = str(turn.get("goal") or "").strip()
            if goal:
                break
    if not goal and not qtext:
        return ""

    _stop = _SESSION_STOP.get(session_id) or ""
    lines = ["【继续上次被卡点打断的测试任务】"]
    if goal:
        lines.append(f"原始目标: {goal[:1200]}")
    if _stop:
        lines.append(f"上次停止原因: {_STOP_LABEL.get(_stop, _stop)}")
    if qtext:
        lines.append(f"卡点问题（{qid}）: {qtext[:400]}")
    if qmeta.get("needed_for"):
        lines.append(f"该问题需要的前提: {str(qmeta.get('needed_for'))[:200]}")
    if qmeta.get("reason"):
        lines.append(f"为什么卡住: {str(qmeta.get('reason'))[:300]}")
    lines.append(f"用户回答（已提供的前提，直接使用，不要再问同一问题）: {answer[:1200]}")
    if qmeta.get("next_step"):
        lines.append(f"拿到回答后应执行: {str(qmeta.get('next_step'))[:300]}")
    if qmeta.get("chain"):
        lines.append(f"它卡住的是这条链: {str(qmeta.get('chain'))[:160]}")
    # 结构化事实（账号/口令/Cookie/URL/参数）：模型直接可用，不必从回答里再猜一遍
    try:
        from deepagent import answer_facts as _af_mod

        _af_text = _af_mod.render_block(_SESSION_FACTS.get(session_id) or {})
        if _af_text:
            lines.append(_af_text)
    except Exception:  # noqa: BLE001
        pass
    # 已经问过、还在等同一个答案的问题，不要再问一遍（跨 run 去重）
    _asked = [q for q in (_SESSION_ASKED.get(session_id) or []) if q][-8:]
    if _asked:
        lines.append("已经问过、且已由上面回答覆盖的问题（不要原样再问，除非回答明确说“没有/不知道”）: "
                     + "；".join(x[:120] for x in _asked[-4:]))
    lines.append(
        "要求：1) 用该回答替换对应链节点上的 missing 前提，然后推进下一个节点；"
        "2) 先复述一次准备执行的动作再动手，不要重复验证已回答过的前提；"
        "3) 若还有别的卡点，按卡点提问协议继续提问（每问带原因与下一步），"
        "但同一件事只问一次——已经答过的前提不要再问；"
        "4) 目标达成或覆盖收口时输出最终报告，写明本次回答带来的进展。")
    return "\n".join(lines)


# ── 意图分类：测试(query 之外的 agent 流程) vs 知识查询(query 走快速问答) ────
_TEST_INTENT_WORDS = (
    "测试", "渗透", "挖洞", "利用", "审计", "扫描", "打靶", "攻击", "复现",
    "pentest", "exploit", "recon", "漏洞挖掘", "测一下", "帮我测", "检测漏洞",
    "getshell", "get flag", "拿flag",
)
_QUERY_INTENT_WORDS = (
    "是什么", "原理", "介绍", "讲解", "说明", "怎么防御", "如何防护", "如何修复",
    "查询", "检索", "查一下", "知识", "区别", "定义", "概念", "有哪些", "分类",
    "方法", "流程",
)
_URL_RE = re.compile(r"https?://|(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?")


def _classify_intent(goal: str) -> dict:
    """判定用户本轮输入是『测试』还是『知识查询』（规则优先，低置信度交给前端追问）。"""
    g = (goal or "").strip()
    low = g.lower()
    has_target = bool(_URL_RE.search(g)) or "```" in g or "/flag" in low or "flag" in low
    has_test_word = any(w in low for w in _TEST_INTENT_WORDS)
    has_query_word = any(w in g for w in _QUERY_INTENT_WORDS)

    if has_target and has_query_word and not has_test_word:
        return {"intent": "query", "confidence": "medium",
                "reason": "含目标但为查询/理解类问句"}
    if has_target:
        return {"intent": "test", "confidence": "high", "reason": "检测到测试目标"}
    if has_test_word:
        return {"intent": "test", "confidence": "medium", "reason": "检测到测试意图动词"}
    if has_query_word:
        return {"intent": "query", "confidence": "high", "reason": "检测到查询/概念类问句"}
    return {"intent": "query", "confidence": "low", "reason": "无明确目标与意图，默认按知识问答处理"}


async def _answer_query(session_id: str, goal: str, send) -> None:
    """知识问答路径：检索知识库 + LLM 生成带引用答案，不启动 PER 测试循环。"""
    _session_events[session_id] = []
    await send({"type": "start", "goal": goal,
                "run_id": f"{session_id}:{int(time.time() * 1000)}",
                "resumed": False, "mode": "query"})

    kb_ctx = ""
    try:
        _res = await _executors["knowledge"].search(goal, limit=5)
        for r in (_res.get("results") or [])[:5]:
            if isinstance(r, dict):
                _title = r.get("title") or r.get("id") or r.get("name") or ""
                _snip = r.get("snippet") or r.get("content") or r.get("text") or ""
                kb_ctx += f"- {_title}: {str(_snip)[:300]}\n"
    except Exception as e:
        logger.warning("query_kb_search_failed", error=str(e))

    prompt = (
        "你是安全知识助手。请用中文简洁回答用户问题，可结合下方知识库检索结果；"
        "若检索为空则基于通用安全知识回答并在不确定处注明，禁止编造 CVE/payload 细节。\n"
        f"用户问题: {goal}\n\n知识库检索结果:\n{kb_ctx or '（无）'}\n\n"
        "请直接回答，控制在 3 个要点以内。"
    )
    try:
        answer = await _llm.ainvoke(prompt)
        text = answer.content if hasattr(answer, "content") else str(answer)
    except Exception as e:
        logger.error("query_llm_failed", error=str(e))
        text = f"（回答生成失败：{e}）"
    await send({"type": "done", "summary": (text or "").strip(),
                "key_findings": [], "final_report": None})
    _append_session_memory(session_id, goal, (text or "").strip()[:300], [])


async def _answer_session(session_id: str, goal: str, send, snap: dict | None = None) -> None:
    """会话内追问：就着本次测试的**结构化事实**回答，不启动测试循环、不预扫。

    2026-12-03：旧实现里这类追问要么被当成 test 重跑一遍，要么走 `_answer_query`
    只查知识库。这里用 `session_chat.render_facts` 组装事实卡（入口/表单/技术/
    链条/已确认/事实层），要求模型只引用事实、明确说"没有记录"。
    """
    _session_events[session_id] = []
    await send({"type": "start", "goal": goal,
                "run_id": f"{session_id}:{int(time.time() * 1000)}",
                "resumed": False, "mode": "chat"})
    try:
        from deepagent import session_chat as _schat
        if snap is None:
            snap = _schat.snapshot(session_id)
        if not snap or not (snap.get("surface") or snap.get("chains") or snap.get("confirmed")):
            logger.info("session_chat_no_facts_fallback", session_id=session_id)
            return await _answer_query(session_id, goal, send)
        prompt = _schat.build_answer_prompt(snap, goal)
        text = ""
        try:
            answer = await _llm.ainvoke(prompt)
            text = answer.content if hasattr(answer, "content") else str(answer)
        except Exception as e:  # noqa: BLE001
            logger.error("session_chat_llm_failed", error=str(e)[:160])
            text = f"（回答生成失败：{e}）"
        text = (text or "").strip()
        _routes = len((snap.get("surface") or {}).get("routes") or [])
        _chains = len(snap.get("chains") or [])
        _conf = len(snap.get("confirmed") or [])
        logger.info("session_chat_answered", session_id=session_id,
                    routes=_routes, chains=_chains, confirmed=_conf, chars=len(text))
        await send({"type": "done", "summary": text, "key_findings": [],
                    "final_report": None, "mode": "chat",
                    "facts": {"routes": _routes, "chains": _chains, "confirmed": _conf}})
        _append_session_memory(session_id, goal, text[:300], [])
    except Exception as e:  # noqa: BLE001
        logger.error("session_chat_failed", session_id=session_id, error=str(e)[:160])
        await send({"type": "error", "message": f"会话问答失败：{e}"})


async def _answer_progress(session_id: str, goal: str, send) -> None:
    """「现在有什么进展」：读落盘数据给固定五段汇报，不跑测试、不调模型编。"""
    _session_events[session_id] = []
    await send({"type": "start", "goal": goal,
                "run_id": f"{session_id}:{int(time.time() * 1000)}",
                "resumed": False, "mode": "progress"})
    try:
        from deepagent import session_chat as _schat

        brief = _schat.progress_brief(session_id, goal)
        text = _schat.render_progress(brief)
        logger.info("progress_answer_sent", session_id=session_id,
                    rounds=brief.get("round"), tools=brief.get("tools_total"),
                    pending=len(brief.get("pending") or []),
                    blockers=len(brief.get("blockers") or []))
        await send({"type": "done", "summary": text, "final_report": None,
                    "key_findings": [], "metrics": {}, "mode": "progress",
                    "progress": brief})
    except Exception as e:  # noqa: BLE001
        logger.error("progress_answer_failed", session_id=session_id, error=str(e)[:160])
        await send({"type": "error", "message": f"进展汇报失败：{e}"})


async def _answer_report(session_id: str, goal: str, send) -> None:
    """用户要「上次的报告」：直接回报告成品，不跑测试、不重新生成。

    2026-12-03 实测：用户说"把报告发我/总结一下"，旧逻辑只有 test/query 两类——
    要么重跑一遍，要么拿通用知识库答，拿不到上一轮的成品。
    """
    _session_events[session_id] = []
    await send({"type": "start", "goal": goal,
                "run_id": f"{session_id}:{int(time.time() * 1000)}",
                "resumed": False, "mode": "report"})
    try:
        from deepagent import session_chat as _schat

        bundle = _schat.report_bundle(session_id, goal)
        if not bundle.get("ok"):
            await send({"type": "done", "summary": bundle.get("missing_msg") or "还没有报告",
                        "final_report": None, "key_findings": [], "metrics": {},
                        "mode": "report"})
            return

        answer = ""
        if bundle.get("asked") and bundle.get("prompt"):
            try:
                _ans = await _llm.ainvoke(bundle["prompt"])
                answer = (_ans.content if hasattr(_ans, "content") else str(_ans) or "").strip()
            except Exception as e:  # noqa: BLE001
                logger.warning("report_answer_llm_failed", error=str(e)[:160])
                answer = ""

        summary = _schat.compose_report_summary(bundle, answer)
        report = str(bundle.get("report") or "")
        logger.info("report_answer_sent", session_id=session_id,
                    report_chars=len(report), summary_chars=len(summary),
                    asked=bool(bundle.get("asked")))
        await send({"type": "done", "summary": summary,
                    "final_report": report[:20000],
                    "key_findings": [], "metrics": {},
                    "mode": "report",
                    "report_chars": len(report)})
    except Exception as e:  # noqa: BLE001
        logger.error("report_answer_failed", session_id=session_id, error=str(e)[:160])
        await send({"type": "error", "message": f"取报告失败：{e}"})


# ── 确定性扫描种子：nuclei 预扫（任务开始前自动执行，结果注入 Planner）────
_SCAN_CACHE: Dict[str, tuple] = {}         # 目标 URL -> (时间戳, 种子列表)
_SCAN_CACHE_MAX = 32                       # L8：上限，防止长时间运行把每个目标都缓存住
# 缓存不是永久的：同一个目标隔天再测，软404基线/暴露目录都可能变了。
# 2026-11-30 实测：第二轮评测直接命中缓存，连框架指纹都没重新探，`framework_probe_done` 缺失。
_SCAN_TTL = float(os.environ.get("PRESCAN_CACHE_TTL", "1800"))

# 预扫总预算（秒）：第一波并行 8 路各跑各的，谁也管不住谁；没有总闸时
# 一个挂起的 nuclei 能让 scan_start 之后十几分钟没有任何进度。
_PRESCAN_BUDGET = float(os.environ.get("PRESCAN_BUDGET", "300"))
_PRESCAN_WAVE1 = float(os.environ.get("PRESCAN_WAVE1_BUDGET", "180"))
_PRESCAN_WAVE2_MIN = float(os.environ.get("PRESCAN_WAVE2_MIN_BUDGET", "30"))


def _remember_scan(url: str, seeds: list) -> None:
    """写入预扫缓存（带时间戳），超过上限时按插入顺序淘汰最早的条目。"""
    import time as _t
    _SCAN_CACHE[url] = (_t.time(), list(seeds or []))
    while len(_SCAN_CACHE) > _SCAN_CACHE_MAX:
        oldest = next(iter(_SCAN_CACHE))
        _SCAN_CACHE.pop(oldest, None)


def _cached_scan(url: str) -> list:
    """返回仍在 TTL 内的缓存种子；过期或缺失返回空列表。"""
    import time as _t
    item = _SCAN_CACHE.get(url)
    if not item:
        return []
    ts, seeds = item
    if _t.time() - float(ts) > _SCAN_TTL:
        _SCAN_CACHE.pop(url, None)
        return []
    return list(seeds or [])


_TARGET_TLDS = (
    "com|cn|net|org|io|top|xyz|site|club|cc|info|biz|dev|app|me|co|ru|jp|hk|tw|"
    "asia|online|tech|store|vip|work|link|live|pro|mobi|name|tv|edu|gov|local"
)
# 目标形如 host[:port][/path]，允许不带 scheme；末尾标点由 _URL_TRAILING 剥掉。
_TARGET_HOST_RE = re.compile(
    r"(?<![\w@.\-])((?:"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+(?:" + _TARGET_TLDS + r")"
    r")(?::\d{1,5})?(?:/[\w\-./?%&=#+~!$'()*,;:@]*)?)"
)

# URL 末尾常见的标点：句号、逗号、全角标点、右括号引号——都可能是"句子"而非"URL"的一部分
_URL_TRAILING = ".,;:!?)]}>\"'，。；：！？）】》”’"


def _normalize_target(raw: str) -> Optional[str]:
    """把一段目标文本归一成可预扫的 http(s) URL。

    用户经常只写 `host:port`（不带 http://），旧实现要求显式 scheme，
    于是 `_extract_target_url` 返回 None、预扫整段被跳过——前端看上去就是
    "探测定性扫描没出现"。
    """
    text = (raw or "").strip()
    if not text:
        return None
    m = re.search(r'https?://[^\s<>"\'，。]+', text)
    if m:
        url = m.group(0).rstrip(_URL_TRAILING)
        return url or None
    m = _TARGET_HOST_RE.search(text)
    if not m:
        return None
    host = m.group(1).rstrip(_URL_TRAILING)
    if not host:
        return None
    return f"http://{host}"


def _extract_target_url(goal: str) -> Optional[str]:
    """从目标文本提取预扫目标 URL（支持省略 scheme 的 host[:port]）；无则 None。"""
    return _normalize_target(goal)


def _pick_scan_url(goal: str, enriched_goal: str) -> Optional[str]:
    """预扫目标优先取"本次输入"里的 URL。

    会话历史会被 `_build_goal_with_memory` 拼在 goal 前面，里面带着上一轮
    目标的 URL；直接对 enriched_goal 跑正则会命中**历史里的旧 URL**，
    于是本轮预扫打在一个早已下线的地址上（实测：新目标 22031 的预扫
    实际扫的是历史里的 20351）。
    """
    return _extract_target_url(goal) or _extract_target_url(enriched_goal)


async def _run_nuclei_seeds(url: str) -> list:
    """用项目内 nuclei 引擎 + 模板预扫目标，返回结构化种子列表。

    超时盒 90 秒：超时/工具缺失/解析失败一律静默降级为空列表（不阻塞任务）。
    命中项仅作"种子假设"，进入 Planner 后仍须验证。

    模板范围刻意收敛为「指纹(technologies) + 敏感文件(exposures/files)」两个
    快速子集——全量 cves（2000-2024 按年组织，上千模板）与 exposures/tokens
    （数百 API key 检测）对预扫来说太重且对 CTF 靶场价值低，会拖到 90s 超时。
    CVE 线索由 Planner 在拿到技术栈后按需用 execute_shell 针对性跑。
    """
    from deepagent.graph import _NUCLEI_BIN, _NUCLEI_TEMPLATES, _nuclei_available
    if not _nuclei_available():
        return []

    import tempfile
    out_path = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False).name
    _tpl = _NUCLEI_TEMPLATES
    cmd = [
        _NUCLEI_BIN,
        "-t", os.path.join(_tpl, "http", "technologies"),
        "-t", os.path.join(_tpl, "http", "exposures", "files"),
        "-u", url,
        "-duc", "-silent", "-no-color", "-jsonl", "-o", out_path,
        "-c", "25", "-timeout", "8",
    ]
    rc = await asyncio.to_thread(_run_cmd_sync, cmd, float(_NUCLEI_TIMEOUT))
    if rc != 0:
        logger.warning("nuclei_prescan_failed", url=url, rc=rc)

    seeds: list = []
    try:
        with open(out_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except json.JSONDecodeError:
                    continue
                tid = str(d.get("template-id") or "")
                info = d.get("info") or {}
                name = str(info.get("name") or tid)
                sev = str(info.get("severity") or "info")
                matched = str(d.get("matched-at") or url)[:120]
                if "/cves/" in tid or tid.upper().startswith("CVE"):
                    kind = "cve-match"
                elif "/technologies/" in tid or "technology" in tid.lower() or "detect" in name.lower():
                    kind = "tech"
                elif "/exposures/" in tid:
                    kind = "exposure"
                else:
                    kind = "info"
                seeds.append({
                    "kind": kind,
                    "desc": f"{name} [{sev}]",
                    "evidence": matched,
                    "covered": False,
                })
        seeds = seeds[:20]
    except Exception as e:
        logger.warning("nuclei_seeds_parse_failed", error=str(e))
    finally:
        try:
            os.unlink(out_path)
        except Exception:
            pass
    return seeds


# ffuf 内置小字典（≤50 条常见路径；无外部字典依赖，超时盒内快速爆破）
_FFUF_PATHS = [
    "admin", "login", "api", "backup", ".git", "robots.txt", "flag", "flag.txt",
    "flag.php", "index.php", "config.php", "config.php.bak", "index.php.bak",
    "upload", "uploads", "db", "phpmyadmin", "console", "static", "src", "test",
    "dev", "docs", "swagger", "actuator", ".env", "env", ".svn", "wp-admin",
    "shell", "tmp", "data", "assets", "image", "images", "file", "download",
    "source", "backup", "readme", "README.md", "node_modules",
    "vendor", "composer.json", ".git/config", "web", "app", "main", "include",
    # 归档名干：配合 dirsearch 的 -e zip,tar.gz,bak,sql 组合出 www.zip/site.zip/
    # backup.tar.gz 等常见源码包名（dirsearch 会对每个词逐一追加扩展名）
    "www", "wwwroot", "site", "site1", "webroot", "html", "public_html",
    "dump", "code", "sourcecode", "src.zip", "www.zip", "backup.zip",
]


def _build_ffuf_wordlist(dict_path: str, limit: int = 260) -> bool:
    """组装预扫字典：内置高频路径在前，再拼用户字典库小字典，总量截到 ``limit``。

    上限的由来：目标站点若是软 404（每个未知路径都回整页），单请求成本就被
    放大约 21KB，600+ 条字典在并发预扫下会吃满超时盒——预扫要的是"有没有
    明显暴露面"，不是穷举；深字典交给 Planner 定向任务。

    单文件上限 800 行；大字典（3-5w）不进预扫，由 Planner 定向任务按需 -w 引用。
    """
    from deepagent.graph import _wordlist_dir, _WORDLIST_SMALL_FILES
    entries: list = list(_FFUF_PATHS)
    wl_dir = _wordlist_dir()
    if wl_dir:
        for name in _WORDLIST_SMALL_FILES:
            p = os.path.join(wl_dir, name)
            try:
                with open(p, encoding="utf-8", errors="ignore") as f:
                    got = [ln.strip().lstrip("/") for ln in f if ln.strip()]
            except Exception:
                continue
            got = {e for e in got if " " not in e}   # 含空格行不适合 ffuf FUZZ
            entries.extend(sorted(got)[:800])
    uniq = [e for e in dict.fromkeys(entries) if e][:max(20, int(limit))]
    if not uniq:
        return False
    try:
        with open(dict_path, "w", encoding="utf-8") as f:
            f.write("\n".join(uniq))
        return True
    except Exception:
        return False

_NMAP_TIMEOUT = 120
_FFUF_TIMEOUT = 90
_NUCLEI_TIMEOUT = 170
_PASSIVE_TIMEOUT = 15  # 被动侦察（OSINT）单源超时（秒）
# 扩预扫 4 路新增工具的超时盒（秒）——任一超时即 kill，静默降级
_SUBFINDER_TIMEOUT = 40
_DNSX_TIMEOUT = 20
_HTTPX_TIMEOUT = 30
_KATANA_TIMEOUT = 30
_GAU_TIMEOUT = 30
_NAABU_TIMEOUT = 90


def _run_cmd_sync(cmd: list, timeout: float, env: Optional[dict] = None) -> int:
    """同步执行子进程（线程池内运行）。timeout 到期由 subprocess.run 自动 kill。

    Windows Proactor 事件循环直接 create_subprocess_exec 并发多进程有挂起风险，
    统一走线程池同步执行。返回**真实退出码**（旧实现恒返回 0，导致调用方的
    ``rc != 0`` 降级分支永不触发，扫描器失败被当成成功）；超时 -1、异常 -2。

    ``env`` 用于给子进程补 ``PYTHONPATH``（vendored 工具如 dirsearch 的依赖
    装在 ``.vendor/``，不注入就 import 失败、静默零结果）。
    """
    import subprocess as sp
    try:
        p = sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout, env=env)
        return int(p.returncode or 0)
    except sp.TimeoutExpired:
        return -1
    except Exception:
        return -2


def _run_cmd_capture(cmd: list, timeout: float) -> str:
    """同步执行子进程并捕获 stdout 文本（线程池内运行）。

    与 _run_cmd_sync 同策略：超时/异常返回空字符串（调用方静默降级）。
    """
    import subprocess as sp
    try:
        p = sp.run(cmd, capture_output=True, text=True, timeout=timeout,
                   encoding="utf-8", errors="ignore")
        return p.stdout or ""
    except Exception:
        return ""


async def _no_seeds() -> list:
    """占位空种子（gather 分支用），保持并行调用签名一致。"""
    return []


async def _run_nmap_seeds(url: str, ports: Optional[list] = None) -> list:
    """nmap 端口/服务预扫（greppable 输出），返回 port 种子。

    ports 非空时（来自 naabu 广扫命中）只精测这些端口；否则退化 --top-ports 100。
    """
    from deepagent.graph import _nmap_path
    from urllib.parse import urlparse
    nmap_bin = _nmap_path()
    if not nmap_bin:
        return []
    host = (urlparse(url).hostname or "").strip()
    if not host:
        return []

    import tempfile
    out_path = tempfile.NamedTemporaryFile(suffix=".gnmap", delete=False).name
    if ports:
        _port_list = sorted({str(p) for p in ports if str(p).isdigit()},
                            key=lambda p: int(p))[:50]
        cmd = [nmap_bin, "-sV", "-Pn", "-p", ",".join(_port_list),
               "-oG", out_path, host]
    else:
        cmd = [nmap_bin, "-sV", "-Pn", "--top-ports", "100", "-oG", out_path, host]
    rc = await asyncio.to_thread(_run_cmd_sync, cmd, float(_NMAP_TIMEOUT))
    if rc != 0:
        logger.warning("nmap_prescan_failed", host=host, rc=rc)

    seeds: list = []
    try:
        with open(out_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "Ports:" not in line:
                    continue
                ports_part = line.split("Ports:", 1)[1].strip()
                for entry in ports_part.split(","):
                    entry = entry.strip()
                    parts = entry.split("/")
                    if len(parts) < 5:
                        continue
                    port, state, proto = parts[0], parts[1], parts[2]
                    service = parts[4] if len(parts) > 4 else ""
                    version = parts[6] if len(parts) > 6 else ""
                    if state != "open":
                        continue
                    desc = f"{port}/{proto} {service}".strip()
                    if version:
                        desc += f" {version}"
                    seeds.append({
                        "kind": "port",
                        "desc": desc,
                        "evidence": f"{host}:{port}",
                        "covered": False,
                    })
        seeds = seeds[:12]
    except Exception as e:
        logger.warning("nmap_seeds_parse_failed", error=str(e))
    finally:
        try:
            os.unlink(out_path)
        except Exception:
            pass
    return seeds


async def _run_ffuf_seeds(url: str) -> list:
    """ffuf 目录爆破预扫（内置小字典 + JSON 输出），返回 directory 种子。"""
    from deepagent.graph import _FFUF_BIN, _ffuf_available
    from urllib.parse import urlparse
    if not _ffuf_available():
        return []
    _p = urlparse(url)
    if not _p.hostname:
        return []
    base = f"{_p.scheme}://{_p.hostname}" + (f":{_p.port}" if _p.port else "")

    import tempfile
    dict_path = tempfile.NamedTemporaryFile(suffix=".txt", delete=False).name
    out_path = tempfile.NamedTemporaryFile(suffix=".json", delete=False).name
    try:
        # 优先用户字典库小字典 + 内置路径合并；失败（字典库缺失）回退内置
        _build_ffuf_wordlist(dict_path)
    except Exception:
        return []

    cmd = [
        _FFUF_BIN, "-u", base + "/FUZZ", "-w", dict_path,
        "-mc", "200,301,302,403", "-t", "16", "-timeout", "10",
        "-o", out_path, "-of", "json", "-s",
    ]
    rc = await asyncio.to_thread(_run_cmd_sync, cmd, float(_FFUF_TIMEOUT))
    if rc != 0:
        logger.warning("ffuf_prescan_failed", url=url, rc=rc)

    seeds: list = []
    try:
        with open(out_path, encoding="utf-8", errors="ignore") as f:
            jdata = json.load(f)
        rows = []
        for r in (jdata.get("results") or []):
            if not isinstance(r, dict):
                continue
            hit_url = str(r.get("url") or "")
            if not hit_url:
                continue
            try:
                st = int(r.get("status") or 0)
            except Exception:
                st = 0
            try:
                ln = int(r.get("length") or 0)
            except Exception:
                ln = 0
            rows.append((hit_url, st, ln))
        # 与 dirsearch 同一套软 404 标注：命中不丢，只标"疑似兜底页"
        prof = await asyncio.to_thread(_soft_404_profile, base + "/")
        rows = await asyncio.to_thread(_annotate_dirsearch_hits, base + "/", prof, rows)
        for hit_url, status, length, soft in rows:
            path = (urlparse(hit_url).path or "/").strip()
            if not path or path == "/":
                continue
            ev = f"len={length}"
            if soft is True:
                ev += "；疑似软404兜底页，需人工核实"
            elif soft is None:
                ev += "；未回抓核实"
            seeds.append({
                "kind": "directory",
                "desc": f"{path} [{status}]",
                "evidence": ev,
                "soft404": soft,
                "covered": False,
            })
    except Exception as e:
        logger.warning("ffuf_seeds_parse_failed", error=str(e))
    finally:
        for _f in (dict_path, out_path):
            try:
                os.unlink(_f)
            except Exception:
                pass
    return seeds


# ── 目录扫描（dirsearch）与 JS 信息提取 ───────────────────────────────
#    两个车道都是"确定性枚举"，不含任何 CMS/产品知识：
#      * dirsearch：同一份小字典全量命中，软 404 只标注（soft404）不丢弃
#      * JS 提取：从页面引用的脚本里抽端点/参数/密钥，作为 Planner 的入口线索

_DIRSEARCH_TIMEOUT = 65
_JS_TIMEOUT = 25
_JS_MAX_FILES = 6
_JS_MAX_BYTES = 400_000

_JS_SCRIPT_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
_JS_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\.open)\s*\(\s*["']([^"'\s]{2,200})["']""")
_JS_PATH_RE = re.compile(r"""["'](/(?:api|ajax|admin|index\.php|user|upload|rest|v\d)[^"'\s]{0,120})["']""")
_JS_ABS_RE = re.compile(r"""https?://[^\s"'<>()]{4,200}""")
_JS_SECRET_RE = re.compile(
    r"""(?:api[_-]?key|apikey|access[_-]?token|secret|password|passwd)\s*["']?\s*[:=]\s*["']([A-Za-z0-9_\-\.]{8,64})["']""",
    re.I)
_JS_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff",
                ".woff2", ".ttf", ".eot", ".mp4", ".webp")


def _dirsearch_cmd_prefix() -> list:
    """定位 dirsearch：PATH 里的 console script，或 vendored 的 .vendor/dirsearch。"""
    import shutil
    exe = shutil.which("dirsearch")
    if exe:
        return [exe]
    cand = Path(__file__).resolve().parent.parent / ".vendor" / "dirsearch" / "dirsearch.py"
    if cand.is_file():
        return [sys.executable, str(cand)]
    return []


def _parse_dirsearch_report(path: str) -> list:
    """解析 dirsearch -O json 报告 → [(url, status, size)]，兼容 list 与 {"results": []}。"""
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            data = json.load(fh)
    except Exception:
        return []
    rows = data.get("results") if isinstance(data, dict) else data
    out: list = []
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        u = str(r.get("url") or "")
        if not u:
            continue
        try:
            st = int(r.get("status") or 0)
        except Exception:
            st = 0
        raw = r.get("content-length", r.get("size", r.get("length", 0)))
        try:
            size = int(raw or 0)
        except Exception:
            size = 0
        out.append((u, st, size))
    return out


def _js_script_urls(html: str, base: str) -> list:
    """页面里同源/绝对 script src（顺序保留、去重、跳过静态资源）。"""
    from urllib.parse import urljoin
    parsed = urlparse(base)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    out, seen = [], set()
    for src in _JS_SCRIPT_RE.findall(html or ""):
        u = urljoin(base, src.strip())
        if not u.startswith(("http://", "https://")):
            continue
        if not u.startswith(origin):
            continue  # 第三方 CDN 不抓
        if u.lower().endswith(_JS_SKIP_EXT) or u in seen:
            continue
        seen.add(u)
        out.append(u)
    return out


def _extract_js_endpoints(text: str, base: str = "") -> list:
    """从 JS 文本里抽候选端点：fetch/axios 调用、字面路径、绝对 URL。"""
    from urllib.parse import urljoin, urlparse as _up
    base_host = _up(base).netloc if base else ""
    found: list = []
    for m in _JS_CALL_RE.findall(text or ""):
        found.append(m)
    for m in _JS_PATH_RE.findall(text or ""):
        found.append(m)
    for m in _JS_ABS_RE.findall(text or ""):
        found.append(m)
    out, seen = [], set()
    for raw in found:
        v = (raw or "").strip().strip("\"'")
        if not v or v.startswith(("data:", "javascript:", "#")):
            continue
        if v.lower().endswith(_JS_SKIP_EXT):
            continue
        if v.startswith("http://") or v.startswith("https://"):
            if base_host and base_host not in v:
                continue
            path = _up(v).path or "/"
            q = _up(v).query
            v = path + (f"?{q}" if q else "")
        elif v.startswith("/"):
            pass
        elif base:
            v = urljoin(base, v)
            v = _up(v).path or "/"
        else:
            continue
        if len(v) > 160 or v in seen:
            continue
        seen.add(v)
        out.append(v)
    return out[:400]


def _normalize_page(text: str) -> str:
    """把页面归一成"结构指纹"：去数字/十六进制/空白，用于判断两页是否同一兜底页。"""
    t = (text or "").lower()
    t = re.sub(r"\b[0-9a-f]{6,}\b", " ", t)
    t = re.sub(r"\d+", " ", t)
    t = re.sub(r"\s+", " ", t)
    return t.strip()[:4000]


def _soft_404_profile(base: str) -> tuple:
    """两条随机路径取样 → (status, normalized_body, len)；不同形则返回 (0, "", 0)。

    不认任何 CMS/网关：只看"任意路径是否返回同一张页面"。
    """
    try:
        import httpx
        import secrets
        got = []
        with httpx.Client(verify=False, timeout=8, follow_redirects=True) as c:
            for _ in range(2):
                r = c.get(base.rstrip("/") + f"/__probe_{secrets.token_hex(5)}")
                got.append((r.status_code, _normalize_page(r.text), len(r.content)))
        if len(got) == 2 and got[0][0] == got[1][0] and _same_page(got[0][1], got[1][1]):
            return got[1]
    except Exception:
        return (0, "", 0)
    return (0, "", 0)


def _same_page(a: str, b: str) -> bool:
    """两个归一化页面是否同形（长度相近 + 相似度 ≥0.92）。"""
    if not a or not b:
        return False
    hi = max(len(a), len(b))
    if abs(len(a) - len(b)) > max(200, int(0.1 * hi)):
        return False
    import difflib
    return difflib.SequenceMatcher(None, a[:2000], b[:2000]).quick_ratio() >= 0.92


def _probe_soft_404_size(base: str) -> int:
    """两条随机路径互比：同状态且同长度 → 返回该长度（软 404 兜底页尺寸），否则 0。"""
    prof = _soft_404_profile(base)
    return int(prof[2]) if prof[0] else 0


async def _run_dirsearch_seeds(url: str) -> list:
    """dirsearch 目录爆破（软 404 尺寸过滤），返回 directory 种子。"""
    prefix = _dirsearch_cmd_prefix()
    if not prefix:
        return []
    p = urlparse(url)
    if not p.hostname:
        return []
    base = f"{p.scheme}://{p.hostname}" + (f":{p.port}" if p.port else "") + "/"

    import tempfile
    out_path = tempfile.NamedTemporaryFile(suffix=".json", delete=False).name
    _native = Path(__file__).resolve().parents[1] / ".vendor" / "dirsearch" / "db" / "dicc.txt"
    wl_path = ""
    try:
        if _native.is_file():
            wl_path = str(_native)          # 原生字典（旧版 143KB，约 4k 词）
        else:
            wl_path = tempfile.NamedTemporaryFile(suffix=".txt", delete=False).name
            if not _build_ffuf_wordlist(wl_path):
                return []
        prof = await asyncio.to_thread(_soft_404_profile, base)
        # 注意：不给 dirsearch 传 --exclude-sizes。按响应长度预过滤会在扫描器层面
        # 直接吞掉"尺寸恰好等于兜底页"的命中——那正是软 404 站点的全部路径，
        # 也是用户明确要求保留的确定性枚举结果。是否兜底页统一由 annotate 标注。
        cmd = prefix + [
            "-u", base, "-w", wl_path, "-q", "--no-color", "--random-agent",
            "--timeout=8", "--threads=20", "--max-time=150",
            "-x", "404", "-O", "json", "-o", out_path,
        ]
        # vendored dirsearch 的依赖（defusedcsv/requests/...）在 .vendor/，
        # 必须显式注入 PYTHONPATH，否则子进程 import 失败、rc=1、零结果。
        _vendor = str((Path(__file__).resolve().parents[1] / ".vendor"))
        _env = dict(os.environ)
        _env["PYTHONPATH"] = _vendor + (os.pathsep + _env["PYTHONPATH"] if _env.get("PYTHONPATH") else "")
        rc = await asyncio.to_thread(_run_cmd_sync, cmd, float(_DIRSEARCH_TIMEOUT), _env)
        if rc not in (0,):
            logger.warning("dirsearch_prescan_failed", url=url, rc=rc)
        rows = await asyncio.to_thread(_parse_dirsearch_report, out_path)
        rows = await asyncio.to_thread(_annotate_dirsearch_hits, base, prof, rows)
        seeds: list = []
        for hit_url, status, size, soft in rows:
            path = (urlparse(hit_url).path or "/").strip()
            if not path or path == "/":
                continue
            ev = f"len={size}"
            if soft is True:
                ev += "；疑似软404兜底页，需人工核实"
            elif soft is None:
                ev += "；未回抓核实"
            seeds.append({
                "kind": "directory",
                "desc": f"{path} [{status}]",
                "evidence": ev,
                "soft404": soft,
                "covered": False,
            })
        return seeds
    except Exception as e:
        logger.warning("dirsearch_prescan_error", error=str(e))
        return []
    finally:
        for f in (wl_path, out_path):
            try:
                os.unlink(f)
            except Exception:
                pass


def _annotate_dirsearch_hits(base: str, prof: tuple, rows: list, max_probe: int = 120) -> list:
    """回抓命中并标注"是否与软 404 兜底页同形"，返回 [(url, status, size, soft)]。

    soft: True=疑似兜底页，False=已回抓确认不同于兜底页，None=未回抓（超时/超
    max_probe）。**任何情况下都不丢弃命中**：dirsearch/ffuf 的命中是确定性枚举
    事实，是否可信由 Planner 结合页面内容裁决；用相似度启发式静默吞掉命中，
    等于让 Agent 永远看不到真实存在的路径。未回抓的行按原始报告数据保留。
    """
    if not rows:
        return []
    out: list = []
    # 回抓是"补标注"不是"必须完成"：给总时限与总次数上限，剩余命中按 soft=None
    # 原样返回（宁可少一条标注，也不能丢命中、更不能拖垮整个预扫预算）。
    deadline = time.monotonic() + 25.0
    probed = 0
    try:
        import httpx
        with httpx.Client(verify=False, timeout=8, follow_redirects=False) as c:
            for _idx, (hit_url, status, size) in enumerate(rows):
                if prof[0] and status == prof[0] and abs(size - prof[2]) <= 8:
                    out.append((hit_url, status, size, True))  # 尺寸≈兜底页，省一次请求
                    continue
                if probed >= max_probe or time.monotonic() > deadline:
                    out.extend((u, s, n, None) for (u, s, n) in rows[_idx:])
                    break
                probed += 1
                try:
                    r = c.get(hit_url)
                except Exception:
                    out.append((hit_url, status, size, None))
                    continue
                soft = bool(prof[0] and r.status_code < 400
                            and _same_page(_normalize_page(r.text), prof[1]))
                out.append((r.url.__str__(), r.status_code, len(r.content), soft))
    except Exception as e:
        logger.warning("dirsearch_annotate_failed", error=str(e))
        return [(u, s, n, None) for (u, s, n) in rows]
    return out


def _extract_js_info(text: str) -> list:
    """从 HTML/JS 文本里抽"信息类线索"：sourceMap、注释里的端点、硬编码密钥。"""
    out: list = []
    for m in re.findall(r"sourceMappingURL=([^\s*]+)", text or ""):
        out.append(("sourcemap", m.strip()[:120]))
    for m in re.findall(r"<!--(.*?)-->", text or "", re.S)[:8]:
        c = re.sub(r"\s+", " ", m).strip()
        if len(c) >= 6:
            out.append(("comment", c[:120]))
    for m in _JS_SECRET_RE.findall(text or ""):
        v = str(m)
        out.append(("secret", v[:4] + "*" * max(0, len(v) - 4)))
    return out


def _js_seeds_sync(url: str) -> list:
    """抓首页与其引用的同源 JS，抽端点/密钥 → endpoint 种子（同步，跑在线程池）。"""
    try:
        import httpx
        p = urlparse(url)
        base = f"{p.scheme}://{p.netloc}/"
        texts = []
        with httpx.Client(verify=False, timeout=10, follow_redirects=True,
                          headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}) as c:
            r = c.get(base)
            html = r.text or ""
            texts.append(("index.html", html))
            for js_url in _js_script_urls(html, base)[:_JS_MAX_FILES]:
                try:
                    jr = c.get(js_url)
                    if jr.status_code != 200 or len(jr.content) > _JS_MAX_BYTES:
                        continue
                    texts.append((js_url.rsplit("/", 1)[-1][:40], jr.text or ""))
                except Exception:
                    continue
        # 结构化前端情报：接口/参数名/版本/硬编码凭据 → 记到模块级，Planner 每轮读
        try:
            from deepagent import js_intel as _ji

            _merged: dict = {}
            for _name, _text in texts:
                _merged = _ji.merge(_merged, _ji.extract(_text, base))
            if _merged:
                _ji.record(base, _merged)
                logger.info("js_intel_extracted", endpoints=len(_merged.get("endpoints") or []),
                            params=len(_merged.get("params") or []),
                            secrets=len(_merged.get("secrets") or []),
                            versions=len(_merged.get("versions") or []))
        except Exception as _je:  # noqa: BLE001
            logger.warning("js_intel_failed", error=str(_je)[:120])
        return _js_seeds_from_texts(texts, base)
    except Exception as e:
        logger.warning("js_extract_failed", error=str(e))
        return []


_JS_MAX_ENDPOINTS = 150
_JS_MAX_TOTAL = 210


def _js_seeds_from_texts(texts: list, base: str) -> list:
    """把 [(名字, 文本)] 抽成 endpoint/js-info 种子。

    端点与线索分开计价：端点配额满只停端点，线索（sourceMap/注释/密钥）
    必须继续抽——它们往往比第 151 个 API 路径更值钱。
    """
    seeds: list = []
    seen: set = set()
    endpoints = 0
    for name, text in texts:
        is_js = name.endswith(".js")
        for ep in _extract_js_endpoints(text, base):
            if endpoints >= _JS_MAX_ENDPOINTS:
                break
            if ep in seen:
                continue
            seen.add(ep)
            endpoints += 1
            seeds.append({
                "kind": "endpoint",
                "desc": f"端点: {ep}（{name}）"[:160],
                "evidence": f"from={'js' if is_js else 'html'}:{name}",
                "covered": False,
            })
        for kind, val in _extract_js_info(text)[:40]:
            key = f"{kind}:{val}"
            if key in seen:
                continue
            seen.add(key)
            seeds.append({
                "kind": "js-info",
                "desc": f"JS 线索[{kind}]: {val}（{name}）"[:160],
                "evidence": f"from={name}",
                "covered": False,
            })
            if len(seeds) >= _JS_MAX_TOTAL:
                return seeds
    return seeds


async def _run_js_seeds(url: str) -> list:
    return await asyncio.to_thread(_js_seeds_sync, url)


# ── Caido 观测：把"本目标真实往返"变成路径事实 ─────────────────────────
# 用户 2026-12-01 指出：Caido 是单独给 agent 用的代理，它的记录就是"哪些路径
# 真的通、真实状态码是什么"。用它做路径识别，比只看长度差异可靠；同时能把
# "同一条路重复打十几遍"的空转提前消掉。

def _caido_seeds_sync(url: str) -> list:
    """读 Caido 近期流量 → 200/3xx 观测路径作为 endpoint 种子。"""
    try:
        from deepagent import caido_intel as _ci

        data = _ci.intel(url)
        _ci.record(url, data)
        if data.get("ok"):
            logger.info("caido_intel_collected", host=data.get("host"),
                        routes=(data.get("stats") or {}).get("routes"),
                        ok200=(data.get("stats") or {}).get("ok200"))
        return _ci.seeds(data)
    except Exception as exc:  # noqa: BLE001
        logger.warning("caido_intel_failed", error=str(exc)[:120])
        return []


async def _run_caido_seeds(url: str) -> list:
    return await asyncio.to_thread(_caido_seeds_sync, url)


# ── 扩预扫（新增 4 路）：subfinder/dnsx/httpx/katana/gau/naabu ────────
#    全部 Go 单文件（langGraph/tools/），超时盒内运行，缺失/超时静默降级。
#    定位：机器枚举打底 → 子域全量发现、存活指纹、爬虫端点、历史 URL、
#    广扫端口（喂 nmap -sV 精测），把"信息收集"的确定性面撑到最宽。

async def _run_subfinder_seeds(domain: str) -> list:
    """subfinder 被动子域枚举（聚合 40+ 免费源），返回 subdomain 种子。"""
    from deepagent.graph import _SUBFINDER_BIN
    if not os.path.exists(_SUBFINDER_BIN) or not domain:
        return []
    cmd = [_SUBFINDER_BIN, "-d", domain, "-silent", "-timeout", "8"]
    out = await asyncio.to_thread(_run_cmd_capture, cmd, float(_SUBFINDER_TIMEOUT))
    seeds, seen = [], set()
    for line in out.splitlines():
        s = line.strip().lower().rstrip(".")
        if not s or s in seen or s == domain or not s.endswith("." + domain):
            continue
        seen.add(s)
        seeds.append({"kind": "subdomain", "desc": f"子域名: {s}",
                      "evidence": s, "covered": False})
        if len(seeds) >= 8:
            break
    return seeds


async def _run_dnsx_seeds(domain: str, subdomains: list) -> list:
    """dnsx 解析主域+已知子域（A/AAAA/CNAME），返回存活子域种子（含 IP）。

    输入子域来自 subfinder/crt.sh；resolve 失败（不存活）的行自然被过滤。
    """
    from deepagent.graph import _DNSX_BIN
    if not os.path.exists(_DNSX_BIN) or not domain:
        return []
    hosts = [domain] + [str(s) for s in (subdomains or []) if str(s).strip()]
    if not hosts:
        return []

    import tempfile
    in_path = tempfile.NamedTemporaryFile(suffix=".txt", delete=False).name
    try:
        with open(in_path, "w", encoding="utf-8") as f:
            f.write("\n".join(dict.fromkeys(hosts)))
    except Exception:
        return []
    cmd = [_DNSX_BIN, "-l", in_path, "-a", "-aaaa", "-cname", "-resp", "-silent"]
    out = await asyncio.to_thread(_run_cmd_capture, cmd, float(_DNSX_TIMEOUT))
    try:
        os.unlink(in_path)
    except Exception:
        pass

    seeds, seen = [], set()
    for line in out.splitlines():
        # dnsx -resp 行格式: host [TYPE] [DATA]，如 www.example.com [A] [104.20.23.154]
        parts = line.split()
        if len(parts) < 3:
            continue
        host = parts[0].strip().lower().rstrip(".")
        rtype = parts[1].strip("[]")
        data = parts[2].strip("[]")
        if not host or not data or host in seen:
            continue
        seen.add(host)
        seeds.append({"kind": "subdomain",
                      "desc": f"子域存活: {host} ({rtype})",
                      "evidence": f"{host} {rtype} {data}"[:70], "covered": False})
        if len(seeds) >= 8:
            break
    return seeds


async def _run_httpx_seeds(url: str) -> list:
    """httpx 存活+指纹探测（status/title/server/tech），返回 target-info 种子。"""
    from deepagent.graph import _HTTPX_BIN
    if not os.path.exists(_HTTPX_BIN):
        return []
    import tempfile
    out_path = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False).name
    cmd = [_HTTPX_BIN, "-u", url, "-sc", "-cl", "-title", "-td", "-web-server",
           "-silent", "-json", "-o", out_path, "-timeout", "10", "-retries", "1"]
    rc = await asyncio.to_thread(_run_cmd_sync, cmd, float(_HTTPX_TIMEOUT))
    if rc != 0:
        logger.warning("httpx_prescan_failed", url=url, rc=rc)

    seeds = []
    try:
        with open(out_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except json.JSONDecodeError:
                    continue
                status = d.get("status_code")
                length = d.get("content_length")
                title = str(d.get("title") or "")[:40]
                srv = str(d.get("webserver") or "")[:40]
                techs = ", ".join(str(t) for t in (d.get("tech") or [])[:6])
                # cdn_name/cdn_type（如 cloudflare/waf）暗示防护层，注入策略按此调整
                cdn = str(d.get("cdn_name") or "")
                cdn_waf = str(d.get("cdn_type") or "") == "waf"
                desc = f"存活指纹: status={status} len={length}"
                if title:
                    desc += f" title={title}"
                if srv:
                    desc += f" server={srv}"
                if techs:
                    desc += f" tech=[{techs}]"
                if cdn:
                    desc += f" cdn={cdn}{'(waf)' if cdn_waf else ''}"
                seeds.append({"kind": "target-info", "desc": desc[:150],
                              "evidence": f"{url} {techs}"[:120], "covered": False})
        seeds = seeds[:5]
    except Exception as e:
        logger.warning("httpx_seeds_parse_failed", error=str(e))
    finally:
        try:
            os.unlink(out_path)
        except Exception:
            pass
    return seeds


async def _run_katana_seeds(url: str) -> list:
    """katana 主动爬虫（深 2 层 + JS 提取 + 表单/端点），返回 endpoint 种子。"""
    from deepagent.graph import _KATANA_BIN
    if not os.path.exists(_KATANA_BIN):
        return []
    cmd = [_KATANA_BIN, "-u", url, "-d", "2", "-jc", "-c", "10",
           "-silent", "-timeout", "8"]
    out = await asyncio.to_thread(_run_cmd_capture, cmd, float(_KATANA_TIMEOUT))
    seeds, seen = [], set()
    for line in out.splitlines():
        u = line.strip()
        if (not u or u in seen
                or not (u.startswith("http://") or u.startswith("https://"))):
            continue
        seen.add(u)
        seeds.append({"kind": "endpoint", "desc": f"爬取端点: {u}"[:150],
                      "evidence": u[:120], "covered": False})
        if len(seeds) >= 15:
            break
    return seeds


async def _run_gau_seeds(domain: str) -> list:
    """gau 聚合历史 URL（Wayback/Common Crawl/OTX/URLScan），返回 historical-url 种子。

    --timeout 8 限单请求耗时（默认 45s 会让整路拖死）；整体 30s 超时盒兜底。
    """
    from deepagent.graph import _GAU_BIN
    if not os.path.exists(_GAU_BIN) or not domain:
        return []
    cmd = [_GAU_BIN, "--threads", "5", "--timeout", "8",
           "--providers", "wayback,commoncrawl,otx,urlscan", domain]
    out = await asyncio.to_thread(_run_cmd_capture, cmd, float(_GAU_TIMEOUT))
    seeds, seen = [], set()
    for line in out.splitlines():
        u = line.strip()[:120]
        if not u or u in seen or not (u.startswith("http://") or u.startswith("https://")):
            continue
        seen.add(u)
        seeds.append({"kind": "historical-url", "desc": f"历史端点: {u}",
                      "evidence": u, "covered": False})
        if len(seeds) >= 10:
            break
    return seeds


async def _run_naabu_ports(host: str) -> list:
    """naabu 广扫端口（top-1000，connect 扫描免特权），返回端口列表喂 nmap 精测。"""
    from deepagent.graph import _NAABU_BIN
    if not os.path.exists(_NAABU_BIN) or not host:
        return []
    cmd = [_NAABU_BIN, "-host", host, "-top-ports", "1000",
           "-silent", "-retries", "1"]
    out = await asyncio.to_thread(_run_cmd_capture, cmd, float(_NAABU_TIMEOUT))
    ports = []
    for line in out.splitlines():
        parts = line.strip().split(":")
        if len(parts) >= 2 and parts[-1].isdigit():
            ports.append(parts[-1])
    return sorted(set(ports), key=lambda p: int(p))[:50]


# ── 被动侦察（P2 OSINT）：证书透明度 / 历史端点 / DNS，不向目标发请求，
#    只查公开情报源，扩展攻击面认知。与主动扫描互补，任一源失败静默降级。──
async def _ct_subdomains(domain: str) -> list:
    """crt.sh 证书透明度日志 → 子域名种子（无 API key）。"""
    import httpx
    try:
        async with httpx.AsyncClient(timeout=_PASSIVE_TIMEOUT, follow_redirects=True) as client:
            r = await client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
            data = r.json()
    except Exception:
        return []
    subs: set = set()
    for entry in (data if isinstance(data, list) else []):
        for name in str(entry.get("name_value", "")).split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name and name.endswith("." + domain) and name != domain:
                subs.add(name)
    return [
        {"kind": "subdomain", "desc": f"子域名: {s}", "evidence": s, "covered": False}
        for s in sorted(subs)[:10]
    ]


async def _wayback_urls(domain: str) -> list:
    """Wayback Machine CDX API → 历史端点种子（无 API key）。"""
    import httpx
    try:
        async with httpx.AsyncClient(timeout=_PASSIVE_TIMEOUT, follow_redirects=True) as client:
            r = await client.get(
                "http://web.archive.org/cdx/search/cdx",
                params={"url": f"*.{domain}", "output": "json",
                        "fl": "original", "collapse": "urlkey", "limit": 30},
            )
            data = r.json()
    except Exception:
        return []
    urls: set = set()
    rows = data[1:] if isinstance(data, list) and data else []
    for row in rows:
        if isinstance(row, list) and row and row[0]:
            u = str(row[0]).strip()[:120]
            if u:
                urls.add(u)
    return [
        {"kind": "historical-url", "desc": f"历史端点: {u}", "evidence": u, "covered": False}
        for u in sorted(urls)[:10]
    ]


async def _dns_records(domain: str) -> list:
    """Google DoH → A/AAAA/CNAME/MX 记录种子（无 API key）。"""
    import httpx
    records = []
    for rtype in ("A", "AAAA", "CNAME", "MX"):
        try:
            async with httpx.AsyncClient(timeout=_PASSIVE_TIMEOUT, follow_redirects=True) as client:
                r = await client.get("https://dns.google/resolve",
                                     params={"name": domain, "type": rtype})
                data = r.json()
        except Exception:
            continue
        for ans in (data.get("Answer") or [])[:5]:
            records.append({
                "kind": "dns-record",
                "desc": f"DNS {rtype}: {ans.get('name', domain)} -> {str(ans.get('data', ''))[:60]}",
                "evidence": str(ans.get("data", ""))[:60],
                "covered": False,
            })
    return records[:10]


async def _run_passive_seeds(url: str) -> list:
    """被动侦察总入口（P2 OSINT）：子域名 + 历史端点 + DNS 并行，合并为种子。

    与主动扫描（nuclei/nmap/ffuf）互补：不向目标发请求，只查公开情报源，
    扩展攻击面（子域名/历史端点/关联域名）。任一源超时/失败静默降级，绝不阻塞。
    """
    from urllib.parse import urlparse
    host = (urlparse(url).hostname or "").strip().lower()
    if not host:
        return []
    labels = host.split(".")
    # IP 目标（全数字标签）跳过被动侦察
    if all(p.isdigit() for p in labels):
        return []
    # 注册域近似：取最后两级标签，便于查兄弟子域名
    domain = ".".join(labels[-2:]) if len(labels) >= 2 else host
    results = await asyncio.gather(
        _ct_subdomains(domain),
        _wayback_urls(domain),
        _dns_records(domain),
        return_exceptions=True,
    )
    seeds: list = []
    for part in results:
        if isinstance(part, list):
            seeds.extend(part)
    return seeds


async def _run_lanes(coros: list, budget: float, stage: str, timeouts: dict | None = None) -> list:
    """并发跑一组预扫通道，最多等 budget 秒，超时的通道取消并当作空结果。

    `gather(return_exceptions=True)` 只兜"抛错"，兜不住"卡住"：nuclei 撞上挂起
    的服务、nmap 扫一个大网段，都能跑十几分钟，把整轮任务堵在 scan_start 上，
    用户看到的只是"一直在扫描"。这里给整体设上限，到点用已完成的部分继续。
    """
    task_timeout = float(os.environ.get("PRESCAN_LANE_TIMEOUT", "25") or 25)
    heavy_timeout = float(os.environ.get("PRESCAN_HEAVY_TIMEOUT", "120") or 120)

    async def _one(idx: int, coro) -> list:
        _t = time.monotonic()
        _to = float((timeouts or {}).get(idx) or (heavy_timeout if idx in (timeouts or {}) else task_timeout))
        try:
            return await asyncio.wait_for(coro, timeout=_to)
        except asyncio.TimeoutError:
            logger.warning("prescan_lane_timeout", stage=stage, lane=idx,
                           timeout=round(_to, 1), elapsed=round(time.monotonic() - _t, 1))
            return []
        except Exception as exc:  # noqa: BLE001
            logger.warning("prescan_lane_error", stage=stage, lane=idx,
                           error=str(exc)[:160], elapsed=round(time.monotonic() - _t, 1))
            return []
        finally:
            _el = time.monotonic() - _t
            if _el >= 8:
                logger.info("prescan_lane_slow", stage=stage, lane=idx, elapsed=round(_el, 1))

    tasks = [asyncio.ensure_future(_one(i, c)) for i, c in enumerate(coros)]
    if not tasks:
        return []
    done, pending = await asyncio.wait(tasks, timeout=budget)
    if pending:
        logger.warning("prescan_budget_exhausted", stage=stage, budget=budget,
                       done=len(done), cancelled=len(pending))
        for t in pending:
            t.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    results: list = []
    for t in tasks:
        if t.cancelled():
            results.append([])
            continue
        exc = t.exception()
        if exc is not None:
            logger.warning("prescan_lane_failed", stage=stage, error=str(exc)[:200])
            results.append([])
        else:
            results.append(t.result())
    return results


def _surface_inventory_sync(url: str) -> str:
    """同步采集目标测绘信息（首页指纹 / 同源入口 / 表单 / 模块 / 软 404 基线）。"""
    import re as _re
    import httpx as _httpx
    from urllib.parse import urljoin, urlparse

    base = urlparse(url)
    origin = f"{base.scheme}://{base.netloc}"

    def _parse(text: str) -> str:
        lines = []
        title = _re.search(r"<title[^>]*>(.*?)</title>", text, _re.S | _re.I)
        gen = _re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', text, _re.I)
        lines.append(f"标题: {(title.group(1).strip()[:80] if title else '')}")
        if gen:
            lines.append(f"generator: {gen.group(1)[:40]}")
        links = _re.findall(r'href=["\']([^"\'#]+)["\']', text, _re.I)
        forms = _re.findall(r"<form[^>]*>", text, _re.I)
        inputs = _re.findall(r'<input[^>]+name=["\']([^"\']+)', text, _re.I)
        modules = sorted({m for m in _re.findall(r"[?&]m=([A-Za-z0-9_]+)", text)})
        actions = []
        for f in forms[:5]:
            act = _re.search(r'action=["\']([^"\']*)', f, _re.I)
            meth = _re.search(r'method=["\']([^"\']*)', f, _re.I)
            actions.append(f"{meth.group(1).upper() if meth else 'GET'} {act.group(1)[:50] if act else ''}")
        paths = []
        for l in links:
            p = urlparse(urljoin(origin + "/", l))
            if p.netloc == base.netloc and p.path not in paths:
                paths.append(p.path)
        if paths:
            lines.append("同源入口: " + " ".join(paths[:18]))
        if modules:
            lines.append("模块(m=): " + ",".join(modules[:12]))
        if actions:
            lines.append("表单: " + " | ".join(actions))
        if inputs:
            lines.append("表单参数: " + ",".join(list(dict.fromkeys(inputs))[:12]))
        return "\n".join(x for x in lines if not x.endswith(": ") and not x.endswith(":"))

    try:
        with _httpx.Client(timeout=6, verify=False, follow_redirects=True,
                           headers={"User-Agent": "Mozilla/5.0"}) as c:
            r = c.get(url)
            text = r.text[:200000]
            lines = [f"基线: {r.status_code} len={len(r.content)}",
                     "Server: " + str(r.headers.get("server", ""))[:40],
                     "X-Powered-By: " + str(r.headers.get("x-powered-by", ""))[:40],
                     "Cookie: " + ",".join(list(r.cookies.keys())[:6])]
            lines.append(_parse(text))
            probe = c.get(urljoin(origin + "/", "/__probe_%d" % (int(time.time()) % 99999)))
            same = (probe.status_code == r.status_code and abs(len(probe.content) - len(r.content)) < 64)
            lines.append(f"软404探测: probe={probe.status_code}/{len(probe.content)} "
                         + ("与首页几乎一致 → 任意路径都回首页，200 不等于存在" if same else "与首页不同 → 200 可作存在性参考"))
            # 路由语法可达性：模块名不等于能调度。只有真返回内容的写法才值得做参数探测，
            # 否则会把"全站 200 兜底页"误当成参数有效（蝉知/泽元这类 CMS 的典型陷阱）。
            mods = set(_re.findall(r"[?&]m=([A-Za-z0-9_]+)", text))
            mods |= set(_re.findall(r"/index\.php/([A-Za-z0-9_]+)(?:[/.\-]|$)", text))
            mods = sorted(m for m in mods if m not in ("index", "index.php"))
            _auth = {"user", "member", "admin", "login", "account", "ucenter"}
            mods.sort(key=lambda m: 0 if m in _auth else 1)  # 登录面优先验证
            soft_base = (probe.status_code, len(probe.content)) if same else None
            verified = []
            for m in mods[:8]:
                for f in (("login", "index") if m in ("user", "member", "admin", "login", "account", "ucenter") else ("index",)):
                    q = f"/index.php?m={m}&f={f}"
                    try:
                        vr = c.get(urljoin(origin + "/", q))
                    except Exception:
                        continue
                    if soft_base and vr.status_code == soft_base[0] and abs(len(vr.content) - soft_base[1]) < 64:
                        continue  # 与兜底页同形 → 这种写法不调度
                    if vr.status_code >= 400:
                        continue  # 404/403 说明这条语法族也不通
                    t2 = _re.search(r"<title[^>]*>(.*?)</title>", vr.text, _re.S | _re.I)
                    verified.append(f"{q} {vr.status_code}/{len(vr.content)} "
                                    f"{(t2.group(1).strip()[:24] if t2 else '')}")
                    break
            if verified:
                lines.append("语法族: query(?m=&f=) 可达 → 参数探测只对下列 URL 做，别再猜伪静态路径")
                lines.append("可达入口: " + " | ".join(verified[:6]))
            return "\n".join(lines)[:2600]
    except Exception as e:
        return f"（测绘失败: {type(e).__name__}）"


def _framework_base(url: str, final_url: str = "") -> str:
    """取 scheme://host[:port]（优先用请求后的 final_url，避免被 301 换域）。"""
    from urllib.parse import urlparse
    for cand in (final_url, url):
        try:
            p = urlparse(str(cand or ""))
            if p.scheme and p.netloc:
                return f"{p.scheme}://{p.netloc}"
        except Exception:  # noqa: BLE001
            continue
    return ""


def _framework_soft404(client, base: str) -> int:
    """量一次软 404 基线（框架目录探测要拿它过滤"假命中"）。"""
    import uuid
    try:
        r = client.request("GET", f"{base}/__dsec_{uuid.uuid4().hex[:8]}__",
                           follow=True, save=False, label="framework_soft404")
        status = int(r.get("status") or 0)
        length = int(r.get("len") or 0)
        if status == 200 and length > 0:
            return length
    except Exception:  # noqa: BLE001
        pass
    return 0


def _framework_probe_sync(url: str, product: str = "", max_paths: int = 24) -> dict:
    """同步实现：GET 首页 → 识别框架 → 只打它的专属目录 → 登记结论。

    给预扫通道和 `framework_probe` 工具共用；结果同时写进
    `framework_paths.record()`，Planner 的 `framework_view` 从这里读。
    """
    from deepagent import framework_paths as fp

    empty = {"ok": False, "products": [], "probes": [], "hits": [], "forbidden": [],
             "probe": "", "stats": {}}
    py = (_executors or {}).get("python")
    client = getattr(py, "http", None)
    if client is None:
        return {**empty, "probe": "http 客户端未初始化，无法探测框架目录"}

    home: dict = {}
    try:
        home = client.request("GET", url, follow=True, save=False, label="framework_detect") or {}
    except Exception as e:  # noqa: BLE001
        logger.warning("framework_detect_failed", error=str(e)[:160])

    base = _framework_base(url, str(home.get("final_url") or home.get("url") or "")) or str(url or "")
    headers = home.get("headers") if isinstance(home.get("headers"), dict) else {}
    cookie_hdr = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "set-cookie":
            cookie_hdr = v if isinstance(v, str) else "; ".join(str(x) for x in v)
    baseline = _framework_soft404(client, base) if base else 0

    if product:
        r = fp.probe(client, base, product, max_paths=max_paths, delay=0.05,
                     session="fw", soft404_baseline=baseline)
        out = {
            "ok": bool(r.get("ok")),
            "products": [{"id": r.get("product"), "name": r.get("name"), "score": 0, "signals": ["manual"]}],
            "probes": [r],
            "hits": [{**h, "product": r.get("product"), "product_name": r.get("name")}
                     for h in (r.get("hits") or [])],
            "forbidden": [{**h, "product": r.get("product"), "product_name": r.get("name")}
                          for h in (r.get("forbidden") or [])],
            "probe": r.get("probe") or "",
            "stats": {**(r.get("stats") or {}),
                      "products": 1,
                      "paths_tried": int((r.get("stats") or {}).get("tried") or 0)},
        }
    else:
        out = fp.detect_and_probe(
            client, base, text=str(home.get("text") or ""), headers=headers,
            cookies=cookie_hdr, server=str((headers or {}).get("server") or ""),
            surface={"target": base, "routes": [],
                     "soft404": {"known": baseline > 0, "baseline": baseline, "note": "framework"}},
            max_products=2, max_paths=max_paths, session="fw",
        )
    try:
        fp.record(url, out)
    except Exception:  # noqa: BLE001
        pass
    logger.info("framework_probe_done", target=fp.url_key(url),
                products=[str(p.get("id")) for p in (out.get("products") or [])],
                hits=len(out.get("hits") or []),
                forbidden=len(out.get("forbidden") or []),
                tried=int((out.get("stats") or {}).get("paths_tried") or 0),
                soft404=baseline)
    return out


def _framework_seeds(out: dict) -> list:
    """把探测结论转成测绘种子（确定性事实：命中的目录/需鉴权的入口）。"""
    seeds: list = []
    for h in (out.get("hits") or []):
        seeds.append({
            "kind": "directory",
            "desc": (f"框架 {h.get('product_name') or h.get('product')} 专属目录命中 "
                     f"{h.get('path')}（{h.get('status')}，{h.get('note') or '无说明'}）"),
            "evidence": str(h.get("url") or ""),
        })
    for h in (out.get("forbidden") or []):
        seeds.append({
            "kind": "directory",
            "desc": (f"框架 {h.get('product_name') or h.get('product')} 专属入口存在但需鉴权 "
                     f"{h.get('path')}（{h.get('status')}，{h.get('note') or '无说明'}）"),
            "evidence": str(h.get("url") or ""),
        })
    return seeds


async def _run_framework_seeds(url: str) -> list:
    """框架特征通道：识别框架 → 只打它的专属目录（不是拿通用字典盲扫）。"""
    try:
        out = await asyncio.to_thread(_framework_probe_sync, url)
    except Exception as e:  # noqa: BLE001
        logger.warning("framework_seeds_failed", error=str(e)[:160])
        return []
    if not isinstance(out, dict):
        return []
    return _framework_seeds(out)


async def _run_surface_inventory(url: str) -> list:
    """确定性测绘通道：思考前把目标结构摊开。"""
    try:
        text = await asyncio.to_thread(_surface_inventory_sync, url)
    except Exception:
        return []
    if not text or text.startswith("（测绘失败"):
        return []
    logger.info("surface_inventory_done", chars=len(text))
    return [{"kind": "inventory", "desc": text, "evidence": ""}]


# ── 确定性种子 vs 假设种子 ───────────────────────────────────────────
# 「确定性」= 扫描器/解析器直接产出的客观事实：目录路径、JS 端点、端口、
# 指纹、子域……不依赖任何启发式打分。这类结果不做条数裁剪（只做完全
# 相同的去重），否则就是拿"看着像噪声"的判断去否定枚举事实。
# 只有 CVE 匹配/暴露面假设这类"待验证的猜测"才限量，避免挤掉确定性结果。
_PRESCAN_FACT_KINDS = frozenset({
    "directory", "endpoint", "js-info", "inventory", "target-info",
    "port", "subdomain", "dns-record", "historical-url", "tech",
})
_PRESCAN_MAX_HYPOTHESES = 40


# 后台入口确定性探测：不管扫描器有没有跑出来，这几个路径都要亲口问一次。
# 2026-12-02 实测：目标后台是 /admin.php?m=user&f=login，但 dirsearch 只回 2 条、
# 测绘 289 条里 real 只有 6 条且不含 /admin.php，模型于是根本不知道后台在哪，
# 拿后台口令去试前台会员登录，报告写"口令无效"。
_ADMIN_ENTRY_PATHS = (
    "/admin.php", "/admin/", "/admin/index.php", "/admin/login.php",
    "/manage/", "/console/", "/login", "/login.php", "/wp-login.php",
    "/administrator/", "/system/", "/index.php?m=admin&f=login",
)
_JS_LOC_RE = re.compile(
    r"(?:self|top|window|document|parent)\s*\.\s*location(?:\s*\.\s*href)?\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)


def _run_admin_probe_sync(url: str) -> list:
    """同步探测后台入口 + 解析 JS 跳转壳页（`self.location='...login'`）→ 种子列表。"""
    from urllib.parse import urljoin, urlsplit

    base = _framework_base(url)
    if not base:
        return []
    try:
        cli = _http_client_for_session("prescan")
    except Exception:  # noqa: BLE001
        return []
    seeds: list = []
    seen: set = set()

    def _add(u: str, status: int, why: str) -> None:
        key = u.rstrip("/")
        if key in seen:
            return
        seen.add(key)
        seeds.append({"url": u, "kind": "directory",
                      "desc": f"后台/管理入口候选 {urlsplit(u).path or '/'}（{status}）{why}"[:160],
                      "evidence": u, "why": "admin_entry"})

    for path in _ADMIN_ENTRY_PATHS:
        u = urljoin(base + "/", path.lstrip("/"))
        try:
            out = cli.request(method="GET", url=u, follow=False, timeout=8, save=False)
        except Exception:  # noqa: BLE001
            continue
        status = int((out or {}).get("status") or 0)
        if status not in (200, 301, 302, 303, 401, 403):
            continue
        body = str((out or {}).get("text") or "")
        loc = ""
        m = _JS_LOC_RE.search(body)
        if m:
            target = urljoin(u, m.group(1))
            _add(target, status, "（JS 跳转指向的登录页）")
            loc = target
        if status in (401, 403):
            _add(u, status, "（存在但受限）")
        elif status in (301, 302, 303):
            _add(u, status, "（重定向）")
        elif len(body) >= 200 and "login" not in body.lower()[:400].replace("login", "login"):
            _add(u, status, "")
        elif len(body) >= 200:
            _add(u, status, "")
        if loc:
            continue
    if seeds:
        logger.info("admin_probe_done", base=base, count=len(seeds),
                    urls=[s.get("url") for s in seeds[:6]])
    return seeds


async def _run_admin_probe(url: str) -> list:
    try:
        return await asyncio.wait_for(asyncio.to_thread(_run_admin_probe_sync, url), timeout=40)
    except Exception as e:  # noqa: BLE001
        logger.warning("admin_probe_failed", error=str(e)[:120])
        return []


async def _run_prescan(url: str) -> list:
    """确定性预扫总入口（12 路，两波执行）：

    第一波（相互独立，并行）：nuclei / ffuf / dirsearch / httpx / katana（主动）+
    JS 线索 + 被动 OSINT + subfinder / gau / naabu + 攻击面测绘 + 框架专属目录；
    第二波（依赖第一波产物）：dnsx 解析第一波发现的子域、nmap -sV
    精测 naabu 命中的端口（naabu 无果则退化 --top-ports 100）.

    任一环节超时/失败/工具缺失均静默降级（空列表），绝不阻塞任务。
    两波各自有硬预算（PRESCAN_WAVE1 / 余量），到点取消未完成的通道。
    合并时按 lane 轮流抽取（round-robin）：确定性事实（目录/端点/JS 线索/
    端口/指纹等）全量保留，假设类种子（CVE/暴露面）另设上限。
    """
    from urllib.parse import urlparse
    _t0 = time.monotonic()
    host = (urlparse(url).hostname or "").strip().lower()
    labels = host.split(".") if host else []
    domain = ".".join(labels[-2:]) if len(labels) >= 2 else host
    _is_ip = bool(labels) and all(p.isdigit() for p in labels)

    wave1 = await _run_lanes([
        _run_nuclei_seeds(url),
        _run_ffuf_seeds(url),
        _run_dirsearch_seeds(url),
        _run_httpx_seeds(url),
        _run_katana_seeds(url),
        _run_js_seeds(url),
        _run_caido_seeds(url),
        _run_passive_seeds(url),
        _run_subfinder_seeds(domain) if domain and not _is_ip else _no_seeds(),
        _run_gau_seeds(domain) if domain and not _is_ip else _no_seeds(),
        _run_naabu_ports(host) if host else _no_seeds(),
        _run_surface_inventory(url),
        _run_framework_seeds(url),
        _run_admin_probe(url),
    ], budget=min(_PRESCAN_WAVE1, _PRESCAN_BUDGET), stage="wave1",
       timeouts={0: None, 1: None, 2: 160, 3: None, 4: None, 10: None})
    (nuclei_seeds, ffuf_seeds, dirsearch_seeds, httpx_seeds, katana_seeds,
     js_seeds, caido_seeds, passive_seeds, subfinder_seeds, gau_seeds, naabu_ports,
     surface_seeds, framework_seeds, admin_seeds) = wave1
    # 每路结果计数：扫描器"零结果"要能区分「工具失败」与「确实没东西」
    logger.info(
        "prescan_wave1_counts",
        nuclei=len(nuclei_seeds or []), ffuf=len(ffuf_seeds or []),
        dirsearch=len(dirsearch_seeds or []), httpx=len(httpx_seeds or []),
        katana=len(katana_seeds or []), js=len(js_seeds or []),
        caido=len(caido_seeds or []),
        passive=len(passive_seeds or []), subfinder=len(subfinder_seeds or []),
        gau=len(gau_seeds or []), naabu=len(naabu_ports or []),
        surface=len(surface_seeds or []), framework=len(framework_seeds or []),
        admin=len(admin_seeds or []),
    )

    # 收集第一波已发现子域（subfinder + 被动侦察 crt.sh）→ 交 dnsx 解析存活
    sub_names: list = []
    for part in (subfinder_seeds, passive_seeds):
        if isinstance(part, list):
            for s in part:
                if isinstance(s, dict) and s.get("kind") == "subdomain":
                    sub_names.append(str(s.get("evidence") or "").strip())
    sub_names = [s for s in dict.fromkeys(sub_names) if s][:15]
    if isinstance(subfinder_seeds, dict):  # 异常对象防御
        subfinder_seeds = []
    _nm_ports = naabu_ports if isinstance(naabu_ports, list) and naabu_ports else None

    _wave2_budget = max(_PRESCAN_WAVE2_MIN, _PRESCAN_BUDGET - (time.monotonic() - _t0))
    wave2 = await _run_lanes([
        _run_dnsx_seeds(domain, sub_names) if domain and not _is_ip else _no_seeds(),
        _run_nmap_seeds(url, _nm_ports) if host else _no_seeds(),
    ], budget=_wave2_budget, stage="wave2", timeouts={0: None, 1: None})
    dnsx_seeds, nmap_seeds = wave2
    dnsx_seeds = dnsx_seeds if isinstance(dnsx_seeds, list) else []
    nmap_seeds = nmap_seeds if isinstance(nmap_seeds, list) else []

    lanes = [l for l in (admin_seeds, surface_seeds, framework_seeds, js_seeds, caido_seeds,
                         dirsearch_seeds, nuclei_seeds, nmap_seeds, ffuf_seeds,
                         httpx_seeds, katana_seeds, passive_seeds, subfinder_seeds,
                         dnsx_seeds, gau_seeds)
             if isinstance(l, list)]
    # round-robin 交错 + 完整 desc 指纹去重；确定性事实不设条数上限
    # （dirsearch/JS 抽出来的东西是枚举事实，丢了 Planner 就只能盲猜），
    # 假设类（nuclei cve-match/exposure/info）限量避免挤占注意力。
    seen: set = set()
    unique: list = []
    hypotheses = 0
    remaining = lanes
    while remaining:
        next_remaining: list = []
        for lane in remaining:
            if not lane:
                continue
            s = lane.pop(0)
            sig = f"{s.get('kind')}|{s.get('desc')}"
            if sig in seen:
                pass
            elif s.get("kind") in _PRESCAN_FACT_KINDS:
                seen.add(sig)
                unique.append(s)
            elif hypotheses < _PRESCAN_MAX_HYPOTHESES:
                seen.add(sig)
                unique.append(s)
                hypotheses += 1
            if lane:
                next_remaining.append(lane)
        remaining = next_remaining
    return unique


def _pending_questions_of(planner_raw) -> list:
    """从 planner（Pydantic 或 dict）取待回答的卡点问题。"""
    if not planner_raw:
        return []
    qs = (planner_raw.get("user_questions") if isinstance(planner_raw, dict)
          else getattr(planner_raw, "user_questions", None))
    return [q for q in (qs or [])
            if isinstance(q, dict) and str(q.get("status") or "pending") == "pending"]


def _stop_reason_of(planner_raw) -> str:
    if not planner_raw:
        return ""
    if isinstance(planner_raw, dict):
        return str(planner_raw.get("stop_reason") or "")
    return str(getattr(planner_raw, "stop_reason", "") or "")


async def _run_agent(
    session_id: str,
    clean_goal: str,
    enriched_goal: str,
    thread_id: str,
    max_iter: int,
    send,
    stop: asyncio.Event,
) -> tuple[str, list, dict]:
    """执行 agent 流，流式推送进度，返回 (summary, findings, attack_state)。

    clean_goal   用户本轮原始目标（写会话记忆用，不含历史前缀）；
    enriched_goal 拼接了会话历史的完整目标（喂给 agent 图用）；
    stop         协作式停止标志——打断时置位，本函数在每个流事件处
                 检查并主动退出（不发送 done，interrupted 由打断方发送）。
    attack_state 本轮结构化战果（确认漏洞/资产面板/未破门槛），供会话记忆复用。
    """
    agent = _make_agent(max_iterations=max_iter)
    # 事实库按会话隔离：planner/executor 通过 caido_facts.active_session() 取到本会话的仓库。
    try:
        from deepagent import caido_facts as _cf_act
        from deepagent import target_scope as _tgt
        _tgt_fp = _tgt.target_from_goal(clean_goal) or _tgt.target_from_goal(enriched_goal)
        _cf_act.set_active_session(session_id, target_fp=_tgt_fp)
        try:
            from deepagent import interaction as _interaction_mod
            _interaction_mod.set_answer_lookup(
                lambda qid, _sid=session_id: _lookup_stored_answer(_sid, qid))
        except Exception:  # noqa: BLE001
            pass
    except Exception as _ec_facts:  # noqa: BLE001
        logger.warning("facts_session_attach_failed", error=str(_ec_facts)[:120])
    # 敏感动作的已获允许要跨任务带着走：新 graph 实例的 planner.consents 是空的，
    # 不带的话续跑会再次弹"是否允许爆破"（consent.sync 只从 agent.consents 合并）。
    try:
        agent.graph.consents = dict(_hydrate_consents(session_id))
    except Exception as _ec_attach:  # noqa: BLE001
        logger.warning("consent_attach_failed", error=str(_ec_attach)[:120])
    _running_agents[session_id] = agent   # 注册，供 steer 消息运行时注入纠偏指令
    # S5：pause 节点要靠它找到"正在等的是哪个会话"
    try:
        agent.graph.session_id = session_id
    except Exception as _esid:  # noqa: BLE001
        logger.warning("session_id_attach_failed", error=str(_esid)[:120])
    last_summary = ""
    last_key_findings: list = []
    last_final_report: str | None = None
    last_report_kind: str = "full"
    last_state = None
    interrupted = False
    _sent_qids: set = set()
    _tool_started: set = set()      # S2：已发过 tool_start 的 round:index
    _tool_finished: set = set()     # S2：已发过 tool_end 的 round:index

    try:
        # ── 会话复用：同一会话、同一目标、状态还新鲜 → 不再全量预扫 ────────────
        # （2026-12-03）用户追问/续测时最刺眼的问题就是"又说一遍预扫"。这里优先用
        # 会话落盘的 surface + seeds；只有目标变了 / 超过 SESSION_FRESH_SECONDS /
        # 用户明确说"重新扫"时才重跑预扫。
        _ss: dict = {}
        _ssmod = None
        try:
            from deepagent import session_state as _ssmod
            _ss = _ssmod.load(session_id) or {}
        except Exception as _es:  # noqa: BLE001
            logger.warning("session_state_load_failed", session_id=session_id, error=str(_es)[:120])
            _ssmod = None
            _ss = {}
        _prior_surface = _ss.get("surface") if isinstance(_ss.get("surface"), dict) else None
        _force_rescan = bool(re.search(r"(重新扫|重扫|再扫一遍|重新测|重测|重新探测|从头再测)",
                                       str(clean_goal or "")))

        # ── 确定性扫描种子：nuclei + nmap + ffuf 预扫（超时盒内并行、同 URL 缓存），
        #    结果作为种子注入 Planner（机器枚举打底，模型只做关联/裁决）──
        scan_seeds: list = []
        _scan_url = _pick_scan_url(clean_goal, enriched_goal)
        _same_target = bool(_scan_url and _ssmod and _ss.get("target")
                            and _ssmod.same_target(_scan_url, str(_ss.get("target") or "")))
        _reuse = bool(_same_target and not _force_rescan and _ssmod
                      and _ssmod.fresh(session_id)
                      and (_ss.get("seeds") or _prior_surface))
        if _scan_url and _reuse:
            scan_seeds = [x for x in (_ss.get("seeds") or []) if isinstance(x, dict)]
            if not scan_seeds:
                scan_seeds = _cached_scan(_scan_url)
            logger.info("prescan_reused_session_state", session_id=session_id, target=_scan_url,
                        seeds=len(scan_seeds), age_s=round(_ssmod.age(session_id), 1),
                        surface_routes=len((_prior_surface or {}).get("routes") or []))
            await send({"type": "scan_seeds", "target": _scan_url, "count": len(scan_seeds),
                        "items": scan_seeds, "reused": True})
        elif _scan_url:
            _cached = _cached_scan(_scan_url)
            if _cached:
                scan_seeds = _cached
                logger.info("prescan_cache_hit", target=_scan_url, seeds=len(scan_seeds))
                # 指纹/目录状态会变，缓存命中也要刷新框架通道（轻量、确定性、~20s）；
                # 否则第二轮会完全没有 framework_probe_done，框架识别直接失效。
                try:
                    _fw = await _run_framework_seeds(_scan_url)
                    _seen = {(str(s.get("url") or ""), str(s.get("kind") or ""))
                             for s in scan_seeds if isinstance(s, dict)}
                    _added = 0
                    for _s in (_fw or []):
                        if not isinstance(_s, dict):
                            continue
                        _k = (str(_s.get("url") or ""), str(_s.get("kind") or ""))
                        if _k in _seen:
                            continue
                        _seen.add(_k)
                        scan_seeds.append(_s)
                        _added += 1
                    if _added:
                        _remember_scan(_scan_url, scan_seeds)
                    logger.info("prescan_cache_framework_refresh",
                                target=_scan_url, added=_added, seeds=len(scan_seeds))
                except Exception as _ef:  # noqa: BLE001
                    logger.warning("prescan_cache_framework_failed", error=str(_ef)[:120])
            else:
                await send({"type": "scan_start", "target": _scan_url})
                scan_seeds = await _run_prescan(_scan_url)
                _remember_scan(_scan_url, scan_seeds)
            await send({"type": "scan_seeds", "target": _scan_url,
                        "count": len(scan_seeds), "items": scan_seeds})

        # ── 流式输出：把报告生成过程按 delta 帧推给前端（协议 v2）─────────────
        # 只有 summarizer 的报告走真流式；planner/reflector 的 JSON 不推（滚屏反而不可读）。
        _delta_buf: list = []
        _delta_t = [time.monotonic()]

        async def _on_delta(piece: str) -> None:
            if not piece:
                return
            _delta_buf.append(piece)
            _n = sum(len(x) for x in _delta_buf)
            _now = time.monotonic()
            if _n >= 48 or (_now - _delta_t[0]) >= 0.06:
                await send({"type": "delta", "text": "".join(_delta_buf), "node": "summarizer"})
                _delta_buf.clear()
                _delta_t[0] = _now

        try:
            agent.graph.on_delta = _on_delta
        except Exception as _ed:  # noqa: BLE001
            logger.warning("delta_sink_attach_failed", error=str(_ed)[:100])

        async for event in agent.stream(
                enriched_goal, thread_id=thread_id, scan_seeds=scan_seeds,
                prior_surface=(_prior_surface if _same_target else None)):
            if stop.is_set():
                interrupted = True
                logger.info("agent_stopped_by_flag", session_id=session_id)
                break
            for node_name, state in event.items():
                last_state = state
                # 总结报告：在 summarizer 事件里直接捕获，不依赖"最后一个事件"
                # （LangGraph 部分版本不产出末端节点事件，仅靠 last_state 会丢报告）
                if node_name == "summarizer":
                    _fr = _sget(state, "final_report", None)
                    if _fr:
                        last_final_report = _fr
                        last_report_kind = str(_sget(state, "report_kind", "full") or "full")

                round_   = _sget(state, "execution_round", 0)
                tasks    = _extract_tasks(state)
                results  = _extract_results(state)
                summary, key_findings, next_direction, finding_level, next_payloads, confirmed_vulns = _extract_reflection(node_name, state)
                reasoning = _extract_planner_reasoning(state) if node_name == "planner" else ""
                should_continue = _sget(state, "should_continue", True)

                # 提取当前 vuln_focus
                vuln_focus = ""
                skill_blocks, skill_stats = [], {}
                planner_raw = _sget(state, "planner")
                if planner_raw:
                    if isinstance(planner_raw, dict):
                        vuln_focus = planner_raw.get("current_vuln_focus", "") or ""
                        skill_blocks = planner_raw.get("skill_blocks") or []
                        skill_stats = planner_raw.get("skill_stats") or {}
                    else:
                        vuln_focus = getattr(planner_raw, "current_vuln_focus", "") or ""
                        skill_blocks = getattr(planner_raw, "skill_blocks", []) or []
                        skill_stats = getattr(planner_raw, "skill_stats", {}) or {}

                if summary:
                    last_summary = summary
                    last_key_findings = key_findings

                # ── 工具卡片（S2）：规划出任务就发 tool_start，拿到结果发 tool_end ──
                # 前端按 round+序号把两件事对应到同一行，用户能看到"正在打哪个接口"，
                # 而不是等整轮结束才一次蹦出十条结果。
                if node_name == "planner":
                    for _ti, _t in enumerate(tasks[:12]):
                        _tid = f"{round_}:{_ti}"
                        if _tid in _tool_started:
                            continue
                        _tool_started.add(_tid)
                        await send({
                            "type": "tool_start",
                            "id": _tid,
                            "round": round_,
                            "tool": _t.get("tool") or "",
                            "desc": _t.get("description") or "",
                            "args": _tool_args_brief(_t.get("arguments") or {}),
                        })
                _raw_results = _sget(state, "current_results", []) or []
                if _raw_results:
                    for _ri, _r in enumerate(_raw_results[:12]):
                        _tid = f"{round_}:{_ri}"
                        if _tid in _tool_finished:
                            continue
                        _tool_finished.add(_tid)
                        _t = _r.get("task") or ({**tasks[_ri]} if _ri < len(tasks) else {})
                        _ok = _r.get("success") is not False
                        await send({
                            "type": "tool_end",
                            "id": _tid,
                            "round": round_,
                            "tool": _r.get("tool") or _t.get("tool") or "",
                            "desc": _t.get("description") or "",
                            "args": _tool_args_brief(_t.get("arguments") or {}),
                            "ok": _ok,
                            "brief": _tool_result_brief(_r),
                            "preview": _tool_preview(_r),
                            "facts_added": int(_r.get("facts_added") or 0),
                        })

                await send({
                    "type":             "progress",
                    "node":             node_name,
                    "round":            round_,
                    "tasks":            tasks,
                    "results":          results,
                    "summary":          summary,
                    "key_findings":     key_findings,
                    "next_direction":   next_direction,
                    "reasoning":        reasoning,
                    "should_continue":  should_continue,
                    "vuln_focus":       vuln_focus,
                    "finding_level":    finding_level,
                    "next_payloads":    next_payloads,
                    "confirmed_vulns":  confirmed_vulns,
                    "skill_blocks":     skill_blocks,
                    "skill_stats":      skill_stats,
                    "questions":        _pending_questions_of(planner_raw),
                    "stop_reason":      _stop_reason_of(planner_raw),
                })

                # 测试文档推送：planner 生成/修订 test_plan 后单独发事件供前端展示
                # （首轮为完整文档；中间轮为修订版，前端原地更新同一卡片）
                if node_name == "planner":
                    tp_raw = planner_raw
                    tp_dict = None
                    total_rounds = None
                    if tp_raw:
                        if isinstance(tp_raw, dict):
                            tp_dict = tp_raw.get("test_plan")
                            total_rounds = tp_raw.get("total_rounds")
                        else:
                            tp_dict = getattr(tp_raw, "test_plan", None)
                            total_rounds = getattr(tp_raw, "total_rounds", None)
                    if isinstance(tp_dict, dict) and tp_dict.get("directions"):
                        await send({
                            "type":         "test_plan",
                            "round":        round_,
                            "total_rounds": total_rounds,
                            "plan":         tp_dict,
                        })

                    # 卡点提问：新出现的待回答问题单独推一条 question 事件
                    _new_qs = [q for q in _pending_questions_of(planner_raw)
                               if q.get("id") and str(q.get("id")) not in _sent_qids]
                    if _new_qs:
                        _bank = _QUESTION_BANK.setdefault(session_id, {})
                        _meta = _QUESTION_META.setdefault(session_id, {})
                        for _q in _new_qs:
                            _qid_new = str(_q.get("id"))
                            _bank[_qid_new] = str(_q.get("question") or "")
                            # 存完整上下文：空闲态回答时要把 reason/next_step/
                            # needed_for 一并带回续跑 goal，否则新一轮不知道"答完干什么"。
                            _meta[_qid_new] = {
                                "id":         _qid_new,
                                "question":   str(_q.get("question") or ""),
                                "reason":     str(_q.get("reason") or ""),
                                "next_step":  str(_q.get("next_step") or ""),
                                "needed_for": str(_q.get("needed_for") or ""),
                                "chain":      str(_q.get("chain") or _q.get("chain_target") or ""),
                                "node":       str(_q.get("node") or ""),
                                "kind":       str(_q.get("kind") or ""),
                                "consent_class": str(_q.get("consent_class") or ""),
                                "round":      round_,
                            }
                        _sent_qids.update(str(q.get("id")) for q in _new_qs)
                        # 记住"问过什么"：换 run 之后 Planner 是全新的，
                        # 靠这份清单 + 续跑 goal 里的提示避免同一件事反复问。
                        _remember_asked(session_id,
                                        [str(q.get("question") or "") for q in _new_qs])
                        logger.info("questions_sent", session_id=session_id,
                                    ids=[str(q.get("id")) for q in _new_qs])
                        await send({"type": "question", "round": round_,
                                    "questions": _new_qs})

        # 打断（协作式退出）：不发 done（interrupted 已由打断方发送）、不写记忆
        if interrupted:
            return last_summary, last_key_findings, {}

        if not last_summary and last_state is not None:
            last_summary = _extract_last_ai_message(last_state)

        # 兜底：从 checkpointer 直接取最终状态（应对末端节点事件缺失/状态回环等边界）
        if not last_final_report:
            try:
                snap = agent.graph.app.get_state({"configurable": {"thread_id": thread_id}})
                if snap and snap.values:
                    _v = snap.values
                    _fr = _v.get("final_report") if isinstance(_v, dict) else getattr(_v, "final_report", None)
                    if _fr:
                        last_final_report = _fr
            except Exception as e:
                logger.warning("final_report_get_state_failed", error=str(e))

        _final_stop = _stop_reason_of(_sget(last_state, "planner") if last_state else None)
        _SESSION_STOP[session_id] = _final_stop
        # 目标物实证（工具原文读到的 flag）随 done 一起下发，前端据此显示"已拿到"
        _artifact = {}
        if last_state is not None:
            _plan = _sget(last_state, "planner")
            _art = _sget(_plan, "goal_artifact", None)
            if isinstance(_art, dict):
                _artifact = _art
        # 卡点没答就收尾时，把现场落盘：页面刷新/服务重启后仍能恢复提问卡片并续跑，
        # 相应链保持"挂起"（report_records / chain.render_md 会显示 ⏸）。
        _pend_qs: list = []
        _susp_chains: list = []
        _susp = False
        if last_state is not None:
            _pl = _sget(last_state, "planner")
            for _q in (_sget(_pl, "user_questions", []) or []):
                if isinstance(_q, dict) and str(_q.get("status") or "pending") == "pending":
                    _pend_qs.append(_q)
            for _c in (_sget(_pl, "chains", []) or []):
                if isinstance(_c, dict) and _c.get("suspended"):
                    _susp_chains.append({"id": _c.get("id"), "name": _c.get("name"),
                                         "blocked_at": _c.get("blocked_at"),
                                         "next": _c.get("next")})
            _susp = bool(getattr(_pl, "suspended", False)) or bool(_pend_qs)
        if _susp and _pend_qs:
            try:
                from deepagent import suspend as _susp_mod
                _susp_mod.save(session_id, {
                    "goal": _SESSION_GOALS.get(session_id) or clean_goal,
                    "stop_reason": _final_stop,
                    "questions": _pend_qs,
                    "chains": _susp_chains,
                })
                logger.info("session_suspended", session_id=session_id,
                            questions=len(_pend_qs), chains=len(_susp_chains),
                            stop_reason=_final_stop)
            except Exception as _es:  # noqa: BLE001
                logger.warning("session_suspend_save_failed", error=str(_es)[:120])
        else:
            try:
                from deepagent import suspend as _susp_mod
                _susp_mod.drop(session_id)
            except Exception:  # noqa: BLE001
                pass

        # 运行度量：事实利用率 / 技能执行率 / 空转工具，写日志并随 done 事件下发
        _metrics_rec: dict = {}
        try:
            from deepagent import metrics as _metrics
            _avail = list(getattr(getattr(agent, "graph", None), "tools", {}) or {})
            _metrics_rec = _metrics.collect(last_state, available_tools=_avail) if last_state else {}
            if _metrics_rec:
                _fc = _metrics_rec.get("facts") or {}
                _sk = _metrics_rec.get("skills") or {}
                logger.info("run_metrics", session_id=session_id,
                            fact_rate=_fc.get("rate"), endpoints_used=_fc.get("endpoints_used"),
                            endpoints=_fc.get("endpoints"), params_tried=_fc.get("params_tried"),
                            params=_fc.get("params"), skill_reads=_sk.get("reads"),
                            skill_expanded=_sk.get("expanded"),
                            never_used=(_metrics_rec.get("tools") or {}).get("never_used"),
                            silent=(_metrics_rec.get("tools") or {}).get("silent"))
        except Exception as _em:  # noqa: BLE001
            logger.warning("run_metrics_failed", error=str(_em)[:120])

        # 流式收尾：把缓冲里最后一段推完，再发 delta_end，前端才不会丢尾巴。
        try:
            if _delta_buf:
                await send({"type": "delta", "text": "".join(_delta_buf), "node": "summarizer"})
                _delta_buf.clear()
            await send({"type": "delta_end", "node": "summarizer"})
        except Exception:  # noqa: BLE001
            pass

        _findings_ui: list = []
        try:
            from deepagent import synthesizer as _syn
            from deepagent import finding as _fmod
            _plf = _sget(last_state, "planner") if last_state is not None else None
            for _f in (_syn.collect(_plf) if _plf is not None else []):
                _findings_ui.append({
                    "id": _f.id, "title": _f.title, "vuln_type": _f.vuln_type,
                    "status": _f.status, "confidence": _f.confidence,
                    "severity": _f.severity, "reportable": bool(_f.reportable()),
                    "url": str((_f.evidence.entry or {}).get("url") or ""),
                    "verification": _fmod.render_verification(_f),
                })
        except Exception as _ef:  # noqa: BLE001
            logger.warning("findings_ui_failed", error=str(_ef)[:120])

        await send({
            "type":         "done",
            "findings":     _findings_ui,
            "summary":      last_summary,
            "key_findings": last_key_findings,
            "final_report": last_final_report,
            "report_kind":  last_report_kind,
            "stop_reason":  _final_stop,
            "goal_artifact": _artifact,
            "suspended":    bool(_susp and _pend_qs),
            "pending_questions": _pend_qs[:6],
            "metrics":      _metrics_rec,
        })

        # 会话结构化状态落盘：入口/表单/链条/已确认 + seeds。
        # 供"还有哪些接口"这类追问（session_chat）与下一次续测（跳过预扫）复用。
        try:
            from deepagent import session_state as _ssmod2
            _pl2 = _sget(last_state, "planner") if last_state is not None else None
            _surf2 = (_sget(_pl2, "surface", {}) or {}) if _pl2 is not None else {}
            _qs2 = [q for q in (_sget(_pl2, "user_questions", []) or [])
                    if isinstance(q, dict) and str(q.get("status") or "pending") == "pending"]
            from deepagent import synthesizer as _syn2
            _ssmod2.remember_run(
                session_id,
                target=(_scan_url or (str((_ss or {}).get("target") or "") if isinstance(_ss, dict) else "")),
                goal=clean_goal,
                stop_reason=str(_final_stop or ""),
                surface=_surf2,
                chains=(_sget(_pl2, "chains", []) or []) if _pl2 is not None else [],
                confirmed=(_sget(_pl2, "confirmed_vulns", []) or []) if _pl2 is not None else [],
                questions=_qs2,
                findings=[_f2.to_dict() for _f2 in _syn2.collect(_pl2)]
                if _pl2 is not None else [],
                report=((last_final_report or "") if last_report_kind == "full"
                        else ""),
                rounds=int(_sget(last_state, "execution_round", 0) or 0) if last_state is not None else 0,
                seeds=scan_seeds,
                max_iter=int(max_iter or 0),
                artifact=str(((_sget(_pl2, "goal_artifact", {}) or {}).get("token") or "")) if _pl2 is not None else "",
            )
            logger.info("session_state_saved", session_id=session_id,
                        routes=len(_surf2.get("routes") or []),
                        chains=len(_sget(_pl2, "chains", []) or []) if _pl2 is not None else 0)
        except Exception as _es2:  # noqa: BLE001
            logger.warning("session_state_remember_failed", error=str(_es2)[:120])

        # 会话记忆：任务真正完成后立即记账（写在 _run_agent 内，WebSocket 断开也不丢）
        # 额外保存结构化战果，让同会话下一轮提问"结合上次测试结果"
        attack_state = _extract_attack_state(last_state) if last_state else {}
        # 收尾概括：优先用 summarizer 生成的最终报告（含结论/证据/利用链），
        # 而非仅反射节点的零散 summary——这才是"本次提问的收尾概括"
        _summary_for_mem = (last_final_report or last_summary or "").strip()
        _append_session_memory(session_id, clean_goal, _summary_for_mem, last_key_findings, attack_state)

        logger.info("task_done", session_id=session_id,
                    report_len=len(last_final_report or ""))

        # 本轮运行期间用户就回了敏感动作确认：consent 闸门让那一轮直接收尾，
        # steering 没被消费（表现是"点了允许但没继续"）。这里补一次续跑。
        _deferred = _SESSION_DEFERRED.pop(session_id, None)
        if _deferred and _final_stop != "goal_achieved":
            _dq = str(_deferred.get("id") or "")
            _dans = str(_deferred.get("answer") or "")
            _rgoal = _build_resume_goal(session_id, _dq, _dans,
                                        _deferred.get("meta") or {},
                                        str(_deferred.get("question") or ""))
            if _rgoal:
                logger.info("deferred_consent_resume", session_id=session_id, qid=_dq,
                            goal_len=len(_rgoal))
                await send({"type": "answer_ack", "id": _dq, "answer": _dans,
                            "resumed": True,
                            "message": "已按你的许可继续上次被中断的任务"})
                await send({"type": "start", "goal": _rgoal,
                            "run_id": f"{session_id}:{int(time.time() * 1000)}",
                            "resumed": True, "mode": "task"})
                _renriched = _build_goal_with_memory(
                    _rgoal, _session_memory.get(session_id, []))
                return await _run_agent(session_id, _rgoal, _renriched,
                                        thread_id, max_iter, send, stop)
        return last_summary, last_key_findings, attack_state
    except asyncio.CancelledError:
        # 强制 cancel（打断的第二层保险）：不发 done、不写记忆，由打断方发 interrupted
        logger.info("agent_task_cancelled", session_id=session_id)
        raise
    except Exception as e:
        _err = str(e)
        # WebSocket 断开导致的异常不向前端报错（连接已断，报了也收不到）
        if "websocket" in _err.lower() or "asgi" in _err.lower():
            logger.warning("agent_stream_ws_disconnected", session_id=session_id, error=_err[:100])
        else:
            logger.error("agent_stream_error", session_id=session_id, error=_err)
            try:
                import traceback as _tb
                logger.error("agent_stream_error_tb", tb=str(_tb.format_exc())[-3000:])
            except Exception:
                pass
            await send({
                "type": "error",
                "message": f"Agent执行错误: {_err}"
            })
        return "", [], {}


# ──────────────────────────────────────────────────────────────────────────────
# 状态提取辅助函数
# ──────────────────────────────────────────────────────────────────────────────

def _sget(state, key, default=None):
    if isinstance(state, dict):
        return state.get(key, default)
    return getattr(state, key, default)


def _extract_attack_state(state) -> dict:
    """从最终状态提取结构化战果（确认漏洞/资产面板/未破门槛），供会话记忆复用。"""
    planner = _sget(state, "planner") or {}

    def _g(key):
        if isinstance(planner, dict):
            return planner.get(key) or []
        return getattr(planner, key, None) or []

    ev_vault = _g("evidence_vault")
    return {
        "confirmed_vulns": _g("confirmed_vulns")[:5],
        "assets": _g("assets")[:12],
        "blockers": _g("blockers")[:6],
        # 证据原文库只存 id/kind 目录（原文过长不便入库，跨轮引用靠摘要+确认漏洞）
        "evidence_vault": [
            {"id": e.get("id"), "kind": e.get("kind")}
            for e in ev_vault[-6:] if isinstance(e, dict)
        ],
    }


def _extract_last_ai_message(state) -> str:
    try:
        msgs = _sget(state, "messages", []) or []
        for msg in reversed(msgs):
            if isinstance(msg, dict):
                role    = msg.get("role", "")
                content = msg.get("content", "")
            else:
                role    = str(getattr(msg, "type", "") or getattr(msg, "role", ""))
                content = getattr(msg, "content", "") or ""
            if not content or not isinstance(content, str):
                continue
            if "ai" in role.lower() or "assistant" in role.lower():
                return content.strip()
    except Exception:
        pass
    return ""


def _extract_tasks(state) -> list:
    """Extract tasks with FULL arguments for frontend display."""
    raw = _sget(state, "current_tasks", []) or []
    return [
        {
            "tool":        t.get("tool", ""),
            "description": t.get("description", ""),
            "arguments":   t.get("arguments", {}),
        }
        for t in raw
    ]


def _extract_results(state) -> list:
    """Extract results with output preview and metadata for frontend display."""
    raw = _sget(state, "current_results", []) or []
    out = []

    for r in raw:
        output = r.get("output") or r.get("stdout") or r.get("result") or ""
        output_preview = ""
        meta = {}

        def _clip(s: Any, n: int = 800) -> str:
            """截断时显式写明总长度：否则下游会把「预览 800 字符」当成「响应 800 字节」。"""
            s = str(s)
            return s if len(s) <= n else s[:n] + f"\n…[已截断：共 {len(s)} 字符，仅示前 {n}]"

        if isinstance(output, dict):
            if "image_base64" in output:
                img_b64 = output["image_base64"]
                size_kb = len(img_b64) * 3 // 4 // 1024
                output_preview = f"[截图完成] URL={output.get('url', '')}，图像约 {size_kb}KB"
                meta["type"] = "screenshot"
            elif "image_note" in output:
                output_preview = output["image_note"]
            else:
                stdout = output.get("stdout") or ""
                stderr = output.get("stderr") or ""
                error  = output.get("error") or ""
                content = output.get("content") or ""
                result_ = output.get("result") or ""
                data    = output.get("data") or ""
                text    = output.get("text") or ""   # http_* 工具回传的是 text/status/len

                # 诊断元数据
                et = output.get("execution_time")
                if et:
                    meta["execution_time"] = f"{et:.1f}s"
                sc = output.get("status") or output.get("status_code")
                if sc:
                    meta["status_code"] = str(sc)
                resp_len = output.get("len")
                if resp_len is None:
                    resp_len = len(stdout or content or text or result_ or data or "")
                if resp_len:
                    meta["resp_len"] = str(resp_len)
                el = output.get("elapsed")
                if el is not None:
                    meta["elapsed"] = f"{el}s"

                # 输出预览：http_* 先打一行指纹头，再把响应体裁到 800 并标注总长
                if stdout:
                    output_preview = _clip(stdout)
                elif content:
                    output_preview = _clip(content)
                elif text:
                    head_bits = []
                    if output.get("status") is not None:
                        head_bits.append(f"HTTP {output.get('status')}")
                    if output.get("len") is not None:
                        head_bits.append(f"{output.get('len')}B")
                    if output.get("elapsed") is not None:
                        head_bits.append(f"{output.get('elapsed')}s")
                    output_preview = (
                        (" · ".join(head_bits) + "\n" if head_bits else "") + _clip(text)
                    )
                elif result_:
                    output_preview = _clip(result_)
                elif data:
                    output_preview = _clip(data)
                elif stderr:
                    output_preview = f"[stderr]\n{_clip(stderr)}"
                elif error:
                    output_preview = f"[error] {_clip(error)}"

                if r.get("same_output_warning"):
                    meta["same_output"] = True
        elif isinstance(output, str):
            output_preview = _clip(output)

        tool = r.get("tool") or r.get("task", {}).get("tool", "")
        out.append({
            "tool":           tool,
            "success":        r.get("success", False),
            "summary":        f"工具执行: {tool}",
            "output_preview": output_preview,
            "meta":           meta,
        })

    return out


_BRIEF_ORDER = ("method", "url", "target", "path", "param", "value", "cmd", "command",
                "session", "product", "mode", "payloads", "action", "file", "raw")


def _tool_args_brief(args: Any, max_len: int = 160) -> str:
    """把工具参数压成一行可读摘要（形如 ``GET /admin.php?m=ui · session=auth``）。

    2026-12-04：原来输出 ``method=GET url=... param=path value=file session=auth``
    这种键值墙，界面上完全看不出"在打哪个接口"；改成先拼方法+路径，其余键用 ``·`` 分隔。
    """
    if isinstance(args, str):
        return args[:max_len]
    if not isinstance(args, dict):
        return str(args)[:max_len]

    def _short(v: Any, n: int = 56) -> str:
        if isinstance(v, (list, tuple)):
            head = ", ".join(str(x)[:24] for x in list(v)[:3])
            v = f"[{head}{", ..." if len(v) > 3 else ""}]"
        s = str(v).replace("\n", " ").strip()
        try:
            from urllib.parse import urlsplit
            if s.startswith(("http://", "https://")):
                u = urlsplit(s)
                s = u.path + (("?" + u.query) if u.query else "")
                if len(s) == 0:
                    s = u.netloc
        except Exception:
            pass
        return s if len(s) <= n else s[: n - 1] + "…"

    method = str(args.get("method") or "").upper()
    url = args.get("url") or args.get("target") or ""
    head = ""
    if url:
        head = f"{method + ' ' if method else ''}{_short(url, 90)}"

    bits: List[str] = [head] if head else []
    for k in _BRIEF_ORDER:
        if k in ("method", "url", "target"):
            continue
        v = args.get(k)
        if v in (None, "", [], {}):
            continue
        bits.append(f"{k}={_short(v)}")
        if len(" · ".join(bits)) > max_len:
            break
    if not bits:
        bits = [f"{k}=…" for k in list(args.keys())[:6]]
    text = " · ".join(bits)
    return text if len(text) <= max_len else text[: max_len - 1] + "…"


def _tool_result_brief(result: dict) -> Dict[str, Any]:
    """从执行结果里取工具卡片需要的几个字段（状态/长度/URL/错误）。"""
    out = result.get("output") or {}
    brief: Dict[str, Any] = {}
    if isinstance(out, dict):
        for k in ("status", "len", "final_url", "url", "elapsed", "error",
                  "login_ok", "login_reason", "set_cookies"):
            v = out.get(k)
            if v not in (None, ""):
                brief[k] = v
        chain = out.get("redirect_chain") or []
        if isinstance(chain, list) and chain:
            brief["redirects"] = [f"{x.get('status')}→{str(x.get('location') or '')[:60]}"
                                  for x in chain[:4]]
        if result.get("proxy_error"):
            brief["proxy_error"] = True
    elif isinstance(out, (int, float, str)) and str(out).strip():
        brief["len"] = len(str(out))
    err = result.get("error")
    if err and "error" not in brief:
        brief["error"] = str(err)[:200]
    return brief


def _binary_note(s: str) -> bool:
    """粗略判断文本是否像二进制（不可打印字符/替换字符占比高）。"""
    if not s:
        return False
    sample = s[:2000]
    bad = sum(1 for ch in sample if ch in "\ufffd\x00" or (ord(ch) < 9) or (13 < ord(ch) < 32))
    return bad / max(1, len(sample)) > 0.10


def _tool_preview(result: dict, n: int = 500) -> str:
    """结果预览：优先正文，其次 stdout，最后压成一行 JSON；二进制只给摘要。"""
    out = result.get("output")
    if isinstance(out, dict):
        for k in ("text", "body", "content", "data", "result", "stdout"):
            v = out.get(k)
            if isinstance(v, str) and v.strip():
                s = v.strip()
                if _binary_note(s):
                    return f"[二进制内容 {len(s)} 字符，已省略；工具结果原文见执行日志]"
                return s if len(s) <= n else s[:n] + f"…（共 {len(s)} 字符）"
        if out.get("error"):
            return f"[error] {str(out.get('error'))[:n]}"
        try:
            s = json.dumps({k: v for k, v in list(out.items())[:8]},
                           ensure_ascii=False, default=str)
            return s if len(s) <= n else s[:n] + "…"
        except Exception:  # noqa: BLE001
            return str(out)[:n]
    if isinstance(out, str) and out.strip():
        text_out = out.strip()
        if _binary_note(text_out):
            return f"[二进制内容 {len(text_out)} 字符，已省略；工具结果原文见执行日志]"
        return text_out[:n]
    err = result.get("error")
    return f"[error] {str(err)[:n]}" if err else ""


def _session_snapshot(session_id: str) -> Dict[str, Any]:
    """会话快照：上次跑的目标/停止原因/轮数/报告长度/待答问题。

    用途：页面刷新或重开浏览器后，前端能立刻显示"上次跑到哪"，不用等新事件。
    """
    out: Dict[str, Any] = {"has_snapshot": False}
    try:
        from deepagent import session_state as _ss
        rec = _ss.load(session_id) or {}
    except Exception as exc:  # noqa: BLE001
        logger.debug("session_snapshot_failed", session_id=session_id, error=str(exc)[:120])
        return out
    if not isinstance(rec, dict) or not rec:
        return out
    out.update({
        "has_snapshot":  True,
        "target":        str(rec.get("target") or "")[:300],
        "goal":          str(rec.get("last_goal") or "")[:200],
        "stop_reason":   str(rec.get("stop_reason") or "")[:40],
        "rounds":        int(rec.get("rounds") or 0),
        "report_chars":  len(str(rec.get("report_digest") or "")),
        "has_report":    bool(rec.get("has_report")),
        "confirmed":     len(rec.get("confirmed") or []),
        "questions":     rec.get("pending_questions") or [],
    })
    try:
        out["report_chars"] = len((_ss.load_report(session_id) or ""))
    except Exception:  # noqa: BLE001
        pass
    return out


def _extract_planner_reasoning(state) -> str:
    planner_raw = _sget(state, "planner")
    if planner_raw is None:
        return ""
    if isinstance(planner_raw, dict):
        history = planner_raw.get("planning_history", [])
    else:
        history = getattr(planner_raw, "planning_history", [])
    if history:
        return history[-1].get("reasoning", "") or ""
    return ""


def _extract_reflection(node_name: str, state) -> tuple[str, list, str, str, list, list]:
    if node_name != "reflector":
        return "", [], "", "", [], []

    reflector_raw = _sget(state, "reflector")
    if reflector_raw is None:
        return "", [], "", "", [], []

    if isinstance(reflector_raw, dict):
        log = reflector_raw.get("reflection_log", [])
    else:
        log = getattr(reflector_raw, "reflection_log", [])

    if not log:
        return "", [], "", "", [], []

    last = log[-1]
    if isinstance(last, dict):
        summary        = last.get("summary", "")
        key_findings   = last.get("key_findings", [])
        next_direction = last.get("next_direction", "") or ""
        finding_level  = last.get("finding_level", "no_finding")
        next_payloads  = last.get("next_payloads", [])
    else:
        summary        = getattr(last, "summary", "")
        key_findings   = getattr(last, "key_findings", [])
        next_direction = getattr(last, "next_direction", "") or ""
        finding_level  = getattr(last, "finding_level", "no_finding")
        next_payloads  = getattr(last, "next_payloads", [])

    # 确认的漏洞列表
    confirmed_vulns = []
    planner_raw = _sget(state, "planner")
    if planner_raw:
        if isinstance(planner_raw, dict):
            confirmed_vulns = planner_raw.get("confirmed_vulns", [])
        else:
            confirmed_vulns = getattr(planner_raw, "confirmed_vulns", [])

    return summary, key_findings, next_direction, finding_level, next_payloads, confirmed_vulns


# ──────────────────────────────────────────────────────────────────────────────
# 入口
# ──────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn

    parser = argparse.ArgumentParser(description="DeepAgent 聊天服务器")
    parser.add_argument("--host",  default="127.0.0.1",
                        help="监听地址（默认仅回环；本服务可执行任意代码，勿轻易暴露到网络）")
    parser.add_argument("--port",  type=int, default=8000, help="端口号")
    parser.add_argument("--debug", action="store_true", help="调试模式（热重载）")
    args = parser.parse_args()

    # 日志双输出：控制台（容错编码）+ 文件（UTF-8 完整保留，供诊断）
    _log_dir = Path(__file__).parent / ".logs"
    _log_dir.mkdir(parents=True, exist_ok=True)
    _log_file = _log_dir / "chat_server.log"
    _log_handler_file = _logging.FileHandler(_log_file, encoding="utf-8")
    _log_handler_file.setFormatter(_logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    _log_handler_console = _logging.StreamHandler()
    _log_handler_console.setFormatter(_logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    # 控制台在 Windows GBK 下用 replace 容错，避免 UnicodeEncodeError 崩溃整个 agent
    if sys.platform == "win32":
        _log_handler_console.setStream(open(sys.stderr.fileno(), mode="w", encoding="utf-8", errors="replace", closefd=False))

    _root_logger = _logging.getLogger()
    _root_logger.handlers.clear()
    _root_logger.addHandler(_log_handler_file)
    _root_logger.addHandler(_log_handler_console)
    _root_logger.setLevel(_logging.DEBUG if args.debug else _logging.INFO)

    structlog.configure(
        processors=[
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="%H:%M:%S"),
            structlog.dev.ConsoleRenderer(colors=False),
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    # 模块级全局，/health 会上报（用 globals() 避免 "name assigned before global"）
    globals()["_SERVER_PORT"] = int(args.port)
    try:
        from deepagent import runtime_info as _rt
        _ident = _rt.identity(port=_SERVER_PORT)
        _root_logger.info("runtime_identity port=%s pid=%s started_at=%s code_fp=%s",
                          _ident["port"], _ident["pid"], _ident["started_at_text"],
                          _ident["code_fp"])
    except Exception:  # noqa: BLE001
        pass

    print(f"\n  DeepAgent Chat Server")
    print(f"  http://{args.host}:{args.port}\n")

    uvicorn.run(
        "deepagent.chat_server:app",
        host=args.host,
        port=args.port,
        reload=args.debug,
        log_level="debug" if args.debug else "info",
    )
