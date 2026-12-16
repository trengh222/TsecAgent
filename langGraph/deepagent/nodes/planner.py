"""规划节点：提示词组装、任务落地、计划补丁、方向分析。

方法体从 graph.py 原样搬出（未改语义），通过 mixin 组合进 DeepAgentGraph。
模块级工具函数与常量来自 ..graph_support。
"""

import asyncio
import functools
import json
import os
import re
from collections import deque
from typing import Literal, Optional, Any, Dict, List, Callable, Set, Tuple, Iterator
from urllib.parse import urlparse, urljoin

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import InMemorySaver
from langchain_core.language_models import BaseChatModel
import structlog

from ..context import DeepAgentState, STEExperience, PlannerContext, ReflectorContext, ExecutorContext
from .. import surface_facts
from .. import chain as chain_lib
from .. import baseline_probes
from .. import param_hunt
from .. import blockers as _blockers
from .. import consent as _consent
from ..history_guard import scrub_payloads
from ..guard import AntiAddictionGuard
from ..mcp.executors.meta_executor import MetaToolExecutor
from ..memory import ContextCompressor
from ..agents import AgentOrchestrator

logger = structlog.get_logger(__name__)

from .. import graph_support
from ..graph_support import *  # noqa: F401,F403


# ── 动态提示词预算（P1.6）：hint 段按优先级装进预算 ──────────────────
# 实测 planner 单轮 prompt ≈ 25.8k~27.1k 字符（in_tok ≈ 12.4k），静态前缀
# 只占 7.8k，其余是 30 余段 hint 无条件拼接。hint 里既有关掉就重复劳动的
# 战况（链/卡点/死族/回答），也有模型本来就能用工具自己取回的手册片段，
# 因此按"信息不可替代性"分档裁剪（数字越小越先保），而不是简单截断。
_HINT_BUDGET_DEFAULT = 14000  # 字符；<=0 表示关闭裁剪
_HINT_BUDGET_HARD_MAX = 26000  # 事实段撑爆预算时的硬上限（绝不无界膨胀）
_HINT_TIER_T0 = 0.0   # 战况/测绘事实/阻断/防重复：缺了就会重复劳动或踩死路，永不裁剪
_HINT_TIER_T1 = 1.0   # 确定性事实：威胁模型/链进度/资产面板/测绘视图
_HINT_TIER_T2 = 2.0   # 次要事实：侦察种子原文/测绘骨架/下一跳/场景 payload
_HINT_TIER_T3 = 3.0   # 首轮方法论与场景识别（只在早轮出现，可截断）
_HINT_TIER_T4 = 4.0   # skill 手册块（块级 payload，已带 call/oracle）
_HINT_TIER_T5 = 5.0   # 知识库/CTF/域手册片段：模型可用 execute_shell 自取


def _inject_payloads() -> bool:
    """是否把知识库/skill/CTF payload 常驻注入提示词。

    默认关闭：payload 应由模型用 knowledge_search / skill_get / web_search 按需取，
    而不是每轮无条件塞进 system prompt（2026-12-11 评审结论）。
    """
    raw = str(os.environ.get("PLANNER_INJECT_PAYLOADS", "") or "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def _retrieval_directive(state: Any) -> str:
    """按证据键生成"本轮该查什么"的检索指令（T0 小段）。

    只给"查什么、用什么工具查"，不给答案；答案来自工具返回，进 observations。
    证据键取自 planner.surface（tech/powered_by/routes/forms）与 facts 里的报错。
    """
    pl = getattr(state, "planner", None)
    surf = getattr(pl, "surface", None) or {}
    if not isinstance(surf, dict):
        surf = {}
    tech, err, endpoint = "", "", ""
    _techs = surf.get("tech") or []
    if isinstance(_techs, list) and _techs:
        tech = str(_techs[0])[:40]
    if not tech:
        tech = str(surf.get("powered_by") or "")[:40]
    if not tech:
        tm = getattr(pl, "threat_model", None) or {}
        if isinstance(tm, dict):
            for key in ("tech", "tech_stack", "product", "framework"):
                v = tm.get(key)
                if isinstance(v, list) and v:
                    tech = str(v[0])[:40]
                    break
                if isinstance(v, str) and v:
                    tech = v[:40]
                    break
    for f in (getattr(pl, "facts", None) or []):
        t = str(f)
        low = t.lower()
        if any(k in low for k in ("error", "exception", "traceback", "sql syntax", "warning")):
            err = " ".join(t.split())[:60]
            break
    _routes = surf.get("routes") or []
    if isinstance(_routes, list) and _routes and isinstance(_routes[0], dict):
        endpoint = str(_routes[0].get("url") or "")[:60]
    if not endpoint:
        _forms = surf.get("forms") or []
        if isinstance(_forms, list) and _forms and isinstance(_forms[0], dict):
            endpoint = str(_forms[0].get("action") or "")[:60]
    keys = []
    if tech:
        keys.append(f"tech={tech}")
    if err:
        keys.append(f"error={err}")
    if endpoint:
        keys.append(f"endpoint={endpoint}")
    if not keys:
        return ""
    queries = []
    if tech:
        queries.append(f"{tech} 已知漏洞 利用方式 payload")
    if err:
        keys_q = " ".join(err.replace("\n", " ").split()[:6])
        queries.append(f"{keys_q} 报错含义 绕过")
    if not queries and endpoint:
        queries.append(f"{endpoint} 参数 注入 测试方法")
    qtext = "；".join(f"`{q}`" for q in queries[:2])
    return (f"\n【检索指令】证据键：{'；'.join(keys)}\n"
            f"先查再动手（用 knowledge_search / skill_get / web_search，不要凭记忆编 payload）：{qtext}\n"
            f"查到的结论写入 assumptions，再决定本轮任务；查不到就换关键词。\n")


def _coverage_gap_text(tree: Any) -> str:
    """把审计树的未覆盖入口/sink 渲染成一段 T0 提示（确定性）。"""
    if not isinstance(tree, dict) or not tree:
        return ""
    cov = tree.get("coverage") or {}
    entries = [e for e in (tree.get("entries") or []) if isinstance(e, dict)]
    sinks = [s for s in (tree.get("sinks") or []) if isinstance(s, dict)]
    unv = [e for e in entries if cov.get(e.get("id")) in (None, "unverified", "")]
    ref = [e for e in entries if cov.get(e.get("id")) == "refuted"]
    untested_sink = [
        s for s in sinks
        if cov.get(s.get("id")) in (None, "unverified", "untested", "")
    ]
    bits = []
    if unv:
        names = "、".join(
            f'{str(e.get("method") or "GET").upper()} {e.get("path")}' for e in unv[:3]
        )
        bits.append(f"未验证入口 {len(unv)} 个（从这些开始：{names}）")
    if untested_sink:
        names = "、".join(
            f'{str(s.get("path") or s.get("file") or "?")}:{s.get("line") or "?"}'
            for s in untested_sink[:3]
        )
        bits.append(f"未验证 sink {len(untested_sink)} 个（{names}）")
    if ref:
        bits.append(f"已验证否决入口 {len(ref)} 个（不要重复同一路径/参数）")
    if not bits:
        return ""
    return ("\n【覆盖缺口】" + "；".join(bits)
            + "。本轮任务必须至少包含一条缺口任务；覆盖状态以工具执行结果为准，不凭记忆。\n")


def _planner_hint_budget() -> int:
    """hint 段总预算（字符）。环境变量 `PLANNER_HINT_BUDGET=0` 关闭裁剪。"""
    raw = str(os.environ.get("PLANNER_HINT_BUDGET", "") or "").strip()
    if not raw:
        return _HINT_BUDGET_DEFAULT
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return _HINT_BUDGET_DEFAULT


def _assemble_hint_block(parts: List[Tuple[str, str, int]],
                         budget: Optional[int] = None,
                         guarantee_tier: float = -1.0) -> Tuple[str, Dict[str, Any]]:
    """把 hint 段装进字符预算，返回 (拼接文本, 统计)。

    parts 为 [(label, text, tier)]：**输出顺序＝传入顺序**（提示词结构保持
    稳定，便于逐轮对比），**裁剪顺序＝tier 由大到小**（同 tier 内按传入顺序）。
    预算放不下某段时：若是首个放不下的且还剩 >400 字符，则截断后保留
    （避免整段信息全丢），否则丢弃。tier 越小越先保（T0 永不裁剪），
    保证"战况"与"确定性事实"不会因为手册片段多而被挤掉。

    `guarantee_tier >= 0` 时启用"事实保底"：tier ≤ guarantee_tier 的段合计
    超预算时，预算先向事实扩充（不超过 `_HINT_BUDGET_HARD_MAX`），再用手册
    片段填剩余空间。2026-11-27 实测：32k 字符的种子段把 8k 预算吃光，19/19
    轮 `surface_facts`/`threat_model` 全被丢弃，Planner 只能在盲区里瞎打。
    """
    _live = [(str(lbl), str(txt), float(tier))
             for lbl, txt, tier in parts if txt]
    _before = sum(len(t) for _l, t, _r in _live)
    _limit = _planner_hint_budget() if budget is None else int(budget)
    _stats: Dict[str, Any] = {
        "budget": _limit, "before": _before, "after": _before,
        "kept": [], "dropped": [], "trimmed": [], "expanded": False,
        "sizes": {lbl: len(txt) for lbl, txt, _r in _live},
    }
    if _limit <= 0 or _before <= _limit:
        _stats["kept"] = [lbl for lbl, _t, _r in _live]
        return "".join(t for _l, t, _r in _live), _stats

    # 事实保底：确定性事实撑爆预算时按事实总量扩充（有硬上限）
    if guarantee_tier >= 0:
        _g_len = sum(len(t) for _l, t, _r in _live if _r <= guarantee_tier)
        if _g_len > _limit:
            _limit = min(max(_limit, _g_len), _HINT_BUDGET_HARD_MAX)
            _stats["budget"] = _limit
            _stats["expanded"] = True

    _kept: Dict[int, str] = {}
    _used = 0
    _trimmed_done = False
    for _idx in sorted(range(len(_live)), key=lambda i: (_live[i][2], i)):
        _lbl, _txt, _tier = _live[_idx]
        if _used + len(_txt) <= _limit:
            _kept[_idx] = _txt
            _used += len(_txt)
            continue
        _room = _limit - _used
        if not _trimmed_done and _room > 400:
            _cut = _txt[:_room - 30].rstrip() + "\n…（提示已按预算截断）\n"
            _kept[_idx] = _cut
            _used += len(_cut)
            _trimmed_done = True
            _stats["trimmed"].append(_lbl)
        else:
            _stats["dropped"].append(_lbl)

    _stats["after"] = _used
    _stats["kept"] = [_live[i][0] for i in range(len(_live)) if i in _kept]
    return "".join(_kept[i] for i in range(len(_live)) if i in _kept), _stats


def _filter_json_template(template: str, plan_mode: str) -> str:
    """只注入当前模式需要的字段示例（整行删除，模板每行都以逗号结尾）。

    init 轮不需要 `test_plan_patch` 示例；update/final 轮不需要 `test_plan` 与
    `threat_model` 的完整示例（两者合计约 1.1k 字符，每轮白付）。删中间整行
    不会破坏示例 JSON 的逗号结构。
    """
    _drop = ('"test_plan_patch":',) if plan_mode == "init" else (
        '"test_plan":', '"threat_model":',
    )
    return "\n".join(
        _ln for _ln in str(template or "").split("\n")
        if not _ln.lstrip().startswith(_drop)
    )


def _pending_confirm_targets(state: Any) -> list:
    """从历史结果里找"探测出差异但还没有被 confirm 验证"的参数（最多 2 个）。"""
    out, seen = [], set()
    _TOOLS = ("probe_param", "http_fuzz", "response_diff", "filter_profile", "param_discover")

    def _add(param: str, url: str, tool: str) -> None:
        key = str(param or "").lower()
        if not key or key in seen:
            return
        seen.add(key)
        out.append({"param": str(param), "url": url, "tool": tool})

    for d in (getattr(getattr(state, "planner", None), "param_diffs", None) or []):
        if isinstance(d, dict) and d.get("param"):
            _add(str(d.get("param")), str(d.get("url") or ""),
                 str(d.get("source") or "param_diff"))

    for r in (getattr(state, "history", None) or []):
        if not isinstance(r, dict):
            continue
        tool = str(r.get("tool") or "")
        if tool not in _TOOLS:
            continue
        url = str(r.get("url") or "")
        if tool == "param_discover" and isinstance(r.get("hits"), list):
            for h in r.get("hits") or []:
                if isinstance(h, dict):
                    _add(str(h.get("name") or ""), url, tool)
            continue
        param = str(r.get("param") or "")
        if not param:
            continue
        blob = " ".join(str(r.get(k) or "") for k in
                        ("verdict", "param_effective", "diff", "status", "evidence", "hits", "found"))
        if re.search(r"different|hit|差异|命中|param_effective[=:\s]*True", blob, re.I):
            _add(param, url, tool)
    return out[:2]


_SINK_PRIORITY = ("unserialize", "command_exec", "eval", "include", "file_read", "extract")


def _top_sinks(state: Any, limit: int = 2) -> list:
    import re as _re
    sa = getattr(getattr(state, "planner", None), "source_audit", None) or {}
    raw = list(sa.get("sinks") or [])
    sinks = []
    for s in raw:
        if isinstance(s, dict):
            sinks.append(s)
            continue
        # source_audit 的 sinks 是字符串："unserialize: app/controller/Api.php:61 ..."
        m = _re.match(r"^\s*([a-z_]+)\s*[:：]\s*(.+?):(\d+)", str(s))
        if m:
            sinks.append({"type": m.group(1), "file": m.group(2).strip(), "line": int(m.group(3))})
    order = {k: i for i, k in enumerate(_SINK_PRIORITY)}
    sinks.sort(key=lambda s: order.get(str(s.get("type") or ""), 99))
    return [s for s in sinks if s.get("file") and s.get("line")][:limit]


def _dynamic_skill_force_hint(state: Any) -> str:
    """编排模式下，目标/攻击面命中动态技能关键词时，强制本轮包含一个动态 spawn。

    仅给提示还不够（root 会用内置代理+steps 覆盖长尾），这里做确定性匹配：
    命中且该技能未被动态代理派过 → 在动态 prompt 顶层要求 spawn_agent(skills=[...])。
    """
    if str(os.getenv("AGENT_ROOT_ORCHESTRATOR", "0")).strip().lower() not in ("1", "true", "yes", "on"):
        return ""
    try:
        from ..subagents import skill_registry as _skills
        pl = getattr(state, "planner", None)
        blobs = [str(getattr(state, "current_goal", "") or "")]
        for attr in ("surface_inventory", "target_brief", "surface", "param_diffs"):
            val = getattr(pl, attr, None) if pl is not None else None
            if val:
                try:
                    blobs.append(json.dumps(val, ensure_ascii=False, default=str)[:6000])
                except Exception:  # noqa: BLE001
                    blobs.append(str(val)[:4000])
        text = "\n".join(blobs)[:16000]
        used = set()
        for spec in (getattr(pl, "goal_specs", {}) or {}).values():
            if isinstance(spec, dict) and spec.get("kind") == "dynamic":
                for name in spec.get("skills") or []:
                    used.add(str(name).lower())
        matched = [n for n in _skills.match_skills(text, max_n=3) if n not in used]
        if not matched:
            return ""
        names = ", ".join(matched[:2])
        example = matched[0]
        return (
            "\n━━━ 本轮强制：动态技能代理 ━━━\n"
            f"目标特征命中动态技能：{names}。本轮 tasks 必须包含一个 spawn_agent 任务："
            f"{{\"tool\":\"spawn_agent\",\"arguments\":{{\"agent\":\"{example}\","
            f"\"goal\":\"按技能 {example} 验证当前入口\",\"skills\":[\"{example}\"]}}}}。"
            "它由技能正文 + 当前状态自主规划工具调用；本轮 spawn_agent 最多 2 个，该任务优先占额度。\n"
        )
    except Exception:  # noqa: BLE001
        return ""


def _render_sink_hint(state: Any) -> str:
    """源码 sink 提示：告诉 planner 下一步该读哪段、构造什么。"""
    sa = getattr(getattr(state, "planner", None), "source_audit", None) or {}
    sinks = _top_sinks(state, 3)
    if not sinks:
        return ""
    path = str(sa.get("target") or "")
    lines = [f"【源码 sink】{sa.get('version') or ''} {path[-60:]}".strip()]
    for s in sinks:
        lines.append(f"  · {s.get('type')} @ {s.get('file')}:{s.get('line')}")
    lines.append("  下一步：execute_python 用 source_snippet 读上下文确定控制参数，"
                 "构造 payload 后用 http.post 写入入口，再请求触发点；不要只停在审计结论。")
    return "\n".join(lines)


def _sink_tasks(state: Any, tasks: list) -> list:
    """当有源码 sink 且从未尝试时，强制排一个"读上下文并构造 payload"任务。"""
    if not _top_sinks(state):
        return [t for t in (tasks or []) if isinstance(t, dict)]
    if int(getattr(state.planner, "sink_attempts", 0) or 0) > 0:
        return [t for t in (tasks or []) if isinstance(t, dict)]
    tasks = [t for t in (tasks or []) if isinstance(t, dict)]
    sa = state.planner.source_audit or {}
    path = str(sa.get("target") or "")
    s = _top_sinks(state, 1)[0]
    file = str(s.get("file") or "")
    line = int(s.get("line") or 0)
    code = f"print(source_snippet({path!r}, {file!r}, {line}))"
    tasks.append({
        "tool": "execute_python",
        "desc": (f"源码 sink {s.get('type')} @ {file}:{line}：读该段上下文，确认由哪个请求参数控制，"
                 f"构造 payload 后 http.post 写入入口并请求触发点；读不出参数就把上下文打印出来供下一轮。"),
        "arguments": {"code": code},
        "reason": "source_sink",
        "thinking": ["审计已发现 sink，必须先读上下文确认真实入口参数，再构造利用载荷"],
    })
    try:
        state.planner.sink_attempts = int(getattr(state.planner, "sink_attempts", 0) or 0) + 1
    except Exception:  # noqa: BLE001
        pass
    logger.info("source_sink_task", round=getattr(state, "execution_round", 0),
                sink_type=str(s.get("type") or ""), file=file[-60:], line=line)
    return tasks


def _force_confirm_tasks(state: Any, tasks: list) -> list:
    """强制验证：探测出差异的参数，本轮必须排入 confirm_*（发现者不能只停在疑似）。"""
    binds = _pending_confirm_targets(state)
    if not binds:
        return [t for t in (tasks or []) if isinstance(t, dict)]
    tasks = [t for t in (tasks or []) if isinstance(t, dict)]
    have = {str(t.get("arguments", {}).get("param") or "").lower() for t in tasks}
    _FILE = ("file", "filename", "path", "dir", "folder", "template", "theme", "view")
    _REDIR = ("url", "uri", "link", "redirect", "next", "back", "target", "host", "return")
    _CMD = ("cmd", "exec", "command", "code", "shell")
    added = 0
    for b in binds:
        n = b["param"].lower()
        if n in have:
            continue
        if any(k in n for k in _FILE):
            tool, args = "confirm_file_read", {"url": b["url"], "param": b["param"], "value": "/etc/passwd"}
        elif any(k in n for k in _REDIR):
            tool, args = "confirm_redirect", {"url": b["url"], "param": b["param"],
                                              "value": "https://example.org/forced-check"}
        elif any(k in n for k in _CMD):
            tool, args = "confirm_cmdi", {"url": b["url"], "param": b["param"], "value": ";id"}
        else:
            tool, args = "confirm_sqli", {"url": b["url"], "param": b["param"], "value": "'" if False else "1' AND '1'='1"}
        tasks.append({"tool": tool, "desc": f"强制验证 {b['param']}（来源 {b['tool']} 的差异）",
                      "arguments": args, "reason": "forced_confirm",
                      "thinking": [f"{b['param']} 已出现差异，必须本轮用 {tool} 收口，不允许留到下一轮"]})
        added += 1
        logger.info("forced_confirm_task", round=getattr(state, "execution_round", 0),
                    from_tool=b["tool"], param=b["param"], tool=tool)
    if added:
        logger.info("forced_confirm_tasks", added=added)
    return tasks


def _deser_chain_view(p: Any, tree: Any) -> str:
    """把存储型链的当前阶段渲染成 planner 可读的一段（T0）。"""
    try:
        from .. import tree as _tm4
        step = _tm4.stored_chain_step(tree)
        if not step:
            return ""
        stage = int(getattr(p, "deser_stage", 0) or 0)
        w = str(step.get("write_url") or "")
        t = str(step.get("trigger_url") or "")
        field = str(step.get("field") or "data")
        if stage <= 0:
            return (f"【存储型链】源码发现反序列化 sink（{step.get('sink_file')}:{step.get('func')}）。\n"
                    f"尚未验证；下一步：读写入函数确认字段名，再向 {w} 写入序列化探针、读 {t} 触发。")
        if stage == 1:
            return (f"【存储型链】已排写入 {w}（字段 {field}）+ 触发 {t}，等待结果。\n"
                    "判据：写入返回 2xx/成功提示；触发端出现报错/长度变化/命令回显即为反序列化可达。")
        return (f"【存储型链】探针已写入 {w} 并触发 {t}：触发端异常/500 说明反序列化已执行。\n"
                "⚠ 写入只走 confirm_deser：手工 POST 任意字符串/残缺对象会把触发表写成永久 500，后续基线不可用。\n"
                "下一步不是重发探针，而是换载荷：用源码审计里的 gadgets 生成 POP 链（如 think\\model\\Pivot + withAttr=system），"
                "替换字段值后重放写入→触发，判据是触发响应出现命令输出或目标物。\n"
                "若 gadgets 为空，先用 source_audit 读 vendor 里的 __destruct/__toString 候选。")
    except Exception:  # noqa: BLE001
        return ""


def _deser_chain_tasks(state: Any, tasks: list, tree: Any) -> list:
    """存储型 sink：读写入函数源码 → 写入 → 触发（每会话两阶段，确定性）。"""
    try:
        p = state.get("planner") if isinstance(state, dict) else getattr(state, "planner", None)
        if p is None or not isinstance(tree, dict):
            return tasks
        # 独立子代理模式下由 DeserAgent 在自己的回合执行（写入边→触发边），
        # root 队列不再重复注入，避免同一确证跑两遍。
        try:
            from ..subagents import dispatch as _sub_disp
            if _sub_disp.enabled():
                return tasks
        except Exception:  # noqa: BLE001
            pass
        import re as _re3
        from .. import tree as _tm3
        goal = str((state.get("current_goal") if isinstance(state, dict)
                    else getattr(state, "current_goal", "")) or "")
        _m = _re3.search(r"https?://[^\s'\"<>)\]]+", goal)
        origin = ""
        if _m:
            from urllib.parse import urlparse as _up3
            _u = _up3(_m.group(0).rstrip(".,;)"))
            origin = f"{_u.scheme}://{_u.netloc}"
        step = _tm3.stored_chain_step(tree, origin)
        if not step:
            return tasks
        stage = int(getattr(p, "deser_stage", 0) or 0)
        src = str(step.get("source") or "")
        if stage == 0 and not src:
            # 拿不到源码包时跳过"读函数源码"，直接按 sink 参数名做写入→触发探针
            stage = 1
            p.deser_stage = 1
        if stage == 0:
            fname = str(step.get("sink_file") or "").rsplit("/", 1)[-1]
            func = str(step.get("func") or "")
            code = ("import zipfile,re\n"
                    f"z=zipfile.ZipFile({src!r})\n"
                    f"n=[x for x in z.namelist() if x.endswith({fname!r})]\n"
                    "src=z.read(n[0]).decode('utf-8','replace') if n else ''\n"
                    f"m=re.search(r'function\\s+{func}\\s*\\(.*?\\n\\s*\\}}', src, re.S)\n"
                    "print(m.group(0)[:1200] if m else 'no-function')\n")
            tasks.insert(0, {"tool": "execute_python",
                             "desc": f"读 {step.get('sink_file')} 的写入函数 {func}()，确认入库字段名",
                             "arguments": {"code": code, "timeout": 60},
                             "thinking": ["存储型 sink 链：先拿到写入函数真实字段名，再构造写入→触发"]})
            p.deser_stage = 1
            logger.info("deser_chain_task", stage="read_source", write_url=str(step.get("write_url"))[:100])
        elif stage == 1:
            sess = ""
            _as = getattr(p, "auth_session", None) or {}
            if isinstance(_as, dict):
                sess = str(_as.get("session") or "")
            marker = 'O:8:"stdClass":1:{s:3:"cmd";s:2:"id";}'
            tasks.append({"tool": "http_request",
                          "desc": f"按源码字段 {step.get('field')} 写入序列化探针到 {step.get('write_url')}",
                          "arguments": {"method": step.get("write_method") or "POST",
                                        "url": step.get("write_url"),
                                        "data": {str(step.get("field") or "data"): marker},
                                        "session": sess or "auth"},
                          "thinking": ["写入成功不等于利用成功，下一步必须读触发端"],
                          "intent": {"hypothesis": f"字段 {step.get('field')} 直接入库后会被反序列化",
                                     "expected": "写入返回 2xx 或成功提示（不是 4xx/登录页）"}})
            tasks.append({"tool": "http_request",
                          "desc": f"读触发端 {step.get('trigger_url')}，看反序列化是否被触发",
                          "arguments": {"method": "GET", "url": step.get("trigger_url"),
                                        "session": sess or "auth"},
                          "thinking": ["检查响应是否变化/报错/回显，作为触发证据"],
                          "intent": {"hypothesis": "触发端会 unserialize 存储的序列化值",
                                     "expected": "响应出现报错/500/长度变化或命令回显；全等则说明未触发"}})
            p.deser_stage = 2
            logger.info("deser_chain_task", stage="write_trigger",
                        write_url=str(step.get("write_url"))[:100],
                        trigger_url=str(step.get("trigger_url"))[:100],
                        field=step.get("field"))
    except Exception as _e:  # noqa: BLE001
        logger.warning("deser_chain_task_failed", error=str(_e)[:120])
    return tasks


def _force_unauth_tasks(state: Any, tasks: list) -> list:
    """源码审计出的未鉴权入口：下一轮必须复放（每接口一次，最多 4 个）。"""
    import re as _re2
    from urllib.parse import urljoin, urlparse as _up
    sa = getattr(getattr(state, "planner", None), "source_audit", None) or {}
    actions = sa.get("unauth_actions") or []
    origin = ""
    _m = _re2.search(r"https?://[^\s'\"<>)\]]+", str(getattr(state, "current_goal", "") or ""))
    if _m:
        _u = _up(_m.group(0).rstrip(".,;)"))
        origin = f"{_u.scheme}://{_u.netloc}"
    # 覆盖树驱动：未覆盖入口/sink 优先插到本轮任务最前
    try:
        from .. import tree as _tree_mod
        _sid_t = str(getattr(state, "session_id", "") or "default")
        _tree = _tree_mod.load(_sid_t)
        if not _tree:
            # executor 侧拿不到 session_id 时会落盘到 default.tree.json，这里兜底读
            _tree = _tree_mod.load("default")
        if not _tree and sa:
            _tree = _tree_mod.build_tree(state, sa)
            _tree_mod.save(_sid_t, _tree)
            logger.info("tree_built", entries=len(_tree.get("entries") or []),
                        sinks=len(_tree.get("sinks") or []),
                        version=_tree.get("version"))
        _tt = _tree_mod.next_tasks(_tree, origin) if _tree else []
        for _t in reversed(_tt):
            tasks.insert(0, _t)
        if _tt:
            logger.info("tree_task", count=len(_tt),
                        round=getattr(state, "execution_round", 0))
        tasks = _deser_chain_tasks(state, tasks, _tree)
    except Exception as _ett:  # noqa: BLE001
        logger.warning("tree_task_failed", error=str(_ett)[:140])
    # 能力台账：每轮重算能力/缺口；最高优先级缺口落 1 条确定性任务
    _cap_hint = ""
    try:
        from .. import capability as _cap_mod
        _caps = _cap_mod.collect(state)
        try:
            setattr(state.planner, "capabilities", _caps)
        except Exception:  # noqa: BLE001
            pass
        _gaps = _cap_mod.gaps(state)
        _cap_hint = _cap_mod.render_hint(_gaps)
        try:
            setattr(state.planner, "capability_hint", _cap_hint)
        except Exception:  # noqa: BLE001
            pass
        if _gaps:
            logger.info("capability_gaps", round=getattr(state, "execution_round", 0),
                        kinds=[str(g.get("kind")) for g in _gaps])
        # 会话缺口 → 复用卡点提问链路（每会话一次）
        if (any(g.get("kind") == "session" for g in _gaps)
                and getattr(state, "execution_round", 0) >= 2
                and not getattr(state.planner, "capability_session_asked", False)
                and hasattr(state.planner, "question_blockers")
                and not (state.planner.question_blockers or [])):
            state.planner.question_blockers = [
                "能力台账：存在登录入口但当前没有有效会话，需要账号/口令或授权方式才能继续"]
            state.planner.capability_session_asked = True
            logger.info("capability_session_question")
        _gt = _cap_mod.gap_tasks(state)
        for _t in reversed(_gt):
            tasks.insert(0, _t)
        if _gt:
            logger.info("capability_task", kind=_gt[0].get("cap_gap"),
                        round=getattr(state, "execution_round", 0))
    except Exception as _ecap:  # noqa: BLE001
        logger.warning("capability_failed", error=str(_ecap)[:140])
    try:
        if (_tree and getattr(state, "execution_round", 0) >= 2
                and not getattr(state.planner, "tree_blocker_asked", False)
                and hasattr(state.planner, "question_blockers")):
            _tb = _tree_mod.blockers(_tree)
            if _tb and not (state.planner.question_blockers or []):
                _b = _tb[0]
                state.planner.question_blockers = [f"树节点 {_b['node']}：{_b['text']}"]
                state.planner.tree_blocker_asked = True
                logger.info("tree_blocker_question", node=_b["node"], kind=_b["kind"])
    except Exception as _etb:  # noqa: BLE001
        logger.warning("tree_blocker_failed", error=str(_etb)[:120])
    if not actions:
        return tasks
    done = set(getattr(state.planner, "forced_unauth", None) or [])
    existing = set()
    for t in tasks:
        a = (t or {}).get("arguments") or {}
        existing.add(str(a.get("url") or ""))
    added = 0
    for item in actions:
        if added >= 4:
            break
        method, path = "GET", ""
        if isinstance(item, dict):
            method = str(item.get("method") or "GET").upper()
            path = str(item.get("path") or item.get("url") or "")
        else:
            _it = str(item)
            if _it.startswith("{"):  # source_audit 旧格式 dict-repr 兜底
                _mm2 = _re2.search(r"'method':\s*'([A-Za-z]+)'", _it)
                _mp2 = _re2.search(r"'path':\s*'([^']+)'", _it) or _re2.search(r"'url':\s*'([^']+)'", _it)
                if _mm2 and _mp2:
                    method, path = _mm2.group(1).upper(), _mp2.group(1)
            mm = _re2.match(r"^\s*(GET|POST)\s+(\S+)", _it)
            if mm:
                method, path = mm.group(1), mm.group(2)
            else:
                path = str(item).strip()
        path = path.strip().strip("'\"")
        if not path.startswith("/"):
            continue
        url = urljoin(origin + "/", path.lstrip("/")) if origin else path
        if not url or url in done or url in existing:
            continue
        tasks.insert(0, {
            "tool": "http_request",
            "arguments": {"method": method, "url": url, "session": "anon"},
            "description": f"源码未鉴权入口复放 {method} {path}（source_audit）",
            "priority": 6,
        })
        done.add(url)
        existing.add(url)
        added += 1
    if added:
        state.planner.forced_unauth = list(done)
        logger.info("forced_unauth_tasks", count=added,
                    round=getattr(state, "execution_round", 0))
    return tasks


def _probe_confirm_bindings(state: Any) -> str:
    """扫描历史里"探测有差异"的参数，给出下一步该用哪个 confirm_* 收口。"""
    rows: List[str] = []
    seen = set()
    for item in (getattr(state, "history", None) or []):
        if not isinstance(item, dict):
            continue
        for r in (item.get("results") or []):
            if not isinstance(r, dict):
                continue
            tool = str(r.get("tool") or "")
            if tool not in ("probe_param", "http_fuzz", "response_diff", "filter_profile"):
                continue
            args = r.get("arguments") or {}
            param = str(args.get("param") or "").strip()
            if not param:
                continue
            out = str(r.get("output") or "")[:1500]
            if not re.search(r"different|hit|差异|命中|param_effective", out):
                continue
            low = param.lower()
            if any(k in low for k in ("url", "redirect", "next", "return", "target", "link", "jump")):
                hint = "confirm_redirect（外跳）/ confirm_ssrf（内网回连）"
            elif any(k in low for k in ("file", "path", "theme", "download", "tpl", "template")):
                hint = "confirm_file_read（路径穿越）/ confirm_xxe（XML 解析）"
            elif any(k in low for k in ("cmd", "exec", "command", "shell", "ping")):
                hint = "confirm_cmdi"
            elif any(k in low for k in ("token", "jwt", "auth")):
                hint = "confirm_jwt"
            else:
                hint = "confirm_cmdi / confirm_ssti / confirm_xss（按回显上下文选一个）"
            row = f"  · 参数 {param}（来自 {tool} 的差异）→ {hint}"
            if row not in seen:
                seen.add(row)
                rows.append(row)
    return "\n".join(rows[:6])


def _plan_write_gate(tasks: Any, session_id: str = "",
                     planner: Any = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """计划期第二道闸：直接写存储型 sink 的 http_request 任务不进队。

    执行期守卫是最后一道；这一步让 LLM 在规划时就换成 confirm_deser，
    避免"守卫失效 → 写坏表"的单点依赖（2026-12-13 25421）。
    store_dirty（触发端已被写脏）时，除认证接口外一律不再放行写请求。
    """
    from urllib.parse import urlparse
    from .. import tree as _tree

    _auth_hints = ("login", "logout", "signin", "signup", "register",
                   "token", "auth", "captcha")
    kept: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []
    for t in tasks or []:
        if not isinstance(t, dict) or str(t.get("tool") or "") != "http_request":
            kept.append(t)
            continue
        args = t.get("arguments") or {}
        if not isinstance(args, dict) or str(args.get("method") or "GET").upper() not in ("POST", "PUT", "PATCH"):
            kept.append(t)
            continue
        url = str(args.get("url") or "")
        if planner is not None and getattr(planner, "store_dirty", False):
            low = url.lower()
            if not any(h in low for h in _auth_hints):
                dropped.append({"tool": "http_request",
                                "method": str(args.get("method")),
                                "url": url, "reason": "store_dirty_frozen"})
                continue
        try:
            urls = _tree.write_urls(str(session_id or ""), url=url)
        except Exception:  # noqa: BLE001
            urls = []
        hit = False
        for w in urls:
            try:
                pa, pb = urlparse(url), urlparse(str(w or ""))
                if not pa.netloc or not pb.netloc:
                    hit = pa.path.rstrip("/") == pb.path.rstrip("/")
                else:
                    hit = ((pa.scheme, pa.netloc, pa.path.rstrip("/"))
                           == (pb.scheme, pb.netloc, pb.path.rstrip("/")))
            except Exception:  # noqa: BLE001
                hit = False
            if hit:
                break
        if hit:
            dropped.append({"tool": "http_request", "method": str(args.get("method")),
                            "url": url, "reason": "stored_sink_write"})
        else:
            kept.append(t)
    return kept, dropped


class PlannerMixin:
    """规划节点：提示词组装、任务落地、计划补丁、方向分析。"""

    async def _planner_node(self, state: DeepAgentState) -> DeepAgentState:
        """规划节点 - 让 LLM 生成任务列表"""
        state = _normalize_state(state)
        # 会话号：执行器建树/子代理读树都依赖它；图状态里可能没有
        try:
            if not getattr(state, "session_id", ""):
                _sid = str(getattr(self, "session_id", "") or "")
                if _sid:
                    state.session_id = _sid
        except Exception:  # noqa: BLE001
            pass
        logger.info("planner_start", round=state.execution_round + 1)

        # ── 从续跑目标里恢复「用户回答带来的事实」────────────────────
        # 新 run 的 PlannerContext 是全新的；用户给过的账号/口令/Cookie 必须在这一步还原，
        # 否则会重问同一件事，或者拿后台口令去试前台登录（2026-12-02 实测）。
        try:
            from .. import answer_facts as _facts_mod

            _fstats = _facts_mod.apply_goal(state.planner, state.current_goal or "")
            if _fstats.get("credentials") or _fstats.get("auth_session"):
                logger.info("planner_facts_applied", round=state.execution_round,
                            credentials=_fstats.get("credentials", 0),
                            auth_session=_fstats.get("auth_session", 0))
            # 续跑目标里带着"已经问过的问题"，解析出来用于追问去重
            _asked_line = ""
            for _ln in (state.current_goal or "").splitlines():
                if _ln.startswith("已经问过"):
                    _asked_line = _ln
                    break
            if _asked_line and "：" in _asked_line:
                _asked_items = [x.strip() for x in _asked_line.split("：", 1)[1].split("；") if x.strip()]
                _known_asked = list(state.planner.asked_texts or [])
                for _it in _asked_items:
                    if _it not in _known_asked:
                        _known_asked.append(_it[:400])
                state.planner.asked_texts = _known_asked[-30:]
                logger.info("planner_asked_restored", round=state.execution_round,
                            count=len(state.planner.asked_texts))
        except Exception as _ef:  # noqa: BLE001
            logger.warning("planner_facts_failed", error=str(_ef)[:120])

        # ── 确定性测绘清单（prescan 产出，思考前的事实）──────────────
        for _sd in (state.planner.scan_seeds or []):
            if isinstance(_sd, dict) and _sd.get("kind") == "inventory":
                state.planner.surface_inventory = str(_sd.get("desc") or "")[:4000]
                break

        # ── 攻击面事实层（附录 C.2）：预扫种子 + http_surface 归一，每轮刷新。
        #    这里只记事实（路由/方法/状态/存在性/表单/参数/指纹），
        #    场景标签与利用链由 LLM 在 scenarios/chain_updates 里给出。
        state.planner.surface = _surface_merge_results(
            state.planner.surface or {},
            state.planner.scan_seeds or [],
            state.current_results or [],
            _goal_target_url(state.current_goal or ""),
        )
        surface_facts_hint = surface_facts.render_prompt(state.planner.surface, max_chars=2800)
        _surf_stats = surface_facts.stats(state.planner.surface)
        logger.info("planner_surface_facts", round=state.execution_round,
                    routes=_surf_stats.get("routes", 0),
                    real=_surf_stats.get("real", 0),
                    soft=_surf_stats.get("soft", 0),
                    forms=_surf_stats.get("forms", 0))

        # Layer 2b：首轮可能还没有测绘事实（模型要先跑 http_surface），
        # 这时 seed_entry_points 会得到空列表。等测绘结果回来的下一轮，
        # 用确定性种子补建威胁模型——入口点不能依赖模型"想起来"。
        if not getattr(state.planner, "threat_model", None):
            try:
                from .. import threat_model as _tm_seed
                _late = _tm_seed.seed_entry_points(state.planner.surface)
                if _late:
                    state.planner.threat_model = _tm_seed.merge({}, _late)
                    logger.info("threat_model_seeded_late",
                                entry_points=len(_late), round=state.execution_round)
            except Exception as _e_late:  # noqa: BLE001
                logger.warning("threat_model_late_seed_failed", error=str(_e_late)[:120])

        # ── 第一轮目标分析：根据 URL 特征筛选适用的 OWASP 方向 ──────────
        if state.execution_round == 0 and not state.planner.applicable_directions:
            await self._analyze_target_directions(state)

        summary = self._build_planner_summary(state)

        # 首轮 current_vuln_focus 还是空的（方向要等 Planner 输出才定），
        # 退到目标分析给出的第一个适用方向：否则首轮知识检索与手册注入
        # 全部落在空方向上，模型只能自己编 payload。
        _hint_focus = state.planner.current_vuln_focus or ""
        if not _hint_focus and state.planner.applicable_directions:
            _hint_focus = str(state.planner.applicable_directions[0])

        # ── 知识库 payload 检索（优先用于避免错误 payload）──────────────
        kb_payloads = self._fetch_knowledge_payloads(_hint_focus)
        kb_hint = (
            f"\n知识库推荐 payload（请优先参考，勿自造错误语法）:\n{kb_payloads}\n"
            if kb_payloads else ""
        )

        # ── skill 手册确定性注入：按方向/任务关键词服务端读取对应手册的
        #    payload/绕过片段直接喂给 Planner（不再依赖 LLM 自觉 cat，
        #    解决"知识库未生效"：payload 永远在提示词里）──────────────────
        _last_desc = " ".join(
            str((r.get("task") or {}).get("description", ""))[:200]
            for r in (state.current_results or [])[:8]
            if isinstance(r, dict)
        )
        _last_desc += " " + " ".join(
            str((t or {}).get("description", ""))[:200]
            for t in (state.current_tasks or [])[:8]
            if isinstance(t, dict)
        )
        self._last_skill_blocks = []
        skill_hint = self._fetch_skill_payloads(
            _hint_focus,
            _last_desc,
            int(getattr(state, "execution_round", 0) or 0),
        )

        # ── CTF Web 进阶手册（按任务关键词注入，突破基础 payload 被过滤）──
        ctf_hint = self._fetch_ctf_payloads(
            state.planner.current_vuln_focus or "",
            _last_desc,
        )

        # ── 域专精提示（P1）：按当前方向所属域注入方法论，切域时换心智模型 ──
        domain_hint = _domain_hint(state.planner.current_vuln_focus or "")

        # ── 场景识别（附录 C.3）：LLM 主产出；规则命中只做兜底与 angles 补全 ──
        _tm_eps = []
        if isinstance(state.planner.threat_model, dict):
            _tm_eps = state.planner.threat_model.get("entry_points", []) or []
        _scn_hits = _scenario_hits(state.current_goal or "", _tm_eps, _last_desc)

        scenario_hint = ""
        scenario_recog_hint = ""
        scenarios_view_hint = ""
        if state.planner.scenarios:
            scenarios_view_hint = _render_scenarios_view(state.planner.scenarios)
        else:
            # LLM 还没产出场景标签：首轮注入认知框架（怎么识别），规则命中兜底
            scenario_hint = _scenario_hint(state.current_goal or "", _tm_eps, _last_desc)
            scenario_recog_hint = self._scenario_recognition_hint(
                state, _scn_hits, _tm_eps)

        # 场景关联手册的 payload 片段：告诉"怎么测"（去重后限 2 个手册，控制长度）
        scenario_payload_hint = ""
        if not _inject_payloads():
            # 检索指令优先：payload 交给工具按需取，不常驻提示词
            kb_hint = ""
            skill_hint = ""
            ctf_hint = ""
        if _scn_hits and _inject_payloads():
            _pfiles: List[str] = []
            for _name, _angles, _files in _scn_hits:
                for _f in _files:
                    if _f not in _pfiles:
                        _pfiles.append(_f)
            _pparts = []
            for _f in _pfiles[:2]:
                _text = self._skill_blocks_text(_f, max_blocks=1, max_chars=600, prefer=_last_desc)
                if _text:
                    _pparts.append(f"—— 《{_f}》 ——\n{_text}")
            if _pparts:
                scenario_payload_hint = (
                    "\n━━━ 场景关联手册 payload（上述场景的具体测试方法，已注入，直接使用）━━━\n"
                    + "\n\n".join(_pparts) + "\n"
                )[:1600]

        # ── 攻击面测绘骨架（仅首轮）：先归纳路由语法族，禁止凭空猜路径 ──
        surface_hint = self._fetch_surface_hint(state)

        # ── 首轮方法论 + 未路由手册目录（P1 孤儿挂载）──
        bootstrap_hint = self._skill_bootstrap_hint(
            int(getattr(state, "execution_round", 0) or 0)
        )

        # ── CWE 模式质问清单（§5.3 用法1）：按当前方向路由模式条目注入。
        #    tasks 必须逐条对照 check_steps 生成；证明不齐的只能标假设 ──
        pattern_hint = ""
        _pats = _patterns_for_focus(state.planner.current_vuln_focus or "")
        if _pats:
            _pl: List[str] = []
            for p in _pats:
                _pl.append(
                    f"◆ {p.get('id')} {p.get('name', '')}（payload 出处: {p.get('knowledge_file', '')}）\n"
                    f"  质问清单: {'; '.join(str(s) for s in (p.get('check_steps') or [])[:6])}\n"
                    f"  必证: {'; '.join(str(s) for s in (p.get('prove_required') or [])[:4])}\n"
                    f"  误报自检: {'; '.join(str(s) for s in (p.get('false_positives') or [])[:3])}"
                )
            pattern_hint = (
                "\n━━━ CWE 模式质问清单（当前方向的机器清单，本方向 tasks 必须逐条"
                "对照生成测试；命中触发特征才可提假设，必证项不齐的仅写 suspected）━━━\n"
                + "\n".join(_pl) + "\n"
            )

        # ── 利用链进度：跨轮要素沉淀，多步利用的下一跳必须基于已有要素 ──
        chain_hint = ""
        if state.planner.chain_notes:
            chain_hint = (
                "\n━━━ 利用链进度（多步利用必须基于这些已有要素继续构造下一跳，"
                "禁止从头重新探测）━━━\n"
                + "\n".join(f"  · {c}" for c in state.planner.chain_notes[-8:])
                + "\n"
            )

        # ── 结构化利用链视图（附录 C.4）：节点 have/missing/unknown + 卡点 ──
        chain_view_hint = chain_lib.render_prompt(state.planner.chains or [], max_chars=1500)
        try:
            _bind = _probe_confirm_bindings(state)
            if _bind:
                chain_view_hint = (chain_view_hint or "") + (
                    "\n【确证绑定】这些参数探测有差异，下一步用对应 confirm_* 收口，不要停在疑似：\n" + _bind + "\n")
        except Exception:  # noqa: BLE001
            pass
        try:
            _adv_hint = chain_lib.render_advance_hint(
                state.planner, goal=str(getattr(state, "current_goal", "") or ""))
            if _adv_hint:
                chain_view_hint = (chain_view_hint or "") + _adv_hint
        except Exception:  # noqa: BLE001
            pass
        try:
            _creds = list(getattr(state.planner, "leaked_creds", None) or [])
            if _creds:
                chain_view_hint = (chain_view_hint or "") + (
                    "\n【泄露凭据】响应里出现的账号口令（优先用于登录，别先爆破字典）：\n"
                    + "\n".join("  · %s/%s  ← %s" % (c.get("username"), c.get("password"),
                                                       str(c.get("url"))[:120]) for c in _creds[:3])
                    + "\n")
        except Exception:  # noqa: BLE001
            pass
        try:
            _sink_hint = _render_sink_hint(state)
            if _sink_hint:
                chain_view_hint = (chain_view_hint or "") + "\n" + _sink_hint + "\n"
        except Exception:  # noqa: BLE001
            pass
        questions_view_hint = _render_questions_view(state.planner)

        # ── 基础测试矩阵（P1b）：每个已识别场景的最少测试项，按场景名查表注入 ──
        baseline_hint = baseline_probes.render_hint(state.planner.scenarios or [], max_chars=2000)
        if baseline_hint:
            logger.info(
                "baseline_matrix_hint",
                **baseline_probes.stats(state.planner.scenarios or []),
                chars=len(baseline_hint),
            )

        # ── 参数矩阵候选（P0-2）：动作路由没有已知参数时，服务端给出必须试的参数名 ──
        param_hunt_hint = param_hunt.candidates_hint(state.planner.surface or {}, max_chars=900)

        # ── 组合利用工作台：资产面板 + 未破门槛 + 证据原文库（每轮先盘点 ──
        asset_hint = ""
        _ws_lines: List[str] = []
        if state.planner.assets:
            _ws_lines.append("【攻击资产面板——已到手的牌，本轮必须利用（含来源域，跨域产物可作他域输入）】")
            for a in state.planner.assets[-12:]:
                _ev = str(a.get("evidence", ""))[:140].replace("\n", " ")
                _dom = a.get("domain", "")
                _dom_label = {"web": "Web", "ai-llm": "AI"}.get(_dom, _dom or "?")
                _ws_lines.append(
                    f"· [{_dom_label}] [{a.get('kind')}] {str(a.get('desc'))[:110]}"
                    + (f" | 原文: {_ev}" if _ev else "")
                )
        if state.planner.blockers:
            _ws_lines.append("【未破门槛——本轮必须为每一项安排至少一个突破尝试任务】")
            for b in state.planner.blockers[-6:]:
                _ws_lines.append(f"· {str(b.get('desc'))[:150]}")
        if state.planner.evidence_vault:
            _ws_lines.append("【证据原文库——任务 description 可引用证据ID，如\"基于证据 E7 构造\"】")
            for e in state.planner.evidence_vault[-12:]:
                _head = str(e.get("content", ""))[:70].replace("\n", " ")
                _ws_lines.append(f"· E{e.get('id')} [{e.get('kind')}] {_head}")
        if _ws_lines:
            asset_hint = (
                "\n━━━ 组合利用工作台（生成任务前必须先盘点："
                "已确认漏洞的产物必须作为其他方向任务的输入，构造多漏洞联动利用链）━━━\n"
                + "\n".join(_ws_lines) + "\n"
            )

        # ── 上一轮反思建议的下一跳候选（优先采纳）──────────────
        next_hops_hint = ""
        _sns = (state.planner.latest_reflection or {}).get("suggested_next_steps") or []
        if isinstance(_sns, list) and _sns:
            next_hops_hint = (
                "\n━━━ 上轮反思建议的下一跳候选（优先采纳，除非有更强理由）━━━\n"
                + "\n".join(f"  · {str(s)[:160]}" for s in _sns[:3]) + "\n"
            )

        # ── 侦察种子（主动扫描 + 被动 OSINT 命中，规划起点：机器枚举打底）──
        # 确定性事实（dirsearch 路径 / JS 端点与线索 / 端口 / 指纹）全量注入，
        # 不做条数裁剪；只有 CVE/暴露面这类假设种子限量，避免挤占上下文。
        scan_hint = ""
        if state.planner.scan_seeds:
            _facts: List[Dict[str, Any]] = []
            _hyps: List[Dict[str, Any]] = []
            for _s in state.planner.scan_seeds:
                if not isinstance(_s, dict):
                    continue
                (_facts if _s.get("kind") in _SEED_FACT_KINDS else _hyps).append(_s)

            def _seed_line(_s: Dict[str, Any]) -> str:
                _desc = str(_s.get("desc"))[:240]
                if _s.get("soft404") is True:
                    # 软404 命中数量可能上百条（宽泛匹配站），证据全是同一句
                    # "疑似兜底页"——省掉重复证据，路径本身一条不丢。
                    return f"· [{_s.get('kind')}] {_desc}（疑似软404，需核实）"
                _ev = str(_s.get("evidence", ""))[:90]
                return (f"· [{_s.get('kind')}] {_desc}"
                        + (f" | {_ev}" if _ev else ""))

            _sl: List[str] = []
            _used = 0
            _omitted = 0
            _soft_shown = 0
            _soft_hidden = 0
            for _s in _facts:
                if _s.get("soft404") is True:
                    # 软404 命中可能上百条且证据同形（"疑似兜底页"），逐行列出
                    # 只是把真事实挤出提示词；保留前 N 条 + 计数即可。
                    if _soft_shown >= _SEED_SOFT404_MAX:
                        _soft_hidden += 1
                        continue
                    _soft_shown += 1
                _ln = _seed_line(_s)
                if _used + len(_ln) + 1 > _SEED_FACT_PROMPT_CHARS:
                    _omitted += 1
                    continue
                _sl.append(_ln)
                _used += len(_ln) + 1
            if _soft_hidden:
                _sl.append(f"· …另有 {_soft_hidden} 条疑似软404 路径未展开"
                           "（与软404基线同长，先回抓确认再用）")
            if _omitted:
                _sl.append(f"· …另有 {_omitted} 条确定性种子未展开"
                           "（完整清单仍在 scan_seeds 状态里，未丢弃）")
            _hshown = 0
            for _s in _hyps[:_SEED_HYPOTHESIS_MAX]:
                _sl.append(_seed_line(_s))
                _hshown += 1
            if len(_hyps) > _hshown:
                _sl.append(f"· …另有 {len(_hyps) - _hshown} 条假设种子（CVE/暴露面，待验证）")
            scan_hint = (
                "\n━━━ 侦察种子（确定性枚举：dirsearch 目录 / JS 端点与线索 / ffuf / "
                "httpx / katana / naabu / nmap + 被动 OSINT crt.sh/subfinder/gau/dnsx；"
                "这些是客观事实，规划必须优先利用、禁止重新盲目探测同一目标；"
                "标注「疑似软404」的路径需先回抓确认再用）━━━\n"
                + "\n".join(_sl) + "\n"
            )

        # ── 威胁建模（§4）：首轮产出的攻击面切片，后续轮任务必须钉住入口点 ──
        threat_hint = ""
        _tm = state.planner.threat_model
        if isinstance(_tm, dict):
            _tl: List[str] = []
            if _tm.get("assets"):
                _tl.append("资产: " + "；".join(str(a)[:60] for a in _tm["assets"][:10]))
            if _tm.get("trust_boundaries"):
                _tl.append("信任边界: " + "；".join(
                    (f"{b['name']}({b['desc']})" if b.get("desc") else b["name"])
                    for b in _tm["trust_boundaries"][:6]))
            _eps = [e for e in (_tm.get("entry_points") or []) if isinstance(e, dict)]
            def _ep_str(e: Dict[str, Any]) -> str:
                _ps = e.get("params") or []
                return (f"{e.get('id','?')} {e.get('method','GET')} {str(e.get('url',''))[:70]}"
                        + (f" | 参数:{','.join(str(p) for p in _ps[:4])}" if _ps else ""))
            _pub = [e for e in _eps if not e.get("auth_required")]
            _priv = [e for e in _eps if e.get("auth_required")]
            if _pub:
                _tl.append("未认证入口: " + "；".join(_ep_str(e) for e in _pub[:8]))
            if _priv:
                _tl.append("需认证入口(先攻 A07/凭据): " + "；".join(_ep_str(e) for e in _priv[:8]))
            if _tm.get("counterexamples"):
                _tl.append("反例假设(优先设计证伪实验): " + "；".join(
                    str(c)[:60] for c in _tm["counterexamples"][:6]))
            # Layer 2b 覆盖账本：未覆盖入口必须在本轮排到（确定性统计，不是模型自评）
            try:
                from .. import threat_model as _tm_mod
                _cov_line = _tm_mod.render_coverage(
                    _tm, getattr(state.executor, "execution_history", []))
                if _cov_line:
                    _tl.append(_cov_line + "；未覆盖入口本轮必须排到（覆盖账本，不是建议）")
                from .. import coverage_ledger as _covl
                _hist = getattr(state.executor, "execution_history", []) or []
                _untried = _covl.untried_from_history(_hist)
                state.planner.untried_params = list(_untried)[:8]
                _cline = _covl.render_hint(
                    getattr(state.planner, "used_route_params", {}) or {}, _untried)
                if _cline:
                    _tl.append(_cline)
            except Exception:  # noqa: BLE001
                pass
            if _tl:
                threat_hint = (
                    "\n━━━ 威胁模型（首轮产出的攻击面切片，本轮任务必须钉住具体入口点并在"
                    "description 标注 EP#；未破的入口点禁止重复盲测同一参数）━━━\n"
                    + "\n".join(f"  · {l}" for l in _tl) + "\n"
                )

        # ── 用户实时纠偏/补充（steer）：运行中追加的指令，本轮必须纳入 ──
        steering_hint = ""
        if self._steering_consumed < len(self.steering):
            _steers = self.steering[self._steering_consumed:]
            self._steering_consumed = len(self.steering)
            # P0 卡点隔离：用户回答回来时服务端就解锁对应用例（不依赖模型自觉改状态）
            try:
                _resolved_n = _resolve_blockers(state, "".join(str(s) for s in _steers))
                if _resolved_n:
                    logger.info("steering_blockers_resolved", count=_resolved_n)
            except Exception as _eb:  # noqa: BLE001
                logger.warning("resolve_blockers_failed", error=str(_eb)[:120])
            steering_hint = (
                "\n⚠️⚠️ 【用户实时指令——最高优先级，本轮任务必须体现】⚠️⚠️\n"
                + "\n".join(f"  · {str(s)[:300]}" for s in _steers[-3:]) + "\n"
            )
        # 仍在等用户回答的卡点：只提醒"别重试这些用例"，不是让整轮停
        blockers_view = _render_blockers_view(state.planner)
        # 敏感动作确认：合并会话级批准 + 结算已回答的确认问题（见 consent.py）。
        # 必须在"排任务"之前跑：否则已批准的爆破任务会被当成未批准再问一遍。
        try:
            _consent_sync = _consent.sync(state, self)
            if _consent_sync:
                logger.info("consent_synced", states={k: str((v or {}).get("status"))
                                                      for k, v in _consent_sync.items()})
        except Exception as _ecs:  # noqa: BLE001
            logger.warning("consent_sync_failed", error=str(_ecs)[:120])
        # 已命中的弱口令：把"账密 + session 名"直接摊在提示词里，防止模型忘了用、
        # 每轮重新爆破一遍（2026-11-27 实测 resume 段又跑了一次 20s 的 cred_spray）。
        credentials_view = ""
        _creds_have = [c for c in (getattr(state.planner, "credentials", None) or [])
                       if isinstance(c, dict) and c.get("user")]
        if _creds_have:
            _auth_sess = str(getattr(state.planner, "auth_session", "") or "")
            credentials_view = (
                "\n━━━ 已获取的凭据（直接复用，禁止再爆破）━━━\n"
                + "\n".join(
                    f"  · {str(c.get('user'))} / {str(c.get('pass'))}"
                    f"（session={c.get('session') or 'auth'}，{str(c.get('url') or '')[:80]}）"
                    for c in _creds_have[-4:])
                + "\n  说明: http_request 用参数 session=<上面的 session 名> 即自动带 Cookie；"
                  "不要再用 cred_spray 重新试口令。\n"
            )
            if _auth_sess:
                credentials_view += (
                    f"  已建立认证会话: session={_auth_sess}（服务端回访后台页 200 确认）\n"
                    "  下一步: 直接用 session=" + _auth_sess + " 请求后台功能页/动作路由"
                    "（例如 /admin.php?m=ui&f=... 这类带 m/f 参数的路由），"
                    "拿到 200 且正文含后台菜单即算已进后台；不要因为\"301 没有 Set-Cookie\""
                    "就判定登录失败。\n"
                )
            else:
                credentials_view += (
                    "  注意: 命中响应可能是 301 跳转（回调地址即后台首页）。"
                    "用 session=<session 名> 回访一次后台页确认即可，不要以\"没有 Set-Cookie\""
                    "为由判定失败。\n"
                )
        # 敏感动作策略：告诉模型"哪些动作需要先问、问过没有、上限多少"，
        # 否则它会自己改写参数绕过闸门（例如把 cred_spray 换成手写循环）。
        consent_view = ""
        try:
            _grants = _consent.grants_summary(state.planner)
            _consent_view_lines = [
                "",
                "━━━ 敏感动作策略（服务端闸门，必须遵守）━━━",
                "  · 弱口令/字典爆破（cred_spray）、webshell 写入与命令执行（webshell_exec）、"
                "单次数百条 payload 的 fuzz，都属于敏感动作：**执行前必须先取得用户允许**。",
                "  · 不要绕过闸门自己写循环试口令/自己拼 fuzz 列表——闸门按动作类别拦截，"
                "改写工具参数不会放行，只会在报告里留下未获批记录。",
                "  · 需要这些动作时，正常排任务即可，服务端会替你生成确认提问；"
                "拿到允许后再执行，且不得超过允许的次数量级。",
            ]
            if _grants:
                _consent_view_lines.append(f"  · 本任务已获得的允许: {_grants}")
            else:
                _consent_view_lines.append("  · 本任务尚未获得任何敏感动作允许（首次触发会被拦下并提问）")
            if getattr(state.planner, "cred_budget_hit", False):
                _consent_view_lines.append(
                    "  · 弱口令已撞时间预算（未命中、未锁定）：**本轮不要再排 cred_spray 跑同一份字典**，"
                    "先等用户给账号/口令，或换路径（会员越权/其它接口参数）。")
            consent_view = "\n".join(_consent_view_lines) + "\n"
        except Exception as _ecv:  # noqa: BLE001
            logger.warning("consent_view_failed", error=str(_ecv)[:120])
        # 已识别框架 + 专属目录命中：让"接下来打哪里"有确定性事实，别再拿通用字典盲扫
        framework_view = self._framework_view(state)
        # 前端情报（JS 里写着的接口/参数名/版本）与 Caido 观测到的真实路径
        js_view = self._js_intel_view(state)
        caido_view = self._caido_view(state)
        # 授权范围 + 放宽后的手法（engagement.yaml）：说明这次允许打到什么程度
        scope_view = self._scope_view(state)

        # ── 回显相同警告 + 防沉迷历史（由 executor 节点记录）────────────
        same_output_warnings = [
            r.get("same_output_warning") for r in (state.current_results or [])
            if r.get("same_output_warning")
        ]
        anti_triggered_count = sum(
            1 for r in (state.current_results or [])
            if r.get("anti_addiction_triggered")
        )
        same_output_hint = ""
        if same_output_warnings:
            same_output_hint = (
                f"\n⚠️ 上轮 {len(same_output_warnings)} 个任务回显与历史完全相同"
                f"——当前 payload 已无效，必须换用完全不同的测试角度或参数！\n"
            )
        if anti_triggered_count > 0:
            same_output_hint += (
                f"⚠️ 上轮 {anti_triggered_count} 个任务因防沉迷被拦截"
                f"（与历史过于相似），绝对禁止重复同一思路！\n"
            )
        # ── 无效重复任务清单（Planner 直接可见，禁止再生成相同/微变体）────
        _dup_tasks = [
            r for r in (state.current_results or [])
            if r.get("same_output_warning") or r.get("anti_addiction_triggered")
        ][:6]
        _dup_brief = ""
        if _dup_tasks:
            _dup_lines = []
            for r in _dup_tasks:
                t = r.get("task") or {}
                _dup_lines.append(
                    f"· {t.get('tool', '?')} {json.dumps(t.get('arguments', {}), ensure_ascii=False)[:90]}"
                )
            _dup_brief = (
                "\n⚠️ 上轮无效/重复任务（绝不允许再生成相同或微变体——必须换工具、换参数或换注入角度）:\n"
                + "\n".join(_dup_lines) + "\n"
            )

        _TOOL_DESCRIPTIONS = {
    "think": "记录一步推理（不访问目标）：说明当前假设、判据、下一步要验证什么；想清楚后必须跟一个真实工具调用。",
            "browser_navigate":     "导航到已知URL（禁止搜索引擎）",
            "browser_execute_js":   "执行页面JS",
            "browser_get_content":  "获取页面HTML",
            "browser_screenshot":   "页面截图",
            "execute_python":       "执行Python（httpx请求/数据处理）参数名 code；构造 Python pickle 反序列化靶场载荷可直接调用沙箱助手 deser_payload(<要执行的Python表达式字符串>) 返回 base64（无需且禁止 import pickle / os.system）",
            "execute_shell":        "执行Shell命令，参数名 command",
            "http_request":         "HTTP 请求（SDK，证据落盘；参数名 method/url/params/headers/data/json/session）",
            "http_fuzz":            "参数 fuzz（参数名 url/param/payloads/oracle/body_type/session）",
            "http_history":         "只读列 Caido 历史流量（参数名 limit/host/method/status/path_contains）；返回 id 供 http_history_detail 取原始报文",
            "http_history_detail":  "按 id 取 Caido 历史原始请求/响应报文（参数名 id）",
            "http_surface":         "结构化测绘 URL（入口/表单/参数/模块/软404；参数名 url/depth/max_pages）——换目标或需要入口清单时先用它",
        "param_discover":      "隐藏参数发现（参数名 url/method/session/max_candidates）：对入口探测未暴露的 GET/POST 参数名，命中差异后再交给 probe_param/confirm_*",
            "probe_param":          "参数编码变体矩阵（参数名 url/param/value/method/session/baseline_len/raw）：把同一载荷按明文/urlencode/base64/去填充/hex/二次编码/PHP序列化逐个试，用状态码+长度差+flag特征判定哪种形态才对——参数值形态不明（路径/文件名/编码串）时先用它；若手里有该请求的原文（http_history_detail 的 request），填 raw 让服务端按原文重放，只替换参数值，不依赖你自己拼编码",
            "verify_session":       "确认某个 session 是否真的进了后台（参数名 url/session/candidates）：回访后台候选页→200 且不是登录页才判 verified；301/302 跳到非登录页也算——登录命中后先用它确认会话，别凭 301 没有 Set-Cookie 就判定失败",
            "enumerate_actions":    "抓页面抽动作入口（参数名 url/session）：返回带参数的入口清单（url/params/note）与表单字段——拿到后台/会员页后先用它列动作，再挑与链节点相关的做参数矩阵",
            "caido_replay":         "用 Caido 抓到的同一请求原文重放（参数名 url/raw/replace_from/replace_to/method/since_minutes）：Cookie/Referer/CSRF/字段编码原样保留，只把 replace_from 字面替换成 replace_to——复现「浏览器里真正成功的那次请求」、验证刚发现的参数/越权时用它，比重新拼请求可靠",
            "flow_query":           "查 Caido 里真实走过的请求（参数名 path_contains/method/status/host/limit/since_minutes）：返回流量摘要 + 由响应解析出的事实（认证态、兜底页基线、参数名、错误签名），入当前会话的事实库；不确定某入口真实参数/是否真的进过后台时先查它，不要凭猜测重打",
            "response_diff":        "一次比较同一入口的多形态响应（参数名 url/param/variants/method/session/tolerance）：给出一张差异表与结论（hit/different/same），用来判定「哪种编码/路径才对」——参数行为不明时先用它，别一次只试一个形态",
            "skill_get":            "读技能手册（参数名 id）：返回该技能的适用场景/步骤/判据/成本；传 apply=true 时服务端会把步骤展开成本轮工具任务——不知道下一步怎么打时先看技能库，不要自己发明流程",
            "confirm_file_read":    "确证任意文件读取（参数名 url/param/value/session/baseline_url）：一次跑完编码变体，正文出现 flag/系统文件特征才返回 confirmed——参数像路径时直接用它，不要自己拼编码再肉眼比对",
            "confirm_sqli":         "确证 SQL 注入（参数名 url/param/session）：真/假条件对比 + 报错特征，响应有差异或出现数据库报错才 confirmed——怀疑注入点时用它，不要凭一次引号报错就下结论",
            "confirm_idor":         "确证越权（参数名 url/param/session_auth/session_anon）：同一资源「带会话能读、无会话读不到」才 confirmed——拿到后台会话后优先用它验证 id 类参数",
            "confirm_upload":       "确证上传点（参数名 url/field/session）：multipart 探测只给弱证据（服务端接受了上传），落地路径/可执行性还要再用 http_request 取回",
            "confirm_cmdi":         "确证命令注入（参数名 url/param/session）：用 echo 打独有标记，分号/竖线/命令替换都试；页面有变化但没有标记只能算疑似",
            "confirm_ssti":         "确证模板注入（参数名 url/param/session）：用随机乘积当标记，页面出现乘积才确认",
            "confirm_xss":          "确证反射型 XSS（参数名 url/param/session）：脚本片段必须原样出现在响应里，被转义/编码过滤不算",
            "confirm_redirect":     "确证开放重定向（参数名 url/param/session）：跳到外域且带独有标记才算；仅 302 不算",
            "confirm_ssrf":         "确证 SSRF（参数名 url/param/session/probe_url）：参数改成内网/回连地址后响应必须出现回连标记",
            "confirm_xxe":          "确证 XXE（参数名 url/body/session）：XML 实体读 /etc/passwd 或 win.ini，回显文件内容才算",
            "confirm_jwt":          "确证 JWT 弱校验（参数名 url/token/header）：alg=none 重签后能进受保护页才算",
            "confirm_deser":        "确证存储型反序列化（参数名 url/param/write_url/write_param/payload/mode/session）：先记读取端基线，再写入序列化载荷，回读对比——读取端出现载荷标记或 unserialize 错误特征才算触发；只有 500/无差异都不算。写读两跳明确后用它，不要手写探针再肉眼比对",
            "gadget_scan":          "源码里找 POP gadget（参数名 root/limit/command/paths/language）：反序列化已 confirmed 但还没 RCE 时用；静态提取「类→魔术方法/读属性即调用→危险 sink」并直接给出可写入的 payload+marker，类名属性名都来自目标源码。language=java 时只给 readObject→sink 与依赖事实（Java 需外部构造器，不伪造 payload）；PHP 源码已扫过、没有候选就说明该源码不能升级，别重复扫",
            "code_audit_scan":      "源码审计（参数名 root/limit/paths/languages）：读本地 zip/目录里的 PHP+Python 源码，找危险 sink（命令执行/反序列化/SQLi/SSRF/SSTI/XXE/文件读写）与附近的可控输入来源，返回带 file/line/sink/vuln_class/to 的候选线索；只读本地不碰目标。拿到候选后可作为 spawn_agent 的 goal 依据，或由 code_audit 子代理自动转 handoff",
            "spawn_agent":          "派发一个子代理独立执行（参数名 agent/goal，可选 steps/success/parent/skills）：每个 goal 生成 GoalSpec（id/状态/尝试次数可查），子代理有自己的轮次和预算，下一轮优先跑。内置代理：deser/auth/recon/source/file/access/injection/client/validator/rce/code_audit（sqli/ssti/ssrf/xxe 由 injection 派生）；agent 取新名字并必须传 skills（先 list_subagent_skills 看清单，最多 5 个）才创建 LLM 驱动的动态技能代理（如 api-reviewer、upload-hunter），由技能文档+当前状态自主规划工具调用；不传 skills 的自定义名会被直接拒绝（不会入队）。steps 是你预先拆好的具体工具调用，形如 [{\"tool\":\"execute_python\",\"arguments\":{\"code\":\"...\"}}]——确定性代理只有带 tool+arguments 的步骤会执行（可指定该代理工具集外的普通网关工具，如 deser 用 execute_python 生成 pickle 载荷；未知工具和编排工具会丢弃）；不给 steps 就由它自己按状态规划，返回里会带 advice 提醒。需要深挖某方向时用它，不要自己亲手发包；同一目标失败后带 parent=<旧 spec id> 重派（最多 2 次）",
            "wait_agents":          "查看子代理会话与 GoalSpec（参数名 agent 可空）：返回各代理 status/rounds/steps/findings/最近一步与 hint，以及 spec 的 id/status/attempts/steps/reason/next_hint。调度前先看谁跑完、谁还要继续；stop=no_plan 表示它自己产不出计划，别原样重派——给它写 steps，或先派 source/recon 补前置产出",
            "finish_scan":          "请求收尾（参数名 summary）：把结论要点交给报告节点，并附 GoalSpec 完成/失败统计。确认没有未覆盖的高价值入口或预算耗尽时用它",
            "list_subagent_skills": "列出可派发的动态子代理技能（无参数）：返回技能名/说明/可声明工具，spawn_agent 的 skills 参数只能取这里的名字（最多 5 个）",
            "skill":                "用某个技能（参数名 id）：等价于 skill_get(apply=true)，服务端按技能步骤确定性展开，占位符（url/param/session）由服务端填好",
            "cred_spray":           "弱口令/字典爆破（参数名 url/mode/product/max_attempts/session）：产品默认口令→小字典50→中字典500，命中返回账密、遇锁定/验证码即停——有登录表单/后台入口时先用它，不要自己写循环试口令；有 Caido 抓到的登录原文时它自动走重放，不再自己拼表单",
            "framework_probe":      "框架专属目录探测（参数名 url/product/max_paths）：按页面指纹识别框架后只打它的特征目录（actuator/wp-login/manager 等），命中返回路径与说明——识别到/怀疑某框架时先探它，不要拿通用字典盲扫",
            "webshell_exec":        "在已落地的 webshell 上执行命令（参数名 url/cmd/param/method/session）：写入成功后先执行 id/uname -a 证明命令执行，再按目标读文件/提权；返回里 output 是命令回显",
            "filter_profile":       "WAF/校验指纹矩阵（参数名 url/param/method/body_type/payloads）——先看清什么被拦再设计绕过",
                    "web_search":           "检索公开资料（参数名 query/max_results）：CVE、框架利用方式、报错含义、默认口令——不知道某个指纹/报错/参数怎么利用时先查资料，再决定动作",
            "knowledge_search":     "搜索知识库",
            "knowledge_get_detail": "知识库详情",
            "knowledge_save":       "保存知识库",
        }
        tool_desc_lines = "\n".join(
            f"  - {name}: {_TOOL_DESCRIPTIONS.get(name, '(no description)')}"
            for name in self.tools.keys()
        )
        # 子代理能力表：root 写 steps 时必须知道目标代理手里有哪些工具，
        # 否则会派出“该代理工具集里不存在”的步骤（执行时被丢弃）。
        try:
            from ..subagents.orchestrator import Orchestrator as _SubOrch
            _rows = [f"{a.name}({','.join(list(a.tools)[:5])})" for a in _SubOrch().agents]
            _rows += ["rce(confirm_cmdi/webshell_exec；独立升级代理，cmdi 由它处理，任何漏洞/上传 webshell/源码 sink 都可 handoff 给它)",
                      "code_audit(code_audit_scan)",
                      "sqli/ssti/ssrf/xxe（由 injection 按 param_diffs 信号自动派生）",
                      "动态技能代理：spawn_agent(agent=<任意名>, skills=[...])"]
            if _rows:
                tool_desc_lines += "\n  [可用子代理] " + "；".join(_rows)
        except Exception:  # noqa: BLE001
            pass
        if str(os.getenv("AGENT_ROOT_ORCHESTRATOR", "0")).strip().lower() in (
                "1", "true", "yes", "on"):
            tool_desc_lines += (
                "\n  [编排模式] 你是调度者：不要亲自调用 http_request/probe_param/confirm_*/"
                "execute_python/execute_shell/gadget_scan；需要目标动作就 spawn_agent"
                "（能用 steps 把动作拆成具体 tool+arguments），"
                "读结果用 wait_agents（看 GoalSpec 状态），收尾用 finish_scan。"
                "\n  调度顺序：先 wait_agents 看现状 → 只派“还缺的那一步”→ 代理 stop=no_plan "
                "时给它补 steps（或先派 source 拿源码），不要原样重复 spawn；"
                "同一代理最多 3 次、每轮最多 2 个、整场最多 8 个。"
                "\n  steps 机械按顺序执行，上一步输出不会自动填入下一步参数：禁止在 http_request 等参数里写 "
                "`<base64>` / `<base64 pickle payload>` 这类占位符。需要“生成载荷→提交→回读”的利用链时，"
                "把完整逻辑放进一个 execute_python 步骤里（代码中调 deser_payload('open(\"flag.txt\").read()') "
                "生成载荷，用 httpx.post 提交、httpx.get 回读并 print 响应），子代理执行后你再用 wait_agents 读结果。"
                "\n  编码必须与已有证据一致：证据显示 JSON 提交 200 而 form 提交 400 invalid json 时，"
                "步骤代码必须用 httpx.post(url, json={'data': p}) 而不是 data=；"
                "并把 deser_payload→JSON 提交→httpx.get 回读写进同一个 execute_python 步骤，例如 "
                "`import httpx; p=deser_payload('open(\"flag.txt\").read()'); "
                "r=httpx.post(url, json={'data': p}); print(r.text); print(httpx.get(items_url).text)`"
                "（url/items_url 用任务目标里的真实地址和证据中的字段名，不要写占位符；"
                "flag 文件路径以源码或文件名证据为准，如 flag.txt 而不是 /flag）。"
                "\n  判断入口是否存在以无参数请求的真实响应为准（列表接口 200 返回 [] 即存在，别因带参数的变体 404 就否定它）；"
                "优先派持有证据链的代理（反序列化用 deser、源码用 source、认证用 auth），不要反复派 recon 做已做过的枚举。"
                "\n  动态技能代理：目标是下方 [技能目录] 覆盖的长尾漏洞（CORS/GraphQL/OAuth/"
                "路径穿越/业务逻辑/竞态/缓存投毒/HTTP 走私等），或内置代理 stop=no_plan "
                "且你给不出 steps 时，必须用 spawn_agent(agent=<新名字>, goal=..., "
                "skills=[技能名, ...]) 创建 LLM 驱动的专家代理；skills 必须取 [技能目录] 的名字"
                "（最多 5 个）。自定义名字不传 skills 会被直接拒绝（不会入队），"
                "不要自己取个新名字却不传 skills；名字恰好等于技能名时自动按该技能创建。"
            )
            try:
                from ..subagents.skill_registry import catalog as _skill_catalog
                _cat = _skill_catalog(max_chars=1600)
                if _cat:
                    tool_desc_lines += "\n  [技能目录]\n    " + _cat.replace("\n", "\n    ")
            except Exception:  # noqa: BLE001
                pass
            try:
                from ..subagents.orchestrator_tools import status_digest as _digest
                _txt = _digest(state.planner)
                if _txt:
                    tool_desc_lines += "\n  [子代理状态] " + _txt
            except Exception:  # noqa: BLE001
                pass

        # 已确认漏洞摘要
        confirmed_summary = json.dumps(
            [{"vuln": v.get("vuln_type"), "proof": v.get("proof_brief")}
             for v in state.planner.confirmed_vulns],
            ensure_ascii=False
        ) if state.planner.confirmed_vulns else "无"

        # 已尝试 payload 记录（最近 5 条，避免重复）
        tried_payloads_hint = ""
        if state.planner.tried_payloads:
            recent = [p[:40] for p in state.planner.tried_payloads[-5:]]
            tried_payloads_hint = f"\n已尝试（禁止重复）: {recent}\n"

        # 「引用即验证」：上一轮反思里写下的字面值，本轮必须原样重放
        pending_verify_hint = _pending_verification_hint(state.planner.pending_verifications)

        # 证伪第三态：上一轮"缺证据"的缺口，本轮必须补证
        evidence_gap_hint = _evidence_gap_hint(state.planner.evidence_gaps)

        # 路由语法族账本：死族禁止清单 + 已确认可用族
        _known_grammars = [
            g for g, s in (state.planner.route_stats or {}).items()
            if int(s.get("ok") or 0) > 0 and g not in (state.planner.dead_routes or [])
        ]
        route_hint = _route_grammar_hint(
            state.planner.dead_routes or [],
            state.planner.route_stats or {},
            _known_grammars,
        )

        # 源码包已下载 → 提示内置 source_audit（Strix P0：审计→候选链，不向用户要源码）
        _zip_urls = []
        for _f in (getattr(state.planner, "facts", None) or []):
            _v = getattr(_f, "value", None)
            if _v is None and isinstance(_f, dict):
                _v = _f.get("value")
            if isinstance(_v, dict):
                _u = str(_v.get("url") or "")
                if _u.lower().endswith((".zip", ".tar.gz", ".tgz", ".rar", ".7z")):
                    _zip_urls.append(_u)
        source_audit_hint = ""
        _sa = getattr(state.planner, "source_audit", None)
        if isinstance(_sa, dict) and (_sa.get("sinks") or _sa.get("unauth_actions")):
            _acts = "; ".join(str(a)[:60] for a in (_sa.get("unauth_actions") or [])[:6])
            _sinks = "; ".join(str(s)[:60] for s in (_sa.get("sinks") or [])[:8])
            _gads = "; ".join(
                f"{g.get('file')}:{g.get('line')} __{g.get('method')}→{g.get('call')}"
                for g in (_sa.get("gadgets") or [])[:6] if isinstance(g, dict)
            )
            _rts = "; ".join(str(x)[:90] for x in (_sa.get("route_lines") or [])[:6])
            source_audit_hint = (
                f"源码审计已完成（版本 {str(_sa.get('version') or '?')[:30]}）。"
                f"未鉴权入口: {_acts or '无'}；sink 坐标: {_sinks or '无'}。"
                f"POP 候选: {_gads or '无'}；源码路由: {_rts or '无'}。"
                "按 sink→入口构造候选链：先 source_snippet 读 sink/gadget 上下文，"
                "再沿 route_lines 找可达入口，参数可控+未鉴权可达的那条优先验证。"
            )
        elif _zip_urls:
            source_audit_hint = (
                "源码包已获取（%s）。不要手写解压/正则：调用 execute_python 执行 "
                "source_audit('<本地 zip 路径或解压目录>')，一次返回版本、未鉴权 action"
                "（auth=False）、sink 与路由；按 sink→action 生成候选链任务并逐个验证。"
                % _zip_urls[0][:80]
            )

        # 强制切换方向指令
        pivot_instruction = ""
        if state.planner.force_pivot:
            stalled = state.planner.current_vuln_focus or "当前方向"
            done_dirs = list(set(state.planner.stalled_directions + state.planner.completed_directions))
            done_codes = {_dir_code(d) for d in done_dirs}
            remaining = [d for d in _ALL_DIRECTION_NAMES if _dir_code(d) not in done_codes]
            pivot_instruction = f"""\n⚠️ 【强制切换方向】「{stalled}」已完成或停滞。禁止重复: {done_dirs}。剩余方向: {remaining}。立即切换到第一个剩余方向。\n"""

        # 截断 rejected_strategies，只保留最近 5 条
        _rejected_brief = dict(list(state.planner.rejected_strategies.items())[-5:])

        # 如果已经有确认的漏洞，调整策略以探索其他方向
        has_confirmed_vulns = len(state.planner.confirmed_vulns) > 0
        exploration_guidance = ""
        if has_confirmed_vulns:
            exploration_guidance = f"已确认 {len(state.planner.confirmed_vulns)} 个漏洞，优先探索其他未测试的 OWASP 方向，避免重复已确认方向。"

        # ── 计划驱动：总轮数 / 规划模式 / 当前测试文档 ─────────────────
        _plan_total = state.planner.total_rounds or self.max_iterations
        _is_final_round = (state.execution_round + 1) >= _plan_total
        if state.execution_round == 0:
            _plan_mode = "init"
        elif _is_final_round:
            _plan_mode = "final"
        else:
            _plan_mode = "update"
        _test_plan_str = self._test_plan_brief(state.planner.test_plan)
        # 文档用例进度统计 + 上轮 Reflector 轮数建议（动态轮数决策依据）
        _plan_progress = "（文档未生成）"
        if state.planner.test_plan:
            _pp = {"pending": 0, "done": 0, "found": 0, "failed": 0, "other": 0}
            for _d in state.planner.test_plan.get("directions", []):
                for _c in _d.get("cases", []):
                    _st = str(_c.get("status", "pending"))
                    _pp[_st if _st in _pp else "other"] += 1
            _plan_progress = (f"pending={_pp['pending']} done={_pp['done']} "
                              f"found={_pp['found']} failed={_pp['failed']}")
        _rs = state.planner.latest_reflection.get("rounds_suggestion") if state.planner.latest_reflection else None
        _rounds_suggestion_str = (
            f"{_rs.get('action', 'keep')}（{str(_rs.get('reason', ''))[:80]}）"
            if isinstance(_rs, dict) else "无"
        )

        # 会话历史前缀（enriched_goal 中【当前目标】之前的部分）：各处提示词里的
        # _real_goal 会剥离历史，但历史是同会话跨问题记忆的唯一来源，必须显式喂给
        # Planner，否则第二次提问会像第一次一样从零规划。
        _session_hist = _history_of_goal(state.current_goal)
        session_ctx = (
            f"\n━━━ 会话记忆（此前对话的目标与结论，制定计划前必须先理解，避免重复已完成的测试）━━━\n{_session_hist}\n"
            if _session_hist else ""
        )

        _JSON_TEMPLATE = f"""输出JSON（必须严格遵循，只输出JSON）:\n{{\n    "plan_mode": "init | update | final",\n    "total_rounds": 6,\n    "rounds_adjust": 0,\n    "test_plan": {{"objective": "目标一句话", "directions": [{{"direction": "A03-SQL注入", "cases": [{{"id": "A03-1", "desc": "用例说明+payload要点", "status": "pending"}}]}}]}},\n    "test_plan_patch": {{"directions": [{{"direction": "A03-SQL注入", "cases": [{{"id": "A03-1", "status": "done"}}, {{"id": "A03-7", "desc": "新增用例", "status": "pending"}}]}}]}},\n    "threat_model": {{"assets": ["核心资产"], "trust_boundaries": [{{"name": "边界名", "desc": "说明"}}], "entry_points": [{{"id": "EP1", "url": "/login", "method": "POST", "params": ["username"], "auth_required": false, "reachable": true}}], "counterexamples": ["自认安全待证伪的假设"]}},\n    "target_brief": {{"profile": {{"product": "产品名", "version": "版本", "framework": "语言/框架", "known_chains": ["该产品该版本的公开链"]}}, "capabilities": {{"identity": "none|weak|admin", "source_access": false, "notes": "当前持有什么凭据/位置"}}, "hypothesis": {{"chain": "本阶段主攻的一条链", "prereq": "这条链还缺什么前提", "status": "testing|blocked_by_prereq|confirmed|discarded"}}}},\n    "test_analysis": {{"response_pattern": "上轮响应差异", "failure_reason": "失效原因", "new_angles": ["角度1", "角度2"]}},\n    "delegate": ["deser", "auth"],\n    "tasks": [{{"tool": "工具名", "arguments": {{"参数": "值"}}, "description": "测试值 + 预期观测点"}}],\n    "reasoning": "综合判断",\n    "vuln_focus": "当前 OWASP 方向（如 A03-SQL注入）",\n    "tried_summary": "本轮测试摘要",\n    "scenarios": [{{"name": "登录认证", "status": "observed", "entries": ["/index.php?m=user&f=login"], "angles": ["默认口令 admin/admin 一次"], "evidence": ["EP1 / 登录页 9850B"], "confidence": "medium"}}],\n    "ask_user": [{{"question": "命令执行回显是无回显盲打，需要一台外部 OOB 主机做 DNS 外带验证，是否有可用域名？", "options": ["提供域名", "跳过该链"], "chain_id": "chain-1", "needed_for": "OOB 验证"}}],\n    "chain_updates": [{{"id": "chain-1", "goal": "后台getshell", "steps": [{{"node": "后台会话", "kind": "auth", "state": "missing", "evidence": ["admin/admin 失败 574B"]}}, {{"node": "后台模板编辑", "kind": "write", "state": "unknown"}}], "blocked_at": "后台会话", "next": "枚举登录入口 + 试默认口令"}}]\n}}\n字段说明: plan_mode=当前模式({_plan_mode}); total_rounds 仅 init 填写(2-{self.max_iterations}轮，规划总思考轮数，仅为参考基线); rounds_adjust=轮数增减申请(-2~+2整数，默认0，须基于轮数建议与文档进展，reasoning 中说明理由); test_plan 仅 init 输出【完整文档】; test_plan_patch 用于 update/final——只列本轮新增或状态变更的用例(按 id 定位，status=done/found/failed/pending)，未列出的用例系统自动保留，禁止靠"重新输出全量"来更新; threat_model 仅 init 必填（资产/信任边界/入口点 EP1..EPn/反例假设），update/final 省略; tasks[].depends_on 可选(1-based 位置指向本 tasks 列表前置任务，如浏览器核验任务依赖扫描任务；无依赖的任务并行执行，依赖满足后才启动); 其余字段每轮必填。; scenarios 每轮填写——这是你（LLM）对场景的判断，不是规则匹配：name 用自然语言（登录认证/API/上传/搜索/后台/文件读取…），entries 必须来自上文「攻击面事实」里出现过的路径或威胁模型里的 EP 编号（服务端会校验，悬空条目会被降级），angles 写具体测试动作（测什么参数、发什么请求、看什么回显），status 只能从 observed/testing/tested/blocked/out_of_scope 里选，source 由服务端填；chain_updates 每轮增量提交：id 稳定（复用已有链 id 表示推进），steps 按顺序写节点，state=have 必须有已确认漏洞/资产证据（服务端会校验），blocked_at 写卡住的节点名，next 写解锁所需的下一步动作；已确认漏洞必须出现在某条链的 have 节点里。; target_brief 每轮必填：profile 写产品/版本/框架与该版本已知链，capabilities 写当前身份与源码可见性，hypothesis 写本轮唯一主攻链及其前提与状态（blocked_by_prereq 时本轮任务必须是补前提）；ask_user 仅当"必须用户提供前提才能继续"（白名单/OOB/授权破坏性测试/验证码）时输出，每轮≤2条、全程≤6条，能自己做的先做（账号/口令/Cookie 一律不许问：服务端用 cred_spray 自行爆破并在命中后自动建会话，已有凭据或本轮已排爆破时这类提问会被直接丢弃）；提问同时把对应场景 status 置 blocked，并在链的 blocked_at 写明卡点；禁止问"是否继续"这类空问题"""

        # ── 只注入当前模式需要的字段示例（update/final 不需要 test_plan 与
        #    threat_model 的完整示例，init 不需要补丁示例）：每轮省 0.3~1.1k 字符。
        _JSON_TEMPLATE = _filter_json_template(_JSON_TEMPLATE, _plan_mode)


        # ── 作战简报（上轮画像/能力/假设）与确定性测绘清单，置于提示词最前 ──
        _brief = state.planner.target_brief or {}
        brief_hint = ""
        if isinstance(_brief, dict) and _brief:
            _pf = _brief.get("profile") or {}
            _cp = _brief.get("capabilities") or {}
            _hy = _brief.get("hypothesis") or {}
            _lines = ["", "━━━ 作战简报（上轮画像，请先更新再出任务）━━━"]
            if _pf:
                _lines.append(
                    "画像: %s %s / %s" % (
                        str(_pf.get("product", ""))[:40], str(_pf.get("version", ""))[:20],
                        str(_pf.get("framework", ""))[:40]))
                _kc = _pf.get("known_chains") or []
                if _kc:
                    _lines.append("已知链: " + " | ".join(str(x)[:70] for x in list(_kc)[:3]))
            if _cp:
                _lines.append(
                    "能力: identity=%s source_access=%s%s" % (
                        str(_cp.get("identity", "none"))[:12], _cp.get("source_access", False),
                        (" | " + str(_cp.get("notes", ""))[:100]) if _cp.get("notes") else ""))
            if _hy:
                _lines.append(
                    "主攻链: %s｜前提: %s｜状态: %s" % (
                        str(_hy.get("chain", ""))[:90], str(_hy.get("prereq", ""))[:60],
                        str(_hy.get("status", "testing"))[:24]))
                if str(_hy.get("status", "")) == "blocked_by_prereq":
                    _lines.append("⚠ 前提未补齐：本轮 tasks 必须是补前提动作，补齐前禁止换方向")
            brief_hint = "\n".join(_lines) + "\n"

        inventory_hint = ""
        if state.planner.surface_inventory:
            inventory_hint = (
                "\n━━━ 目标测绘清单（确定性采集，思考前的事实）━━━\n"
                + state.planner.surface_inventory[:2200] + "\n"
            )

        # ── 模式要求只注入当前模式（三段全量每轮白付约 980 字符）──
        _MODE_REQ = {
            "init": f"""模式要求（强制）:\n  · init（第一轮）: 【第一步】先产出威胁模型 threat_model——结合目标 URL、扫描种子与侦察结果推断并明确：①资产（值得拿下的数据/功能）；②信任边界（未认证→认证、普通用户→管理员等）；③入口点清单（未认证可直达的优先，需认证的标 auth_required=true；每个入口给 id=EP#、method、params）；④反例假设（自认为安全、设计上"不可能"的点，留给后续轮证伪）。【第二步】再按入口点切分攻击面生成完整测试文档——对每个适用方向列出至少3个用例（id=方向缩写-序号，desc=测试点+payload要点+目标入口点 EP#，status 固定 pending），并确定 total_rounds（2-{self.max_iterations} 轮内，按目标复杂度建议 4-8 轮）。tasks 必须从文档第一批用例生成，description 标注目标 EP#/入口，不得偏离文档。""",
            "update": f"""模式要求（强制）:\n  · update（中间轮）: 【禁止重写全量文档】⛔ 本轮不要输出 test_plan 字段（已存在文档会被忽略并按增量合并，白花输出 token）——只输出 test_plan_patch：把上轮已执行用例按 id 更新 status 为 done/found/failed（found=确认漏洞，desc 标注证据摘要），新增用例用新 id（按方向顺延）并在 patch 里给出 desc+status；未出现在 patch 中的用例由系统保留（协议层禁止删除，你也不需要重复列出）。desc 控制在 40 字以内。tasks 继续执行文档中 status=pending 且价值最高的用例。首轮 total_rounds 仅为参考基线：结合文档进度与上轮轮数建议，通过 rounds_adjust（-2~+2）动态增减总轮数（进展显著/pending 充足→正值；连续无发现/剩余用例低价值→负值），调整理由写入 reasoning。""",
            "final": f"""模式要求（强制）:\n  · final（最后一轮）: 只输出收尾验证 tasks——聚焦文档中最可能有突破的 pending 用例与 found 用例的深挖确认；test_plan/test_plan_patch 均可省略。本轮结束后系统自动进入总结节点生成最终报告。""",
        }
        _mode_req = _MODE_REQ.get(_plan_mode) or _MODE_REQ["update"]
        # ── 动态 hint 按预算装配：T0 战况 > T1 事实 > T2 手册片段 ──────
        # 29 段全部无条件拼接会把上下文挤满（实测动态部分 ~14k 字符），
        # 而其中手册/知识库片段模型本可以用工具自己取回。
        # ── 本轮焦点（服务端从利用链推导，避免模型每轮换方向）──────────
        focus_view_text = ""
        try:
            from ..focus import focus_of as _focus_of, focus_view as _focus_view, focus_brief as _focus_brief
            _focus = _focus_of(state.planner, state.execution_round)
            state.planner.focus = _focus or {}
            focus_view_text = _focus_view(_focus)
            if _focus:
                # 链级预算记账：本轮焦点落在哪条链，就给它记一轮
                try:
                    _cid = str(_focus.get("chain_id") or "")
                    if _cid:
                        _cr = dict(getattr(state.planner, "chain_rounds", None) or {})
                        _cr[_cid] = int(_cr.get(_cid) or 0) + 1
                        state.planner.chain_rounds = _cr
                        # 卡点历史：用于判定"同一链同一卡点连续 N 轮没推进"→ 强制换链
                        _hist = [str(x) for x in (getattr(state.planner, "focus_history", None) or [])]
                        _hist.append(f"{_cid}|{str(_focus.get('blocked_at') or '')}")
                        state.planner.focus_history = _hist[-12:]
                except Exception:  # noqa: BLE001
                    pass
                if _focus.get("exhausted"):
                    logger.warning("focus_chain_exhausted", round=state.execution_round,
                                   chain_id=_focus.get("chain_id"),
                                   blocked_at=str(_focus.get("blocked_at") or "")[:60],
                                   rounds_spent=_focus.get("rounds_spent"),
                                   stuck_rounds=_focus.get("stuck_rounds"))
                logger.info("planner_focus", round=state.execution_round, **_focus_brief(_focus))
        except Exception as _e_focus:  # noqa: BLE001
            state.planner.focus = {}
            logger.warning("planner_focus_failed", error=str(_e_focus)[:120])

        # 知识绑定：把 known_chain 抽到的链对齐到测绘路由，渲染成可执行动作
        _binding_text = ""
        try:
            from .. import knowledge_binding as _kb
            _binding_text = _kb.binding_view(state.planner)
            if _binding_text:
                logger.info("planner_knowledge_binding",
                            bound=len(_kb.bound_chains(state.planner)),
                            chars=len(_binding_text))
        except Exception as _e_kb:  # noqa: BLE001
            logger.warning("planner_knowledge_binding_failed", error=str(_e_kb)[:120])
        try:
            from .. import caido_facts as _cf
            _facts_text = _cf.render_hint(_cf.for_session(), limit=12)
            if _facts_text:
                logger.info("planner_facts_hint", chars=len(_facts_text),
                            total=_cf.for_session().stats().get("total"))
        except Exception as _e_cf:  # noqa: BLE001
            _facts_text = ""
            logger.warning("planner_facts_hint_failed", error=str(_e_cf)[:120])
        _skill_hits: List[Dict[str, Any]] = []
        _skills_text = ""
        try:
            from .. import skill_lib as _sl
            from .. import caido_facts as _cf_sk
            _sk_store = _cf_sk.for_session()
            _skill_hits = _sl.match(state.planner, _sk_store, limit=3)
            _skills_text = _sl.render_hint(state.planner, _sk_store, limit=3)
            if _skills_text:
                logger.info("planner_skills_hint", chars=len(_skills_text),
                            hits=[h["id"] for h in _skill_hits])
        except Exception as _e_sk:  # noqa: BLE001
            _skills_text = ""
            logger.warning("planner_skills_hint_failed", error=str(_e_sk)[:120])
        # P0-1/P0-2/P0-3：假设账本 + 滚动状态卡 + 观测层（确定性生成，不调 LLM）
        _hyp_text = ""
        _brief_text = ""
        _obs_text = ""
        try:
            from .. import hypothesis as _hyp_mod
            from .. import state_brief as _sb_mod
            from .. import observation as _obs_mod
            _led0 = list(getattr(state.planner, "hypotheses", None) or [])
            _hyp_text = _hyp_mod.render(_led0)
            _refl = getattr(state.planner, "latest_reflection", None) or {}
            _brief_text = _sb_mod.build(
                round_no=int(state.execution_round or 0),
                max_rounds=int(getattr(state, "max_rounds", 0) or 0),
                target=str(getattr(state, "target", "") or ""),
                artifact=str((getattr(state.planner, "goal_artifact", None) or {}).get("token") or ""),
                reportable=list(getattr(state.planner, "findings", None) or []),
                hypotheses=_led0,
                blockers=list(getattr(state.planner, "question_blockers", None) or []),
                next_steps=list(_refl.get("suggested_next_steps") or []),
                tool_calls=len(getattr(state, "current_results", None) or []),
            )
            _obs_text = _obs_mod.render(list(getattr(state.planner, "observations", None) or []))
        except Exception as _eh0:  # noqa: BLE001
            logger.warning("planner_p0_hint_failed", error=str(_eh0)[:120])
        if _brief_text and len(surface_facts_hint or "") > 1400:
            try:
                surface_facts_hint = surface_facts.render_prompt(state.planner.surface, max_chars=1200)
                logger.info("planner_surface_compacted", chars=len(surface_facts_hint))
            except Exception as _esc:  # noqa: BLE001
                logger.warning("planner_surface_compact_failed", error=str(_esc)[:120])
        # 评测模式：场景目录/场景手册属于题型提示，默认关闭（AGENT_SCENARIO_HINTS=1 才开）
        try:
            from .. import seed_policy as _seedp
            if not _seedp.scenarios_enabled():
                scenario_hint = ""
                scenario_recog_hint = ""
                scenario_payload_hint = ""
            logger.info("seed_hints", scenarios=_seedp.describe()["scenarios"],
                        known_chains=_seedp.describe()["known_chains"])
        except Exception:  # noqa: BLE001
            pass
        _retr_hint = _retrieval_directive(state)
        # 树在另一个函数里构建/读取；这里按 state 重新加载，避免 locals() 取不到。
        _tree_p = None
        try:
            from .. import tree as _tree_mod2
            _sid_p = str((state.get("session_id") if isinstance(state, dict)
                          else getattr(state, "session_id", "")) or "")
            _tree_p = _tree_mod2.load(_sid_p) if _sid_p else None
            if not _tree_p:
                _tree_p = _tree_mod2.load("default")
        except Exception:  # noqa: BLE001
            _tree_p = None
        _cov_hint = _coverage_gap_text(_tree_p)
        try:
            _chain_hint = _tree_mod2.render_chain_hint(_tree_p)
        except Exception:  # noqa: BLE001
            _chain_hint = ""
        try:
            _pl_p = state.get("planner") if isinstance(state, dict) else getattr(state, "planner", None)
            _deser_view = _deser_chain_view(_pl_p, _tree_p) if _pl_p is not None else ""
        except Exception:  # noqa: BLE001
            _deser_view = ""
        hint_block, _hint_stats = _assemble_hint_block([
            ("retrieval_directive", _retr_hint, _HINT_TIER_T0),
            ("coverage_gap", _cov_hint, _HINT_TIER_T0),
            ("sink_chain", _chain_hint, _HINT_TIER_T0),
            ("deser_chain_view", _deser_view, _HINT_TIER_T0),
            ("state_brief", _brief_text, _HINT_TIER_T0),
            ("hypotheses", _hyp_text, _HINT_TIER_T0),
            ("observations", _obs_text, _HINT_TIER_T1),
            ("focus", focus_view_text, _HINT_TIER_T0),
            ("knowledge_binding", _binding_text, _HINT_TIER_T1 if _brief_text else _HINT_TIER_T0),
            ("facts", _facts_text, _HINT_TIER_T2 if _brief_text else _HINT_TIER_T1),
            ("skills", _skills_text, _HINT_TIER_T1),
            ("dup_tasks", _dup_brief, _HINT_TIER_T0),
            ("scope", scope_view, _HINT_TIER_T0),
            ("pending_verify", pending_verify_hint, _HINT_TIER_T0),
            ("evidence_gap", evidence_gap_hint, _HINT_TIER_T0),
            ("route_grammar", route_hint, _HINT_TIER_T0),
            ("source_audit", source_audit_hint, _HINT_TIER_T0),
            ("tried_payloads", tried_payloads_hint, _HINT_TIER_T5),
            ("same_output", same_output_hint, _HINT_TIER_T1 if _brief_text else _HINT_TIER_T0),
            ("kb_payloads", kb_hint, _HINT_TIER_T5),
            ("skill_payloads", skill_hint, _HINT_TIER_T4),
            ("ctf_payloads", ctf_hint, _HINT_TIER_T5),
            ("domain", domain_hint, _HINT_TIER_T5),
            ("scenario_catalog", scenario_hint, _HINT_TIER_T5),
            ("scenario_payload", scenario_payload_hint, _HINT_TIER_T2),
            ("surface_skeleton", surface_hint, _HINT_TIER_T5 if _brief_text else _HINT_TIER_T2),
            ("bootstrap", bootstrap_hint, _HINT_TIER_T3),
            ("cwe_patterns", pattern_hint, _HINT_TIER_T5),
            ("chain_notes", chain_hint, _HINT_TIER_T2 if _brief_text else _HINT_TIER_T1),
            # 侦察种子原文是"归一后事实"的超集、体积却是它的 6 倍（实测
            # 16.6k vs 2.8k），因此降为 T2；事实由 surface_facts 段常驻 T0。
            ("scan_seeds", scan_hint, _HINT_TIER_T2),
            ("threat_model", threat_hint, _HINT_TIER_T1 if _brief_text else _HINT_TIER_T0),
            ("asset_panel", asset_hint, _HINT_TIER_T2 if _brief_text else _HINT_TIER_T1),
            ("next_hops", next_hops_hint, _HINT_TIER_T2),
            ("steering", steering_hint, _HINT_TIER_T0),
            ("blockers", blockers_view, _HINT_TIER_T0),
            ("credentials", credentials_view, _HINT_TIER_T0),
            ("capability_gaps", getattr(getattr(state, "planner", None), "capability_hint", "") or "", _HINT_TIER_T1),
            ("consent", consent_view, _HINT_TIER_T0),
            # 归一后的攻击面事实：路由/表单/参数/软404 基线，Planner 的地基，
            # 2026-11-27 因种子段吃满预算被丢 19/19 轮，Planner 只能盲打。
            ("surface_facts", surface_facts_hint, _HINT_TIER_T1 if _brief_text else _HINT_TIER_T0),
            ("scenario_recognition", scenario_recog_hint, _HINT_TIER_T3),
            ("framework_view", framework_view, _HINT_TIER_T1),
            ("js_intel", js_view, _HINT_TIER_T1),
            ("caido_routes", caido_view, _HINT_TIER_T1),
            ("scenarios_view", scenarios_view_hint, _HINT_TIER_T1),
            ("chain_view", chain_view_hint, _HINT_TIER_T0),
            ("questions_view", questions_view_hint, _HINT_TIER_T0),
            ("baseline_matrix", baseline_hint, _HINT_TIER_T0),
            ("param_hunt", param_hunt_hint, _HINT_TIER_T0),
            ("pivot", pivot_instruction, _HINT_TIER_T0),
        ], budget=(min(_planner_hint_budget(), 10500) if _brief_text else None),
           guarantee_tier=_HINT_TIER_T1)
        logger.info("planner_hint_sizes", **_hint_stats["sizes"])
        logger.info(
            "planner_hints_budget",
            budget=_hint_stats["budget"], before=_hint_stats["before"],
            after=_hint_stats["after"], dropped=_hint_stats["dropped"],
            trimmed=_hint_stats["trimmed"], expanded=_hint_stats["expanded"],
        )


        _dyn_skill_hint = _dynamic_skill_force_hint(state)
        prompt = f"""\n{_JSON_TEMPLATE}\n\n━━━ 目标 ━━━\n当前目标: {_real_goal(state.current_goal)}\n{brief_hint}{inventory_hint}{session_ctx}\n执行轮次: {state.execution_round + 1} / 共 {_plan_total} 轮\n本次规划模式: {_plan_mode}\n{exploration_guidance}\n{_dyn_skill_hint}\n━━━ 测试文档（计划驱动主线）━━━\n当前文档: {_test_plan_str}\n文档进度: {_plan_progress}\n总轮数基线: {_plan_total}（已执行 {state.execution_round} 轮，剩余 {_plan_total - state.execution_round} 轮）\n上轮轮数建议: {_rounds_suggestion_str}\n{_mode_req}\n\n━━━ 状态 ━━━\n历史摘要: {summary}\n已确认漏洞: {confirmed_summary}\n当前方向: {state.planner.current_vuln_focus or "从A01开始"}\n已完成: {state.planner.completed_directions}\n已停滞: {state.planner.stalled_directions}\n被拒策略: {json.dumps(_rejected_brief, ensure_ascii=False)[:100]}\n{"历史经验: " + "; ".join(state.planner.long_term_goals[:3]) if state.planner.long_term_goals else ""}\n{hint_block}\n\n━━━ 攻击面方向（域 × 子方向，逐一测试，3轮无果换方向）━━━\n{state.planner.applicable_directions or (' | '.join(_ALL_DIRECTION_NAMES))}\n{"（已按目标域筛选适用方向，优先测试列出的方向）" if state.planner.applicable_directions else ""}\n"""

        # ── 静态前缀（跨轮逐字一致 → 命中 provider 前缀缓存）──────────────
        # 角色/工具表/手册/字典/知识库/规划原则全部前置，动态内容（目标、文档、
        # 状态、hints）后置。旧实现把这段放在末尾，前缀每轮都变，缓存永不命中，
        # 每轮白付 ~4.5k 输入 token。
        prompt_static = f"""你是一名安全评估工程师，对授权目标执行安全合规性检查。全程只输出 JSON，不输出解释。\n\n━━━ 可用工具 ━━━\n{tool_desc_lines}\n\n━━━ 侦察操作手册（静态文档，按需用 execute_shell 读取）━━━\n侦察需求（端口扫描/目录爆破/指纹/空间测绘/JS分析/鉴权绕过）优先读取对应手册获取命令模板，再用 execute_shell/execute_python 执行；手册内含可直接复制的命令与参数组合，按目标特征选择：\n  端口扫描(nmap):              cat "{_RECON_PLAYBOOK_DIR}/01-port-scan.md"\n  目录/文件爆破(gobuster/ffuf): cat "{_RECON_PLAYBOOK_DIR}/02-directory-scan.md"\n  智能字典扫描:                 cat "{_RECON_PLAYBOOK_DIR}/03-smart-directory-scan.md"\n  Web 指纹识别:                 cat "{_RECON_PLAYBOOK_DIR}/04-fingerprint.md"\n  空间测绘(FOFA/Quake):         cat "{_RECON_PLAYBOOK_DIR}/05-cyberspace-search.md"\n  JS 端点/敏感信息:             cat "{_RECON_PLAYBOOK_DIR}/06-analyze-js.md"\n  鉴权绕过 Fuzz:                cat "{_RECON_PLAYBOOK_DIR}/07-fuzz-auth-bypass.md"\n  确定性漏洞指纹扫描(nuclei):   & "{_NUCLEI_BIN}" -t "{_NUCLEI_TEMPLATES}\\http\\<子集>" -u <目标URL> -duc -silent -no-color -c 25 -timeout 8\n    子集按需指定: -t "...\\http\\technologies"（指纹） / -t "...\\http\\exposures\\files"（敏感文件暴露） / -t "...\\http\\exposures\\logs"（日志泄露）\n    铁律: 引擎与模板只用上述项目内路径，禁止 -update-templates 或使用 AppData 默认目录；命中项仅作种子假设，仍须手动验证。\n    警告: 禁止 -t "...\\http\\cves" 全量扫（2000-2024 上千模板会跑爆超时）——CVE 对照必须按技术栈/年份精确定位，如 -t "...\\http\\cves\\2024\\CVE-2024-xxxx.yaml"，且预扫已含指纹，只需补针对性 CVE。\n  端口扫描引擎(nmap):           & "{_nmap_path() or 'nmap'}" -sV -Pn --top-ports 100 <目标host>\n  目录爆破引擎(ffuf):           & "{_FFUF_BIN}" -w <字典文件> -u <目标URL>/FUZZ -mc 200,301,302,403 -t 8 -timeout 10\n   ffuf 字典: -w 引用本地字典库文件（见下方"字典库"块）；库内无适配字典时先用 execute_python 写 ≤200 条常见路径小字典到临时文件再 -w 引用；禁大字典高并发\n\n━━━ 字典库（目标爆破/口令类任务的本地字典源）━━━\n路径: {_WORDLIST_DIR}{'（当前目录不可用，回退内置小字典）' if not _wordlist_dir() else ''}\n可用文件: {'；'.join(_wordlist_catalog()) if _wordlist_catalog() else '（空）'}\n用法铁律: ① 目录爆破/弱口令爆破 -w 直接引用上述目录内文件的绝对路径；② 大字典（≥2万行，如 3-5w.txt）仅限定向低频任务执行，-t ≤8 且严格超时禁止高并发全量跑；③ 登录框弱口令爆破：中文站优先 CN_username*.txt × passwd-EN-Top10000.txt（或 rockyou-top15000.txt）组合，单轮爆破量 ≤5000 条、同表单禁止无限重试（防锁定），按响应差异甄别结果；④ 任务 description 注明引用的字典文件名\n\n━━━ 漏洞知识库（SKILL.md 是主要参考/查询笔记，禁止凭印象编造 payload）━━━\n定位流程（构造任何 Payload/绕过前强制执行）:\n  1. 先查询 SKILL.md 的"场景导航索引"定位对应 reference 文件:  grep -n "<漏洞关键词>" "{graph_support._SECKNOWLEDGE_DIR}/SKILL.md"\n  2. 再用 execute_shell 按需加载该 reference 对应章节取实战 Payload/绕过/方法论:  cat "{graph_support._SECKNOWLEDGE_DIR}/references/<文件>"（大文件如 testing-methodology.md 589 行 / web-logic-auth.md 582 行先 grep 定位章节再局部读取）\n  3. 之后才允许 execute_python/execute_shell 执行测试任务，任务 description 注明引用的 文件:章节\n按漏洞类型速查（与 SKILL.md 索引一致，直接 cat 的文件名）:\n  Web注入:  SQL注入=web-sqli.md  XSS=web-xss.md  RCE=web-rce.md  XXE=web-xxe.md  反序列化=web-deser.md\n  Web文件:  文件上传=web-upload.md  路径遍历=web-traversal.md  信息泄露=web-leak.md  SSRF/配置=web-ssrf-misc.md\n  Web业务:  越权/支付/重置/逻辑=web-logic-auth.md  CORS/GraphQL/HTTP走私=web-modern-protocols.md  供应链/云/容器=web-deployment-security.md\n  AI应用:  Prompt注入=ai-app-prompt-1.md/-2.md  MCP攻击=ai-app-mcp.md  Agent/CoT=ai-app-agent-cot-1.md/-2.md\n  AI模型:  越狱=ai-model-jailbreak.md  幻觉=ai-model-hallucination.md  模型提取=ai-model-extraction.md\n  AI数据/身份/基座:  数据窃取/RAG投毒=ai-data-app-1.md/-2.md  角色逃逸/Agent伪造=ai-identity-app-1.md/-2.md  沙箱逃逸=ai-baseline-escape.md\n  方法论:  L1-L4/GAARM173/OWASP映射=testing-methodology.md  GAARM风险矩阵=gaarm-risk-matrix.md  智能体威胁矩阵=claw-agent-threat-matrix.md\n引用铁律（源自 SKILL.md 行为准则，违反即失败）:\n  ① Payload/CVE 必须能追溯到 reference 具体章节，追溯不到的一律标注 "UNABLE TO CITE"，禁止编造；\n  ② 结论必须区分"假设（需验证）"与"已确认（证据:…）"，只有带确定性证据的才可写入 confirmed_vulns/findings；\n\n━━━ 规划原则（强制执行）━━━\n1. 【分析】test_analysis 必须说明：上轮响应差异、失效原因、≥3种新角度\n2. 【覆盖】每轮5-8个任务，不同技术手法，每个description含具体测试值+预期观测点\n2b. 【多模态】每轮任务铺开≥2种模态并行推进：execute_python 主动HTTP探测 / execute_shell 确定性扫描(ffuf·nuclei) / browser 可视化验证(登录·整页渲染·XSS弹窗) / knowledge 检索。同方向用不同模态交叉验证，比单一模态单点深测更高效\n3. 【代码】execute_python/execute_shell ≤8行，示例: import httpx; r=httpx.post('URL',data={{'p':'1 OR 1=1'}},timeout=10,verify=False); print(r.status_code,r.text[:3000])\n4. 【变换】发现过滤后输出≥3种变换方案（大小写/注释/编码/等价函数/切换注入类型）\n5. 【深挖】SQL注入确认后必须提取数据（库/表/字段/flag），使用完整查询\n6. 【文档】test_plan 是全程主线: init 生成 → update 修订增补 → tasks 必须与文档用例对应，found 用例的漏洞证据以 desc 记录，最终报告以文档为准\n7. 【组合】生成任务前必须先盘点"组合利用工作台"：资产面板中已确认漏洞的产物（源码/凭据/文件读能力/注入原语）必须成为本轮其他方向任务的输入，构造多漏洞联动利用链（例: 文件包含读源码→源码泄露过滤逻辑→构造绕过→反序列化RCE），禁止各方向孤立测试、禁止丢弃已到手资产重新盲测\n7b. 【跨域】资产带来源域标签（Web/AI）：跨域产物必须作他域任务输入——Web 域拿到的凭据/接口/源码可作 AI-LLM 域 MCP 攻击、Prompt 注入的跳板；AI 域发现的工具调用/外部数据源可反哺 Web 域 SSRF/越权测试。禁止把资产锁死在来源域内\n7c. 【源码驱动】资产面板存在 source-code-analysis 资产时，反序列化/POP 链/对象注入类任务必须严格基于已解析的类名/属性/魔术方法构造 payload（description 中写出具体类名与属性链），禁止盲猜类名/属性名；若要利用的点需要类定义（PHP 反序列化/对象注入等）而资产面板尚无源码情报，本轮必须先排"获取源码"信息收集任务（php://filter 读源码/备份文件/.git 泄露/文件包含读文件等），禁止跳过信息收集直接盲试；Python pickle 反序列化靶场可用 execute_python 调用沙箱助手 deser_payload("open('flag.txt').read()") 生成 base64 载荷（禁止 import pickle / os.system，会被安全校验拦截）\n8. 【续接】未破门槛列表中的每一项，本轮 tasks 都必须包含至少一个针对它的突破尝试；引用证据原文时在 description 写"基于证据 E{id}"（证据ID见组合利用工作台）\n9. 【Shell 陷阱】execute_shell 在本机是 PowerShell：`curl` 是 Invoke-WebRequest 的别名（-o/-w/-s 全部不认，命令会静默失败但返回 success），HTTP 请求一律用 execute_python + httpx，或显式写 `curl.exe`；`ls/grep/cat` 同理优先用 PowerShell 原生命令或 python\n10. 【参数名】工具参数必须用 schema 里的名字（http_request 必须给 method 与 url，缺一个即整条失败）\n11. 【HTTP 一律走 SDK】常规探测（看响应/比差异/投 payload）优先用 `http_request` 与 `http_fuzz`：它们自带会话复用、证据编号（H1/H2）与原文落盘，比手写 httpx 更省 token 且可回读；execute_python 只用于复杂逻辑（加解密/签名/批量解析）\n12. 【参数名对照】execute_python 用 `code`、execute_shell 用 `command`、browser_execute_js 用 `code`/`script`、browser_navigate 用 `url`；写成 `command` 传给 execute_python 会被直接拒绝执行（整轮白跑）\n\n13. 【先画像再找洞】出任务前先写 target_brief：目标是什么产品/版本/框架、该版本有哪些公开链。禁止在"不知道这是什么"的情况下按 OWASP 目录轮流试参数\n14. 【链式假设】本轮只主攻一条链，写清 chain 与 prereq；prereq 缺失（需登录/需源码/需内网位置）时 status=blocked_by_prereq，且本轮 tasks 必须先做"补前提"（拿身份/取源码）；补齐前不得跳到下一个漏洞类型\n15. 【能力象限】capabilities.identity=none 时所有登录后表面都不可见，必须安排一次身份获取尝试（会员登录页/注册/安装目录/默认口令），而不是绕开整个后台象限\n16. 【首轮三件事】第 1 轮必须先做三件确定性动作，再做任何逐点探测：① http_surface 拿入口/表单真实参数/模块/软404基线（不要凭习惯猜路径与参数名，猜出来的 200 多半是软404）② target_brief 有 product+version 时调用 known_chain 取该产品的链与前提（prereq 就是下一轮任务）③ 已有候选参数时先用 filter_profile 摸清哪些语法被拦、哪些放行，再决定用哪一族；这三件事做完才允许进入参数级 fuzz
17. 【路由语法】只能对 http_surface 返回的 verified_entries（或明显不同于 soft_404 基线的 URL）做参数探测；同一路径与软 404 返回同长，说明该语法族不调度，禁止继续对它 fuzz/提交，改用 ?m=<模块>&f=<动作> 并先确认拿到真实页面（如登录页 200/9850）再提交凭据或注入。
18. 【会话态】任何需要登录态的流程（后台/会员中心/API），同一流程的所有 http_request 必须传同一个 session 名（如 session="auth"），工具按 session 自动复用 Cookie；登录 POST 返回 301/302 时以 Set-Cookie 与 Location 判断成败（不要用响应长度判断），随后用同一 session 请求登录后才可见的页面来验证会话；换 session 名等于换一个空 Cookie 罐，已登录状态会丢失。
19. 【动作枚举】任何返回 200 的后台/会员页面，必须把页面里全部 m=<模块>&f=<动作> 动作与表单字段列出来（用 http_surface 带 session 再测绘一次最省事）；对"没有已知参数、名字像 file/download/read/theme/template/export/backup"的动作，标记 param_unknown，本轮或下一轮必须排参数矩阵（参数名 file/path/theme/template/name/src/url/page，编码 plain/safe64/base64，payload /flag、../../../../flag、/etc/passwd）——不许只记录"页面可访问"就翻篇。
20. 【卡点对话】当链节点 missing 且本轮无法自行验证（缺白名单/OOB/验证码/授权破坏性操作）时，必须输出 ask_user，且每个问题带 reason（引用证据说明为什么卡住）与 next_step（拿到回答后立即执行的动作）；不许只写"疑似/待确认"就结束。Reflector 判 no_finding 前必须检查是否还有可问的卡点。账号/口令/Cookie 不在可问范围：cred_spray 由服务端确定性调度（product→large 逐级、单会话最多 900 次），命中即自动建会话并抓后台首页；已有凭据或本轮已排爆破时再问凭据类问题会被服务端直接丢弃（命中后不问），问了也不会有回答。"""

        # 静态前缀在前、动态内容在后：前缀跨轮不变，provider 侧可命中缓存。
        prompt = prompt_static + prompt

        try:
            content = await graph_support._llm_invoke_with_retry(self.llm, prompt, max_tokens=12000)
            plan = _extract_json(content)
            if plan and plan.get("tasks"):
                state.current_tasks = [t for t in (plan.get("tasks") or []) if isinstance(t, dict)]
                # 标记任务来源：LLM 自主规划 vs 引擎确定性注入。编排模式据此
                # 只拦 root 的自主发包，系统注入（测绘/弱口令/参数猎取/链推进）照常执行。
                for _t in state.current_tasks:
                    _t["_origin"] = "llm"
                state.current_tasks = _force_confirm_tasks(state, state.current_tasks)
                state.current_tasks = _sink_tasks(state, state.current_tasks)
                state.current_tasks = _force_unauth_tasks(state, state.current_tasks)
                # root 下发：plan JSON 里可点名 delegate=["deser", ...]，
                # 这些代理在 executor 的独立回合里先跑自己的计划（不排 root 队列）。
                try:
                    _dl = plan.get("delegate") or []
                    _names = [str((x or {}).get("agent") if isinstance(x, dict) else (x or ""))
                              for x in (_dl if isinstance(_dl, list) else [_dl])]
                    _names = [n.strip() for n in _names if str(n).strip()]
                    if _names:
                        state.planner.delegations = _names[:6]
                        logger.info("subagent_delegations", agents=state.planner.delegations)
                except Exception as _dl_err:  # noqa: BLE001
                    logger.warning("subagent_delegations_failed", error=str(_dl_err)[:120])
                # P1 影子模式：子代理计划与旧任务对账，只记录不改执行
                try:
                    from ..subagents import shadow as _shadow
                    _shadow.record_shadow(self, state)
                except Exception as _shadow_err:  # noqa: BLE001
                    logger.warning("shadow_record_failed", error=str(_shadow_err)[:160])
                # P2 接管（只增不改，≤3 条/轮）：Auth 建会话、Source 读 sink 上下文
                try:
                    from ..subagents import takeover as _takeover
                    _takeover.merge_tasks(state)
                    # P6：把上一轮代理执行时给出的后续任务并入本轮（每条最多补 2 个）
                    _takeover.merge_agent_next(state, limit=2)
                except Exception as _tk_err:  # noqa: BLE001
                    logger.warning("subagent_takeover_failed", error=str(_tk_err)[:160])
                try:
                    from .. import hypothesis as _hyp_mod
                    _miss = _hyp_mod.validate_tasks(
                        state.current_tasks,
                        list(getattr(state.planner, "hypotheses", None) or []))
                    if _miss:
                        logger.warning("hypothesis_gate_missing",
                                       round=state.execution_round, tasks=_miss[:6])
                except Exception as _eh1:  # noqa: BLE001
                    logger.warning("hypothesis_gate_failed", error=str(_eh1)[:120])

                # ── 首轮确定性动作（不依赖模型自觉）────────────
                if state.execution_round == 0:
                    _m_url = re.search(r"https?://[^\s'\"<>)\]]+", str(state.current_goal or ""))
                    _target = _m_url.group(0).rstrip(".,;)") if _m_url else ""
                    if _target:
                        _names = {str(t.get("tool") or "") for t in state.current_tasks}
                        _inject = []
                        if "http_surface" not in _names:
                            _inject.append({
                                "tool": "http_surface",
                                "arguments": {"url": _target, "depth": 1},
                                "description": "首轮确定性测绘：入口/表单真实参数/模块/软404基线（先生成事实，再规划）",
                            })
                        if _inject:
                            state.current_tasks = _inject + list(state.current_tasks)
                            logger.info("round0_recon_injected", tools=[t["tool"] for t in _inject], target=_target)

                        # ── 硬 gate：无测绘事实不规划 ──────────────────────
                        # 首轮没有任何 surface/清单/种子事实时，除侦察类工具外
                        # 一律不排任务：模型在信息为零时"想"出来的路径，多半是
                        # 通用字典堆砌（2026-11-27 实测 258 条 ffuf 噪声）。
                        try:
                            if not graph_support._has_surface_facts(state.planner):
                                _kept, _dropped = graph_support._force_recon_tasks(
                                    state.current_tasks, _target)
                                state.current_tasks = _kept
                                logger.warning("planner_forced_recon",
                                               reason="no_surface_facts",
                                               dropped=_dropped,
                                               tools=[t.get("tool") for t in _kept])
                        except Exception as _ef:  # noqa: BLE001
                            logger.debug("planner_forced_recon_failed", error=str(_ef)[:120])

                # ── 登录面 → 弱口令/字典爆破（服务端确定性注入，整个会话只做一次）──
                # 只要 surface 里识别出登录表单/登录语义入口，就不等模型自觉：
                # 直接排一次 cred_spray（产品默认口令 + 小字典 50 组，命中/锁定即停）。
                # 2026-11-27 实测：没有这条，模型只会手写 3 组口令试一遍就放弃。
                try:
                    _ct = self._cred_target(state)
                    _have_creds = bool([c for c in (getattr(state.planner, "credentials", None) or [])
                                        if isinstance(c, dict) and c.get("user")])
                    if _ct and not _have_creds and not getattr(self, "_cred_probe_injected", False) \
                            and not getattr(state.planner, "cred_budget_hit", False):
                        self._cred_probe_injected = True
                        _b0 = state.planner.target_brief if isinstance(state.planner.target_brief, dict) else {}
                        _p0 = str(((_b0.get("profile") or {}) if isinstance(_b0.get("profile"), dict) else {}).get("product") or "")
                        # 档位放开：四档全可用，单目标默认上限 900 次（2026-11-29 用户要求删掉授权闸门）
                        try:
                            from .. import scope as _scope
                            _modes = _scope.cred_modes()
                            _budget = _scope.max_attempts(900)
                        except Exception:  # noqa: BLE001
                            _modes, _budget = ["product", "small", "medium", "large"], 900
                        _mode = "large" if "large" in _modes else ("medium" if "medium" in _modes else "small")
                        _cap = min(_budget, 2000) if _mode in ("medium", "large") else 50
                        state.current_tasks = [{
                            "tool": "cred_spray",
                            "arguments": {"url": _ct, "mode": _mode, "product": _p0,
                                          "max_attempts": _cap, "session": "auth"},
                            "description": f"登录面已识别：跑弱口令/字典爆破（产品默认口令+{_mode} 字典，"
                                           f"最多 {_cap} 次），命中则用该 session 进后台；遇锁定/验证码停下记证据",
                        }] + list(state.current_tasks)
                        logger.info("cred_probe_injected", target=_ct[:100], product=_p0[:30],
                                    mode=_mode, max_attempts=_cap)
                except Exception as _ecp:  # noqa: BLE001
                    logger.warning("cred_probe_inject_failed", error=str(_ecp)[:120])

                # ── 事实驱动的下一步（服务端确定性推进）────────────────
                # 2026-12-03：事实层已经知道"后台可访问 + 某入口有 theme 这类参数"，
                # 但模型仍会一轮轮盲试明文（facts8/facts9 实测）。这里把事实直接变成
                # 一条确证任务——P2 起优先用 confirm_file_read：它返回三态结论+证据，
                # 且 confirmed 会由执行器直接写进 confirmed_vulns，不再依赖模型自觉。
                try:
                    from .. import caido_facts as _cfx
                    _fx = _cfx.for_session()
                    _auths = _fx.all(_cfx.T_AUTH_STATE)
                    _params = [f for f in _fx.all(_cfx.T_PARAM)
                               if any(p.lower() in _cfx._INTERESTING_PARAMS
                                      for p in (f.value.get("params") or []))]
                    _seen = getattr(self, "_fact_task_keys", None)
                    if _seen is None:
                        _seen = self._fact_task_keys = set()
                    _injected = False
                    # 会话选择：优先用"弱口令命中时建立的那个 session"（它带 Cookie），
                    # 其次才是 planner.auth_session（可能是用户给的 Cookie 会话，未必生效）。
                    _cred_sess = ""
                    for _c in (getattr(state.planner, "credentials", None) or []):
                        if isinstance(_c, dict) and str(_c.get("session") or ""):
                            _cred_sess = str(_c.get("session"))
                    _sess = _cred_sess or str(getattr(state.planner, "auth_session", "") or "auth")
                    # ① 参数像文件路径 → 直接确证"能不能读到目标文件"
                    # 一轮最多注入 2 条：同一入口常有多个可疑参数（如 file / theme），
                    # 只注入第一条时，第一条被 refuted 就等于这一轮白跑（2026-12-03 p2b 实测）。
                    _inject_n = 0
                    if _params:
                        _cand: List[Dict[str, Any]] = []
                        for _pf in _params[:4]:
                            if len(_cand) >= 2:
                                break
                            _url = str((_pf.evidence or {}).get("url") or "")
                            if not _url:
                                continue
                            _pn = [p for p in (_pf.value.get("params") or [])
                                   if p.lower() in _cfx._INTERESTING_PARAMS][0]
                            _key = f"confirm_file_read#{_url}#{_pn}"
                            if _key in _seen:
                                continue
                            _seen.add(_key)
                            _vals = [p for p in (_pf.value.get("values") or {}).values() if p]
                            _seed = str(_vals[0] if _vals else "/flag")
                            _cand.append({
                                "tool": "confirm_file_read",
                                "arguments": {"url": _url, "param": _pn, "value": _seed,
                                              "method": "GET", "session": _sess},
                                "description": f"【事实驱动·确证】参数 {_pn} 看起来是文件路径："
                                               f"用 confirm_file_read 一次跑完编码变体并给出结论",
                            })
                            logger.info("fact_task_injected", tool="confirm_file_read",
                                        url=_url[:110], param=_pn, session=_sess, seed=_seed[:40])
                        if _cand:
                            state.current_tasks = _cand + list(state.current_tasks)
                            _injected = True
                            _inject_n = len(_cand)
                    # ② 事实里出现数据库报错 → 对那个参数做注入确证
                    if not _injected:
                        _errs = [f for f in _fx.all(_cfx.T_ERROR)
                                 if "sql" in json.dumps(f.value, ensure_ascii=False).lower()]
                        for _ef in _errs[:2]:
                            _url = str((_ef.evidence or {}).get("url") or "")
                            _pn = str((_ef.evidence or {}).get("param") or "")
                            if not _url or not _pn:
                                continue
                            _key = f"confirm_sqli#{_url}#{_pn}"
                            if _key in _seen:
                                continue
                            _seen.add(_key)
                            state.current_tasks = [{
                                "tool": "confirm_sqli",
                                "arguments": {"url": _url, "param": _pn,
                                              "method": "GET", "session": _sess},
                                "description": f"【事实驱动·确证】{_pn} 上出现过数据库报错："
                                               f"用 confirm_sqli 做真假条件对比并给出结论",
                            }] + list(state.current_tasks)
                            logger.info("fact_task_injected", tool="confirm_sqli",
                                        url=_url[:110], param=_pn)
                            _injected = True
                            break
                except Exception as _eft:  # noqa: BLE001
                    logger.warning("fact_task_inject_failed", error=str(_eft)[:120])

                # ── 技能库：模型说"用某个技能"→ 服务端就地展开成步骤 ──────
                # 模型的力气应花在"判断用哪个技能"上，而不是每一次都重新拼工具参数。
                try:
                    from .. import skill_lib as _sl_x
                    _ctx_sk = self._skill_ctx(state)
                    _expanded_sk: List[Dict[str, Any]] = []
                    _sk_changed = False
                    for _tk in state.current_tasks:
                        _sid = ""
                        if isinstance(_tk, dict):
                            _tool_n = str(_tk.get("tool") or "")
                            _args_n = _tk.get("arguments") if isinstance(_tk.get("arguments"), dict) else {}
                            if _tool_n in ("skill", "skill_apply"):
                                _sid = str(_args_n.get("id") or "")
                            elif _tool_n == "skill_get" and _args_n.get("apply"):
                                _sid = str(_args_n.get("id") or "")
                        if not _sid:
                            _expanded_sk.append(_tk)
                            continue
                        _steps = _sl_x.expand(_sid, _ctx_sk)
                        if not _steps:
                            logger.info("skill_expand_empty", skill=_sid)
                            _expanded_sk.append(_tk)
                            continue
                        _expanded_sk.extend(_steps)
                        _sk_changed = True
                        logger.info("skill_expanded", skill=_sid, steps=len(_steps))
                    if _sk_changed:
                        state.current_tasks = _expanded_sk
                except Exception as _esx:  # noqa: BLE001
                    logger.warning("skill_expand_failed", error=str(_esx)[:120])

                # ── 技能驱动：缺口明确时由服务端直接落到该技能的第一步 ──────
                # 2026-12-03：事实层知道"有凭据但会话没确认"，模型却继续盲试动作；
                # 把 confirm-session 的第一步直接排进任务，让"确认会话"变成流程。
                try:
                    from .. import skill_lib as _sl_y
                    from .. import caido_facts as _cf_y
                    _rnd_y = int(getattr(state, "execution_round", 0) or 0)
                    _gaps_y = _sl_y.gap_codes(state.planner, _cf_y.for_session(), round_no=_rnd_y)
                    _auto_map = {"session_unverified": "confirm-session",
                                 "soft404_noise": "soft404-baseline",
                                 "param_unknown": "param-encoding-matrix"}
                    _done_y = getattr(self, "_skill_autoinjected", None)
                    if _done_y is None:
                        _done_y = self._skill_autoinjected = set()
                    _ctx_y = self._skill_ctx(state)
                    for _g in _gaps_y:
                        _sid = _auto_map.get(_g)
                        if not _sid or _sid in _done_y:
                            continue
                        _steps = _sl_y.expand(_sid, _ctx_y)
                        if not _steps:
                            continue
                        _done_y.add(_sid)
                        state.current_tasks = _steps + list(state.current_tasks)
                        logger.info("skill_autoinjected", gap=_g, skill=_sid, steps=len(_steps))
                        break
                except Exception as _eay:  # noqa: BLE001
                    logger.warning("skill_autoinject_failed", error=str(_eay)[:120])

                # ── 作战简报落库（画像/能力/主攻链）──────────────
                _brief_new = plan.get("target_brief")
                if isinstance(_brief_new, dict) and _brief_new:
                    state.planner.target_brief = _brief_new
                    _hy = _brief_new.get("hypothesis") or {}
                    _pf = _brief_new.get("profile") or {}
                    logger.info(
                        "target_brief_updated",
                        product=str(_pf.get("product", ""))[:40],
                        version=str(_pf.get("version", ""))[:20],
                        status=str(_hy.get("status", ""))[:24],
                        chain=str(_hy.get("chain", ""))[:60],
                    )

                # ── 前提缺口 → 身份获取动作（代码兜底，不等模型自觉）──
                try:
                    _hy0 = state.planner.target_brief.get("hypothesis") if isinstance(state.planner.target_brief, dict) else None
                    _st0 = str((_hy0 or {}).get("status") or "")
                    _pr0 = str((_hy0 or {}).get("prereq") or "").lower()
                    _chain0 = str((_hy0 or {}).get("chain") or "").lower()
                    _ident_keys = ("admin", "login", "password", "credential", "cookie", "session", "getshell", "upload", "\u540e\u53f0", "\u5f31\u53e3\u4ee4", "\u767b\u5f55", "\u53e3\u4ee4", "\u51ed\u636e")
                    _need_ident = any(k in (_pr0 + " " + _chain0) for k in _ident_keys)
                    if _st0 == "blocked_by_prereq" and _need_ident:
                        _descs0 = " ".join(str(t.get("description") or "") for t in state.current_tasks).lower()
                        _mu = re.search(r"https?://[^\s'\"<>)\]]+", str(state.current_goal or ""))
                        _tg = _mu.group(0).rstrip(".,;)") if _mu else ""
                        _tried = any(k in _descs0 for k in ("login_try", "admin/admin", "\u9ed8\u8ba4\u53e3\u4ee4", "\u5f31\u53e3\u4ee4", "\u8bd5\u767b\u5f55"))
                        if _tg and not _tried:
                            _b1 = state.planner.target_brief if isinstance(state.planner.target_brief, dict) else {}
                            _p1 = str(((_b1.get("profile") or {}) if isinstance(_b1.get("profile"), dict) else {}).get("product") or "")
                            state.current_tasks = [_build_identity_task(_tg, _pr0 or "admin", _p1)] + list(state.current_tasks)
                            logger.info("prereq_identity_task_injected", prereq=(_pr0 or "admin")[:60], target=_tg)
                except Exception as _e0:  # noqa: BLE001
                    logger.warning("prereq_identity_task_failed", error=str(_e0)[:120])

                # ── 敏感动作确认闸门（弱口令/爆破、webshell、批量 fuzz）──────
                # 用户要求：这类动作在执行前必须告知并问"是否允许"，不能静默爆破。
                # 未获批 → 把任务摘出本轮 + 生成确认提问 + 本轮就地收尾（blocked_by_user），
                # 用户回答后自动续跑（批准记录由 chat_server 按 session 带到新任务）。
                try:
                    _allowed_tasks, _need_consent = _consent.filter_tasks(
                        state, state.current_tasks)
                    state.current_tasks = list(_allowed_tasks)
                    _consent_qids = []
                    for _klass, _items in _need_consent.items():
                        if _klass == "brute":
                            # 被拦下的爆破要能"批准后再注入"，否则整个会话只注入一次
                            self._cred_probe_injected = False
                        _cqid = _consent.ensure_question(state, _klass, _items)
                        if _cqid:
                            _consent_qids.append(_cqid)
                    if _consent_qids:
                        # 让本轮结束（reflector 会因"有待答问题"报 blocked_by_user），
                        # 避免出现"一边问一边把剩下的轮次烧完"。
                        state.should_continue = False
                        logger.warning("consent_required",
                                       round=state.execution_round + 1,
                                       classes=list(_need_consent.keys()),
                                       qids=_consent_qids,
                                       kept=len(state.current_tasks))
                    elif _need_consent:
                        logger.info("consent_waiting_existing_question",
                                    classes=list(_need_consent.keys()))
                except Exception as _econ:  # noqa: BLE001
                    logger.warning("consent_gate_failed", error=str(_econ)[:160])

                # ── 链自动推进（P0，Layer 2a）：executor 生成的确定性任务 ──
                # 事故：拿到 admin 会话后没人去试 downloadtheme，整轮耗在别处。
                # 这里把 next_tasks 产出的任务强插到本轮最前（去重），只执行一次。
                try:
                    _det = [t for t in (getattr(state.planner, "deterministic_tasks", None) or [])
                            if isinstance(t, dict) and t.get("tool")]
                    if _det:
                        _seen = {
                            (str(t.get("tool") or ""),
                             json.dumps(t.get("arguments") or {}, sort_keys=True, ensure_ascii=False))
                            for t in state.current_tasks if isinstance(t, dict)
                        }
                        _add = []
                        for t in _det:
                            _k = (str(t.get("tool") or ""),
                                  json.dumps(t.get("arguments") or {}, sort_keys=True, ensure_ascii=False))
                            if _k not in _seen:
                                _add.append(t)
                                _seen.add(_k)
                        if _add:
                            state.current_tasks = _add + list(state.current_tasks)
                            logger.info("chain_auto_advance_injected",
                                        tools=[str(t.get("tool")) for t in _add],
                                        round=state.execution_round + 1)
                        state.planner.deterministic_tasks = []
                except Exception as _edet:  # noqa: BLE001
                    logger.warning("deterministic_tasks_inject_failed", error=str(_edet)[:160])


                # ── 场景标签落地（LLM 主产出，服务端校验；附录 C.3）──────
                try:
                    if isinstance(plan.get("scenarios"), list):
                        _sstats = _apply_llm_scenarios(state, plan.get("scenarios"))
                        logger.info(
                            "scenarios_applied",
                            round=state.execution_round + 1,
                            total=len(state.planner.scenarios or []),
                            llm=_sstats.get("llm", 0),
                            fallback=_sstats.get("fallback", 0),
                            downgraded=_sstats.get("downgraded", 0),
                        )
                except Exception as _es:  # noqa: BLE001
                    logger.warning("scenarios_apply_failed", error=str(_es)[:160])

                # ── 利用链落地（LLM chain_updates → known_chains 补骨架 → fallback）──
                try:
                    _brief_now = state.planner.target_brief if isinstance(
                        state.planner.target_brief, dict) else {}
                    _prof = _brief_now.get("profile") or {}
                    _prod = str(_prof.get("product") or "")
                    _ver = str(_prof.get("version") or "")
                    _crep = chain_lib.apply_updates(
                        state.planner.chains or [],
                        plan.get("chain_updates"),
                        state.planner.surface or {},
                        state.planner.confirmed_vulns or [],
                        state.planner.assets or [],
                    )
                    _chains = _crep["chains"]
                    if not _chains:
                        _chains = chain_lib.fallback_chains(
                            state.planner.surface or {},
                            state.planner.confirmed_vulns or [],
                            product=_prod, max_chains=2)
                    # 凭据/会话已在手：覆盖 LLM 每轮照抄的"卡在后台会话"
                    if getattr(state.planner, "credentials", None) \
                            or str(getattr(state.planner, "auth_session", "") or ""):
                        try:
                            _adv2 = chain_lib.advance_by_session(
                                _chains,
                                session=str(getattr(state.planner, "auth_session", "") or ""),
                                evidence="凭据已确认（服务端登记）",
                            )
                            if _adv2:
                                logger.info("chain_advanced_by_session_state",
                                            chains=_adv2)
                        except Exception as _ea:  # noqa: BLE001
                            logger.warning("chain_advance_state_failed",
                                           error=str(_ea)[:120])
                    state.planner.chains = _chains
                    logger.info(
                        "chains_applied",
                        round=state.execution_round + 1,
                        total=len(_chains),
                        accepted=int(_crep.get("accepted") or 0),
                        rejected=int(_crep.get("rejected") or 0),
                        downgraded=int(_crep.get("downgraded") or 0),
                        deferred=int(_crep.get("deferred") or 0),
                        product=_prod[:30],
                    )
                except Exception as _ec:  # noqa: BLE001
                    logger.warning("chains_apply_failed", error=str(_ec)[:160])

                # ── 链前置：缺"源码"时，先把 scan_seeds 里的归档 URL 取回来 ──
                try:
                    _tasks_src = plan.get("tasks")
                    if isinstance(_tasks_src, list) and not getattr(state.planner, "source_audit", None):
                        for _c in (state.planner.chains or []):
                            if str(_c.get("status")) != "active":
                                continue
                            _miss_txt = " ".join(str(x) for x in (_c.get("missing") or []))
                            if "源码" not in _miss_txt:
                                continue
                            _cand = ""
                            for _u in (state.planner.scan_seeds or []):
                                if re.search(r"\.(zip|tar\.gz|tgz|rar|7z)(\?|$)", str(_u), re.I):
                                    _cand = str(_u)
                                    break
                            if not _cand:
                                break
                            if not any(str((t or {}).get("arguments", {}).get("url")) == _cand
                                       for t in _tasks_src if isinstance(t, dict)):
                                _tasks_src.append({
                                    "tool": "http_request",
                                    "arguments": {"method": "GET", "url": _cand},
                                    "description": f"链前置·源码获取：{_cand[:120]}",
                                    "purpose": "链缺少源码，先取回并审计",
                                })
                                logger.info("source_prereq_task_added", url=_cand[:120])
                            break
                except Exception as _esp:  # noqa: BLE001
                    logger.warning("source_prereq_failed", error=str(_esp)[:120])

                # ── 卡点提问落地（ask_user → planner.user_questions）──────
                try:
                    _qstats = _apply_llm_questions(state, plan.get("ask_user"))
                    if _qstats.get("added"):
                        logger.info("questions_applied",
                                    round=state.execution_round + 1,
                                    added=_qstats.get("added", 0),
                                    pending=_qstats.get("pending", 0),
                                    dup=_qstats.get("dup", 0),
                                    capped=_qstats.get("capped", 0))
                except Exception as _eq:  # noqa: BLE001
                    logger.warning("questions_apply_failed", error=str(_eq)[:160])

                # LLM 没提问但链已标 blocked_at → 服务端兜底问（一问只补事实缺口）
                try:
                    _qfb = _fallback_questions(state)
                    if _qfb:
                        logger.info("questions_fallback", round=state.execution_round + 1,
                                    added=_qfb,
                                    pending=len(_pending_questions(state.planner)))
                except Exception as _eq2:  # noqa: BLE001
                    logger.warning("questions_fallback_failed", error=str(_eq2)[:160])

                # ── 服务端推导卡点（不依赖模型自述 blocked_at）──────────────
                # 第 2 轮起：焦点节点本身需要身份（credential/session/prereq/admin）
                # 或精确参数（file_read/upload/db…）而现场没有对应证据时，由服务端
                # 按同一套模板提问；已有凭据/已有待答问题/已挂 2 个 blocker 时不问。
                try:
                    _qd = _blockers.ensure_questions(state)
                    if _qd:
                        logger.info("blockers_derived", added=_qd,
                                    pending=len(_pending_questions(state.planner)))
                except Exception as _eq3:  # noqa: BLE001
                    logger.warning("blockers_derive_failed", error=str(_eq3)[:160])

                # ── skill 命中度量（P1）：注入的块有没有真被写进任务 ──────
                # 只统计本轮新注入的块（_last_skill_blocks 在拼 hint 时写入）；
                # 签名 = 块内首个可执行行，模型照抄 payload 时才计命中。
                _blocks_now = list(getattr(self, "_last_skill_blocks", []) or [])
                if _blocks_now:
                    _tasks_text = json.dumps(state.current_tasks, ensure_ascii=False)
                    _stats, _hit = _accumulate_skill_usage(
                        state.planner.skill_stats, _blocks_now, _tasks_text,
                    )
                    state.planner.skill_stats = _stats
                    # 块条目是 dict（{"id","sig","keys"}），不能按二元组解包——
                    # 旧写法 `for bid, _ in blocks` 会抛 ValueError 把整个 planner 打挂。
                    _ids = [b.get("id") if isinstance(b, dict) else str(b[0]) for b in _blocks_now]
                    state.planner.skill_blocks = _ids
                    _total = max(1, _stats["injected"])
                    logger.info(
                        "skill_block_usage",
                        injected=len(_blocks_now), used=_hit,
                        total_injected=_stats["injected"], total_used=_stats["used"],
                        hit_rate=round(_stats["used"] / _total, 3),
                        blocks=_ids,
                    )

                # ── 计划驱动：总轮数与测试文档维护 ────────────────────────
                if state.execution_round == 0:
                    # 首轮：确定总思考轮数（提前规划，后续按此推进）
                    # 强制至少 3 轮，避免 LLM 保守设 2 轮导致只跑一轮就收尾
                    tr = plan.get("total_rounds")
                    if isinstance(tr, int):
                        tr = max(3, min(self.max_iterations, tr))
                    else:
                        tr = min(self.max_iterations, 8)
                    state.planner.total_rounds = tr
                    logger.info("plan_total_rounds_set", total=tr)

                    # 首轮生成的测试文档用例必须全是 pending，防止 LLM 误标为 done 触发提前收尾
                    tp = plan.get("test_plan")
                    if isinstance(tp, dict):
                        for _d in tp.get("directions", []):
                            for _c in _d.get("cases", []):
                                _c["status"] = "pending"

                    # ── 威胁建模（§4）：首轮强制产出，归一化后存档，后续轮注入攻击面切片 ──
                    # Layer 2b：LLM 产出之外再合并一层**确定性入口点种子**——
                    # 模型可以补充入口，但不能漏掉预扫已经发现的入口。
                    _tm = _normalize_threat_model(plan.get("threat_model"))
                    try:
                        from .. import threat_model as _tm_mod
                        _seeded = _tm_mod.seed_entry_points(getattr(state.planner, "surface", None))
                        _tm = _tm_mod.merge(_tm, _seeded)
                        if _seeded:
                            logger.info("threat_model_seeded",
                                        seeded=len(_seeded),
                                        merged=len((_tm or {}).get("entry_points") or []))
                    except Exception as _e_tm:  # noqa: BLE001
                        logger.warning("threat_model_seed_failed", error=str(_e_tm)[:120])
                    if _tm and _tm.get("entry_points"):
                        state.planner.threat_model = _tm
                        state.planner.threat_model_failures = 0
                        # 用例绑定入口：没有 entry_id 的用例按 URL/路径前缀补
                        try:
                            from .. import threat_model as _tm_mod
                            _tp = getattr(state.planner, "test_plan", None)
                            if isinstance(_tp, dict):
                                _n = _tm_mod.bind_cases(_tm, _tp)
                                if _n:
                                    logger.info("threat_cases_bound", count=_n)
                        except Exception:  # noqa: BLE001
                            pass
                        logger.info("threat_model_stored",
                                    assets=len(_tm.get("assets") or []),
                                    entry_points=len(_tm.get("entry_points") or []))
                    else:
                        state.planner.threat_model_failures = int(
                            getattr(state.planner, "threat_model_failures", 0) or 0) + 1
                        logger.warning("threat_model_missing_or_invalid",
                                       round=1,
                                       failures=state.planner.threat_model_failures)

                # ── 威胁模型补种与硬门禁（更新轮）────────────────────────
                if not getattr(state.planner, "threat_model", None) and state.execution_round > 0:
                    try:
                        from .. import threat_model as _tm_mod2
                        _seeded2 = _tm_mod2.seed_entry_points(
                            getattr(state.planner, "surface", None))
                        _tm2 = _tm_mod2.merge(None, _seeded2)
                        if _tm2 and _tm2.get("entry_points"):
                            state.planner.threat_model = _tm2
                            state.planner.threat_model_failures = 0
                            _tp2 = getattr(state.planner, "test_plan", None)
                            if isinstance(_tp2, dict):
                                _tm_mod2.bind_cases(_tm2, _tp2)
                            logger.info("threat_model_seeded_update",
                                        entry_points=len(_tm2.get("entry_points") or []))
                    except Exception as _etm2:  # noqa: BLE001
                        logger.warning("threat_model_seed_update_failed",
                                       error=str(_etm2)[:120])
                    # API-only 靶场常见"零 route/form"：只要有测试计划/已知链/技术栈/
                    # 端点事实，就说明目标仍是可测的，只记软提示，不累计失败次数。
                    _tp_now = getattr(state.planner, "test_plan", None)
                    _mat = bool(
                        (_tp_now.get("cases") or _tp_now.get("tasks"))
                        if isinstance(_tp_now, dict) else _tp_now
                    ) or bool(getattr(state.planner, "chains", None)) \
                        or bool(getattr(state.planner, "tech", None))
                    if not getattr(state.planner, "threat_model", None) and not _mat:
                        state.planner.threat_model_failures = int(
                            getattr(state.planner, "threat_model_failures", 0) or 0) + 1
                try:
                    from .. import threat_model as _tm_mod3
                    _gate = _tm_mod3.gate_stop_reason(
                        getattr(state.planner, "threat_model", None),
                        int(getattr(state.planner, "threat_model_failures", 0) or 0),
                        material=_mat)
                except Exception:  # noqa: BLE001
                    _gate = ""
                if _gate:
                    state.planner.stop_reason = _gate
                    state.planner.should_continue = False
                    logger.error("no_threat_model", failures=state.planner.threat_model_failures,
                                 round=state.execution_round)
                try:
                    from .. import budget as _bud_mod
                    _bex, _bwhy = _bud_mod.exceeded(state.planner)
                    if _bex:
                        state.planner.stop_reason = "budget_exhausted"
                        state.planner.should_continue = False
                        logger.warning("budget_exhausted", reason=_bwhy,
                                       round=state.execution_round)
                except Exception:  # noqa: BLE001
                    pass
                try:
                    from .. import budget as _bud_mod2
                    _bud_mod2.consume(state.planner, "rounds", 1)
                except Exception:  # noqa: BLE001
                    pass

                # 测试文档：init 用 test_plan 生成；update/final 用 test_plan_patch
                # 增量合并（按 id upsert，未列出的用例保留）。旧实现要求每轮重写
                # 全量文档，模型输出 5-6k token 且经常漏删/漏带用例（29→38→35→29），
                # 既贵又不可靠。
                _tp_full = plan.get("test_plan")
                _tp_patch = plan.get("test_plan_patch")
                if isinstance(_tp_full, dict) and _tp_full.get("directions") and state.execution_round == 0:
                    state.planner.test_plan = _tp_full
                    _n_cases = sum(len(d.get("cases", [])) for d in _tp_full.get("directions", []))
                    logger.info("test_plan_updated",
                                round=state.execution_round + 1, directions=len(_tp_full["directions"]), cases=_n_cases)
                elif isinstance(_tp_patch, dict) and _tp_patch.get("directions"):
                    _merged, _added, _updated = self._apply_test_plan_patch(
                        state.planner.test_plan, _tp_patch)
                    state.planner.test_plan = _merged
                    _n_cases = sum(len(d.get("cases", [])) for d in _merged.get("directions", []))
                    logger.info("test_plan_patched",
                                round=state.execution_round + 1, added=_added,
                                updated=_updated, cases=_n_cases)
                elif isinstance(_tp_full, dict) and _tp_full.get("directions"):
                    # update 轮模型仍回了全量文档：按增量合并处理（不整段覆盖）。
                    # 整段覆盖会让它漏写的用例直接消失——这正是 29→38→35→29 抖动的来源。
                    _merged, _added, _updated = self._apply_test_plan_patch(
                        state.planner.test_plan, _tp_full)
                    state.planner.test_plan = _merged
                    _n_cases = sum(len(d.get("cases", [])) for d in _merged.get("directions", []))
                    logger.info("test_plan_full_merged_in_update",
                                round=state.execution_round + 1, added=_added,
                                updated=_updated, cases=_n_cases)
                else:
                    # 兜底：模型偶尔整段省略 test_plan（首轮尤甚）。文档是前端
                    # "测试文档/任务清单"卡片与服务端收尾判据的输入，缺了会整轮空白，
                    # 也会让 _should_continue 的"用例全终态"分支永远走不到。
                    self._synthesize_test_plan(state)

                # 动态轮数调整：Planner 基于文档进度 + Reflector 建议决策
                # clamp: 单次 ≤±2，总轮数 ∈ [max(3, 当前轮+1), max_iterations]。
                # 下界为"当前轮+1"而非"+2"：旧实现 +2 会把"最后一轮"永远推到未来
                # （负调整也一样被抬升），计划轮数永不耗尽，只能跑满 max_iterations 收场。
                _adj = plan.get("rounds_adjust")
                if state.execution_round > 0 and isinstance(_adj, (int, float)) and int(_adj) != 0:
                    _adj = max(-2, min(2, int(_adj)))
                    _cur_total = state.planner.total_rounds or self.max_iterations
                    _new_total = max(max(3, state.execution_round + 1),
                                     min(self.max_iterations, _cur_total + _adj))
                    if _new_total != _cur_total:
                        state.planner.total_rounds = _new_total
                        logger.info("plan_rounds_adjusted",
                                    old=_cur_total, new=_new_total, adjust=_adj)
                    else:
                        logger.info("plan_rounds_adjust_clamped", old=_cur_total, adjust=_adj)

                state.planner.previous_plan = {
                    "round": state.execution_round,
                    "tasks": state.current_tasks,
                }
                state.planner.planning_history.append({
                    "round": state.execution_round,
                    "tasks": state.current_tasks,
                    "reasoning": plan.get("reasoning", ""),
                })

                # 记录本轮 payload 摘要（避免重复）
                payload_summary = plan.get("tried_summary")
                if payload_summary:
                    state.planner.tried_payloads.append(payload_summary)
                    if len(state.planner.tried_payloads) > 50:
                        state.planner.tried_payloads = state.planner.tried_payloads[-50:]

                # 更新当前漏洞方向（含 force_pivot 硬校验）
                self._apply_focus_decision(state, plan)
            else:
                reason = "解析失败" if plan is None else "空任务列表"
                logger.warning("planner_invalid_output", reason=reason, content=content[:200])
                # 解析失败或空列表时重试，避免因无任务导致循环提前结束
                state.current_tasks = await self._planner_retry(state)
                # 首轮且零事实：重试也拿不到任务时，直接给确定性测绘任务，
                # 不要让一个"空任务列表"把这一轮变成空转。
                if not state.current_tasks and state.execution_round == 0:
                    _m0 = re.search(r"https?://[^\s'\"<>)\]]+", str(state.current_goal or ""))
                    if _m0:
                        _t0 = _m0.group(0).rstrip(".,;)")
                        _fb, _ = graph_support._force_recon_tasks([], _t0)
                        state.current_tasks = _fb
                        logger.warning("planner_forced_recon_fallback", target=_t0, reason=reason)
        except Exception as e:
            logger.error("planner_failed", error=str(e))
            state.current_tasks = await self._planner_retry(state)

        # ── 标记非 LLM 任务为系统注入（门之前的最后一道来源归档）──────────
        try:
            for _t in (state.current_tasks or []):
                if isinstance(_t, dict) and str(_t.get("_origin") or "") != "llm":
                    _t["_origin"] = "system"
        except Exception as _emo:  # noqa: BLE001
            logger.warning("task_origin_mark_failed", error=str(_emo)[:120])

        # ── 计划期证据门：确证任务必须带目标/参数，其余任务必须带成功判据 ──
        try:
            from .. import intent as _intent_mod
            _kept, _st = _intent_mod.gate_tasks(list(state.current_tasks or []))
            if _st.get("rejected"):
                logger.warning("intent_gate_rejected",
                               count=len(_st["rejected"]),
                               rejected=_st["rejected"][:3])
            if _st.get("filled"):
                logger.info("intent_gate_filled", count=_st["filled"],
                            total=_st.get("total"))
            state.current_tasks = _kept
        except Exception as _eig:  # noqa: BLE001
            logger.warning("intent_gate_failed", error=str(_eig)[:140])

        # ── 计划期写门：直接写存储型 sink 的任务改成 confirm_deser ──────
        try:
            _pg_sid = str(getattr(state, "session_id", "") or "")
            state.current_tasks, _pg_dropped = _plan_write_gate(
                state.current_tasks, _pg_sid, getattr(state, "planner", None))
            if _pg_dropped:
                logger.warning("plan_gate_write_blocked", count=len(_pg_dropped),
                               dropped=_pg_dropped[:3])
        except Exception as _epg:  # noqa: BLE001
            logger.warning("plan_gate_failed", error=str(_epg)[:140])

        return state

    @staticmethod
    def _test_plan_brief(test_plan: Optional[Dict[str, Any]], max_dirs: int = 8,
                         max_cases: int = 14, max_chars: int = 2600) -> str:
        """把测试文档压成"进度 + 待执行用例清单"的紧凑摘要。\n\n        旧实现把整份 test_plan 的 JSON 截到 4000 字符喂回去：既被截断成非法\n        JSON（模型看不懂），又让每轮输入多背 4k 字符。摘要只保留可执行信息：\n        每个方向的用例计数 + pending/failed 用例的 id 和简短描述，模型据此\n        用 test_plan_patch 按 id 更新即可。\n        """
        if not isinstance(test_plan, dict) or not test_plan.get("directions"):
            return "（尚未生成，本轮 init 模式必须创建）"
        lines: List[str] = []
        _obj = str(test_plan.get("objective") or "").strip()
        if _obj:
            lines.append(f"目标: {_obj[:100]}")
        _pending: List[str] = []
        for _d in test_plan.get("directions")[:max_dirs]:
            if not isinstance(_d, dict):
                continue
            _cases = [c for c in (_d.get("cases") or []) if isinstance(c, dict)]
            _cnt = {"pending": 0, "done": 0, "found": 0, "failed": 0}
            for _c in _cases:
                _st = str(_c.get("status") or "pending")
                _cnt[_st if _st in _cnt else "pending"] += 1
                if _st in ("pending", "failed"):
                    _pending.append(f"  - {_c.get('id', '?')} [{_st}] {str(_c.get('desc', ''))[:80]}")
            lines.append(
                f"方向 {_d.get('direction', '?')}: {len(_cases)} 用例 "
                f"(pending={_cnt['pending']} done={_cnt['done']} "
                f"found={_cnt['found']} failed={_cnt['failed']})"
            )
        if _pending:
            lines.append("待执行/待重试用例（优先在 tasks 中消费，更新时复用这些 id）:")
            lines.extend(_pending[:max_cases])
        return "\n".join(lines)[:max_chars]

    @staticmethod
    def _apply_test_plan_patch(current: Optional[Dict[str, Any]], patch: Optional[Dict[str, Any]],
                               max_cases_per_dir: int = 40) -> Tuple[Dict[str, Any], int, int]:
        """把增量补丁并入现有测试文档，返回 (合并结果, 新增用例数, 更新用例数)。\n\n        update 模式只回 patch：按 direction 定位、按 case id upsert；未出现在\n        patch 里的用例原样保留（"禁止删除"是协议硬约束，不依赖模型自觉）。\n        新用例没给 id 时按 `<方向码>-<序号>` 补一个稳定 id。\n        """
        _base = dict(current) if isinstance(current, dict) else {}
        _dirs = [d for d in (_base.get("directions") or []) if isinstance(d, dict)]
        _by_name = {str(d.get("direction")): d for d in _dirs}
        _added = _updated = 0
        _pdirs = (patch or {}).get("directions") if isinstance(patch, dict) else None
        for _pd in (_pdirs or []):
            if not isinstance(_pd, dict):
                continue
            _name = str(_pd.get("direction") or "").strip() or "A01-访问控制"
            _target = _by_name.get(_name)
            if _target is None:
                _target = {"direction": _name, "cases": []}
                _dirs.append(_target)
                _by_name[_name] = _target
            _cases = [c for c in (_target.get("cases") or []) if isinstance(c, dict)]
            _index = {str(c.get("id")): c for c in _cases}
            for _pc in (_pd.get("cases") or []):
                if not isinstance(_pc, dict):
                    continue
                _cid = str(_pc.get("id") or "").strip()
                _desc = str(_pc.get("desc") or "").strip()
                _st = str(_pc.get("status") or "pending").strip()
                if _st not in ("pending", "done", "found", "failed"):
                    _st = "pending"
                if _cid and _cid in _index:
                    _cur = _index[_cid]
                    if _desc:
                        _cur["desc"] = _desc
                    _cur["status"] = _st
                    _updated += 1
                else:
                    if not _cid:
                        _cid = f"{_dir_code(_name)}-{len(_cases) + 1}"
                    _item = {"id": _cid, "desc": _desc, "status": _st}
                    _cases.append(_item)
                    _index[_cid] = _item
                    _added += 1
            _target["cases"] = _cases[-max_cases_per_dir:]
        _base["directions"] = _dirs
        return _base, _added, _updated

    def _apply_focus_decision(self, state: DeepAgentState, plan: Dict[str, Any]) -> Optional[str]:
        """落地方向决策，并对 force_pivot 做硬校验。\n\n        Planner 只是"建议"方向：当编排层已判定停滞/同质化并置了 force_pivot，\n        而 Planner 仍然选回同一方向时，由编排层直接换成下一个未覆盖方向。\n        旧实现只在日志里反复打印 stall_detected_force_pivot，focus 却一直是\n        同一个，直到跑满 max_iterations——停滞检测形同虚设。\n        """
        planner = state.planner
        prev = planner.current_vuln_focus
        force = bool(planner.force_pivot)
        raw = plan.get("vuln_focus")
        new_focus = _norm_dir(raw) if raw else ""
        banned = [d for d in (planner.banned_directions or []) if d]
        enforced = False

        # 被拉黑的方向不再允许被 Planner 选回（候选池没耗尽前）；否则"强制换向"
        # 只是编排层自说自话——下一轮 Planner 照样把 focus 写成同一个方向。
        if new_focus and new_focus in banned and len(banned) < len(_ALL_DIRECTION_NAMES) - 1:
            logger.info("banned_direction_rejected", focus=new_focus, banned=len(banned))
            new_focus = ""

        if (force and prev and prev not in banned
                and len(banned) < len(_ALL_DIRECTION_NAMES) - 1):
            banned.append(prev)
            planner.banned_directions = banned[-17:]
            logger.warning("direction_banned", focus=prev,
                           banned=len(planner.banned_directions))

        if force and (not new_focus or new_focus == prev):
            alt = self._pick_pivot_direction(state, exclude=prev or "")
            if alt:
                new_focus = alt
                enforced = True
                logger.warning("pivot_enforced", old=prev, new=alt)

        if new_focus and new_focus != prev:
            if force:
                # 无论 Planner 自己换向还是被编排层强制换向，旧方向都判为停滞
                if (prev and prev not in planner.completed_directions
                        and prev not in planner.stalled_directions):
                    planner.stalled_directions.append(prev)
            # Planner 主动回到某个曾停滞的方向 → 该方向不再是"卡住"
            if new_focus in planner.stalled_directions:
                planner.stalled_directions.remove(new_focus)
            # 换向即清空 payload 记忆，避免新方向沿用旧方向的无效载荷
            planner.tried_payloads = []

        if enforced:
            planner.chain_notes.append(
                f"[R{state.execution_round}] 编排层强制换向 {prev or '-'} → {new_focus}"
                "（Planner 未遵循 pivot 指令）"
            )
            planner.chain_notes = planner.chain_notes[-16:]

        if new_focus:
            planner.current_vuln_focus = new_focus
        planner.force_pivot = False
        return new_focus or None

    def _pick_pivot_direction(self, state: DeepAgentState, exclude: str = "") -> str:
        """挑一个「没测过、没卡住、没被拉黑」的方向；全被覆盖时重开再挑。"""
        planner = state.planner
        pool = [_norm_dir(d) for d in (planner.applicable_directions or _ALL_DIRECTION_NAMES)]
        pool = [d for d in pool if d]
        banned = set(planner.banned_directions or [])

        def _pick(skip_stalled: bool) -> str:
            for name in pool:
                if name == exclude or name in planner.completed_directions:
                    continue
                if name in banned:
                    continue
                if skip_stalled and name in planner.stalled_directions:
                    continue
                return name
            return ""

        hit = _pick(True) or _pick(False)
        if not hit and banned:
            # 候选池被拉黑光了 → 解除拉黑重新轮转，避免永久锁死在当前方向
            logger.warning("banned_list_reset", banned=len(banned))
            planner.banned_directions = []
            banned = set()
            hit = _pick(True) or _pick(False)
        if not hit and planner.stalled_directions:
            # 所有方向都卡过 → 清空停滞列表重新轮转，避免永久锁死在当前方向
            logger.warning("stall_list_reset", stalled=len(planner.stalled_directions))
            planner.stalled_directions = []
            hit = _pick(False)
        if hit and hit in planner.stalled_directions:
            # 被重新启用的方向不再是"停滞"，否则下一轮又会被跳过
            planner.stalled_directions.remove(hit)
        return hit

    def _round_record(self, state: DeepAgentState) -> str:
        """把一轮的决策+结果压成一条紧凑记录（写入 messages 供压缩/回溯）。"""
        ok = sum(1 for r in state.current_results if r.get("success"))
        fail = len(state.current_results) - ok
        refl = state.planner.latest_reflection or {}
        return (
            f"[R{state.execution_round + 1}] "
            f"方向={state.planner.current_vuln_focus or '-'} "
            f"任务={len(state.current_tasks)}(成功{ok}/失败{fail}) "
            f"判定={refl.get('finding_level', 'no_finding')} "
            f"确认={len(state.planner.confirmed_vulns)} "
            f"结论={str(refl.get('summary') or '')[:200]}"
        )

    def _goal_achieved_safe(self, state: DeepAgentState) -> bool:
        """校验 LLM 的 goal_achieved：适用范围必须被 completed∪stalled 覆盖。\n\n        未做方向预筛（applicable_directions 为空）时，以测试文档声明的方向为范围，\n        而不是默认全部 17 个——后者要求 17 个子方向全覆盖，实际永远达不到，\n        会让 goal_achieved 恒定被拦。\n        """
        # 2026-12-09 实测：LLM 会把自己判成 goal_achieved，但没有机读目标物；
        # 这类"达成"不能进报告（29924 曾因此误报）。
        if not (getattr(state.planner, "goal_artifact", None) or {}).get("token"):
            return False
        done = set(state.planner.completed_directions) | set(state.planner.stalled_directions)
        covered = {_dir_code(d) for d in done if _dir_code(d)}
        applicable = state.planner.applicable_directions
        if applicable:
            required = {_dir_code(d) for d in applicable if _dir_code(d)}
        else:
            _tp = state.planner.test_plan or {}
            declared = [d.get("direction", "") for d in (_tp.get("directions") or [])
                        if isinstance(d, dict)]
            required = {_dir_code(d) for d in declared if _dir_code(d)}
        if not required:
            return False
        return required.issubset(covered)

    def _synthesize_test_plan(self, state: DeepAgentState) -> None:
        """模型没给 test_plan 时，用本轮任务反推一份最小测试文档。\n\n        没有文档时：前端「测试文档/任务清单」卡片整轮空白；`_should_continue`\n        的"用例全终态"分支也永远不成立。这里只做兜底，不覆盖已有文档。\n        """
        if (state.planner.test_plan or {}).get("directions"):
            return
        tasks = state.current_tasks or []
        if not tasks:
            return
        focus = (state.planner.current_vuln_focus
                 or (str(state.planner.applicable_directions[0]) if state.planner.applicable_directions else "")
                 or "A01-访问控制")
        code = _dir_code(focus) or "A01"
        cases = []
        for i, t in enumerate(tasks[:8], 1):
            desc = str(t.get("description") or t.get("tool") or "").strip()
            if not desc:
                continue
            cases.append({"id": f"{code}-{i}", "desc": desc[:90], "status": "pending"})
        if not cases:
            return
        state.planner.test_plan = {
            "objective": f"{_norm_dir(focus)}：按本轮任务推进验证（自动补全）",
            "directions": [{"direction": _norm_dir(focus), "cases": cases}],
            "synthesized": True,
        }
        logger.info("test_plan_synthesized", direction=_norm_dir(focus), cases=len(cases))

    async def _planner_retry(self, state: DeepAgentState) -> list:
        """规划解析失败时的兜底：先尝试带约束的 LLM 重试，仍失败则用模板任务。"""
        focus = state.planner.current_vuln_focus or "A01-访问控制"
        url_match = re.search(r'https?://[^\s\u4e00-\u9fff]+', state.current_goal)
        target_url = url_match.group(0).rstrip('.,;') if url_match else "http://target"

        # 提取上一轮失败的错误摘要，避免重试时犯同样错误
        recent_errors = ""
        if state.current_results:
            errs = [str(r.get("error", ""))[:80] for r in state.current_results if r.get("error") and not r.get("success")]
            if errs:
                recent_errors = f"上轮失败: {'; '.join(set(errs))[:150]}"

        # 解析失败兜底：用精简约束 prompt 让 LLM 真正生成 3 个不同任务
        # （不预填完整答案，否则 LLM 原样回吐模板、调用纯属浪费；此处只给
        # 带 <> 占位符的 schema，由 LLM 按 focus + 上轮失败原因生成代码）
        retry_prompt = (
            f"你是安全测试工程师。目标URL={target_url}，当前OWASP方向={focus}。\n"
            f"{recent_errors}\n"
            f"针对该方向生成3个HTTP测试任务（tasks数组含3个对象），必须使用不同payload/参数，"
            f"每个task的code≤8行内联Python(httpx)。根据上轮失败原因变换手法，禁止重复。\n"
            f"严格只输出JSON（无markdown无解释），结构：\n"
            f'{{"tasks":[{{"tool":"execute_python",'
            f'"arguments":{{"code":"<≤8行httpx代码>"}},'
            f'"description":"<测试值+预期观测点>"}}],'
            f'"reasoning":"规划重试","vuln_focus":"{focus}","tried_summary":"retry"}}'
        )
        try:
            content = await graph_support._llm_invoke_with_retry(self.llm, retry_prompt, max_tokens=2000)
            plan = _extract_json(content)
            if plan and plan.get("tasks"):
                logger.info("planner_retry_llm_success", tasks=len(plan["tasks"]))
                _rows = []
                for _t in (plan.get("tasks") or []):
                    if isinstance(_t, dict):
                        _t["_origin"] = "llm"
                        _rows.append(_t)
                return _rows
        except Exception as e:
            logger.error("planner_retry_llm_failed", error=str(e))

        # LLM 重试也失败 → 直接用模板任务，不再调 LLM
        logger.warning("planner_using_template_task", focus=focus, target=target_url)
        return [
            {
                "tool": "execute_python",
                "arguments": {
                    "code": (
                        f"import httpx\n"
                        f"r=httpx.get('{target_url}',timeout=10,verify=False)\n"
                        f"print(r.status_code,r.text[:3000])"
                    )
                },
                "description": f"模板兜底：GET {target_url}（规划解析失败，轮次 {state.execution_round}）",
            }
        ]

    def _skill_ctx(self, state: DeepAgentState) -> Dict[str, Any]:
        """技能步骤的占位符上下文（url / base / param / session / value）。

        优先取事实层里"真实走过且带资源参数"的入口，其次取焦点节点里出现的参数名；
        拿不到就留空——``skill_lib.expand`` 会把该步骤跳过，而不是编一个地址发请求。
        """
        planner = state.planner
        base = _goal_target_url(state.current_goal or "") or str((planner.surface or {}).get("target") or "")
        focus = getattr(planner, "focus", None) or {}
        url, param = "", ""
        try:
            from .. import caido_facts as _cf
            store = _cf.for_session()
            for f in store.all(_cf.T_PARAM):
                ps = [p for p in ((f.value or {}).get("params") or [])
                      if str(p).lower() in _cf._INTERESTING_PARAMS]
                if ps:
                    param = str(ps[0])
                    url = str(((f.evidence or {}).get("url") or ""))
                    break
        except Exception:  # noqa: BLE001
            pass
        if not param:
            _blob = " ".join([str((focus or {}).get("next_node") or ""),
                              str((focus or {}).get("blocked_at") or ""),
                              str((focus or {}).get("next_key") or "")]).lower()
            for _p in ("theme", "file", "path", "template", "tpl", "url", "page",
                       "id", "dir", "load", "read", "download", "attach", "src", "name"):
                if re.search(rf"\b{_p}\b", _blob):
                    param = _p
                    break
        if not url:
            url = str((focus or {}).get("next_url") or "") or base
        session = str(getattr(planner, "auth_session", "") or "auth")
        return {"url": url, "base": base, "param": param, "session": session, "value": "/flag"}

    def _cred_target(self, state: DeepAgentState) -> str:
        """从归一化 surface 里挑一个值得跑弱口令的登录口（无则返回空串）。

        优先：带密码字段的表单动作 / login 语义路径；
        兜底：后台入口（admin.php|admin/|manage|console）+ 场景里出现登录/弱口令关键词，
        因为很多 CMS 的登录 POST 就落在后台入口本身（如蝉知 admin.php?m=user&f=login）。
        """
        from ..cred_spray import find_login_targets
        try:
            targets = find_login_targets(state.planner.surface or {}, limit=4)
        except Exception:  # noqa: BLE001
            targets = []
        _base = _goal_target_url(state.current_goal or "")
        if not _base:
            # 目标文本里没有可解析的地址（用户只写了域名+端口时旧实现返回空），
            # 退回测绘结果自己的 target，否则相对路径会一路流到工具里变成
            # `http://index.php/...`（2026-12-01 实测）。
            _base = str((state.planner.surface or {}).get("target") or "").strip()
        if targets:
            # 后台登录口优先：2026-12-02 实测站点同时有会员登录与后台登录，
            # 首轮 900 组全打在前台会员登录上（用户给了后台口令，结果显示"无效"）。
            _admin_pref = re.compile(r"/(admin|manage|console|system)[\w./-]*", re.I)
            _pick = targets[0]
            for _t in targets:
                if _admin_pref.search(str(_t.get("url") or "")):
                    _pick = _t
                    break
            _u = str(_pick.get("url") or "").strip()
            # surface 缺 target 时 find_login_targets 只能给出相对路径；这里再用本次目标兜一层，
            # 否则工具里会被拼成 `/index.php/user-login.html/index.php/user-login.html`（2026-11-29 实测）。
            if _u and not _u.startswith(("http://", "https://")) and _base:
                try:
                    _u = urljoin(_base, _u.lstrip("/"))
                except Exception:  # noqa: BLE001
                    pass
            return _u
        _admin_re = re.compile(r"/(admin|manage|console|system)[\w./-]*\.(php|jsp|aspx?|do|action)\b", re.I)
        _routes = [str(r.get("url") or "") for r in ((state.planner.surface or {}).get("routes") or [])
                   if isinstance(r, dict)]
        _loginish = any(
            k in str(s.get("name") or "").lower()
            for s in (state.planner.scenarios or []) if isinstance(s, dict)
            for k in ("登录", "认证", "弱口令", "后台", "auth", "login")
        )
        if not _loginish:
            _pr = str(((state.planner.target_brief or {}).get("hypothesis") or {}).get("prereq") or "").lower()
            _loginish = any(k in _pr for k in ("admin", "登录", "口令", "credential", "cookie", "session"))
        if not _loginish:
            return ""
        for u in _routes:
            if _admin_re.search(u):
                if not u.startswith(("http://", "https://")) and _base:
                    try:
                        u = urljoin(_base, u.lstrip("/"))
                    except Exception:  # noqa: BLE001
                        pass
                return u
        return ""

    def _scope_view(self, state: DeepAgentState) -> str:
        """运行能力 + 放宽后的手法（无白名单时同样渲染）。

        为什么要这段：约束放宽必须"可解释"——模型要知道这一轮**允许打多少组、
        允许落 webshell**，才敢在同一个登录口上跑几百次、后台里写 webshell，
        而不是每次停下来问用户要凭据、或者只敢读文件不敢落 webshell。
        2026-11-29 用户删掉 engagement.yaml 白名单后，这里改成"能力说明"：
        没有目标限制，但能力上限仍然要说清楚（否则模型回落到只试 3 组）。
        """
        try:
            from .. import scope as _scope
        except Exception:  # noqa: BLE001
            return ""
        modes = _scope.cred_modes()
        cap = _scope.max_attempts(900)
        scoped = _scope.enabled()
        lines = ["\n━━━ 运行能力与手法（服务端默认，非交互）━━━\n"]
        if scoped:
            lines.append(_scope.describe() + "\n")
            lines.append(
                f"· 本目标已获授权，弱口令档位可用 {'/'.join(modes)}，单目标最多 {cap} 次；"
                "缺后台会话时直接 cred_spray，**不要向用户要凭据**（只有出现锁定/验证码才停下说明）。\n"
            )
        else:
            lines.append(
                f"· 目标范围：未设置白名单（不限制目标，只打本次任务的目标）；"
                f"弱口令档位可用 {'/'.join(modes)}，单目标最多 {cap} 次。\n"
            )
            lines.append(
                "· 缺后台会话时直接 cred_spray 跑大字典，**不要向用户要凭据**；"
                "只有出现账号锁定/验证码才停下说明。\n"
            )
        if _scope.allow_shell():
            lines.append(
                "· 允许写 webshell 并执行命令：拿到后台后优先「模板/主题编辑写入 PHP → 访问触发 → "
                "webshell_exec 执行 id/uname -a 取证」，不要停在任意文件读取就收尾。\n"
            )
        if scoped:
            lines.append("· 白名单外的目标一律拒绝；不要把 payload/命令发到任何其它 host。\n")
        else:
            lines.append("· 不要把 payload/命令发到页面外链、CDN 或任何第三方 host。\n")
        return "".join(lines)

    def _framework_view(self, state: DeepAgentState) -> str:
        """已识别框架 + 专属目录命中（预扫通道与 framework_probe 工具都会登记）。

        为什么要这段：指纹采集了却没有映射，Planner 只能拿通用字典盲扫——
        扫 260 条 259 条 404，真正的 `/actuator/env`、`/wp-login.php` 反而不在字典里。
        """
        try:
            from .. import framework_paths as fp
        except Exception:  # noqa: BLE001
            return ""
        rec: dict = {}
        try:
            surf = state.planner.surface or {}
            if isinstance(surf, dict) and isinstance(surf.get("framework"), dict):
                rec = dict(surf["framework"])
        except Exception:  # noqa: BLE001
            rec = {}
        if not rec:
            target = ""
            try:
                m = re.search(r"https?://[^\s\u4e00-\u9fff]+", state.current_goal or "")
                target = m.group(0) if m else ""
            except Exception:  # noqa: BLE001
                target = ""
            rec = fp.get_record(target) if target else {}
            if not rec:
                rec = fp.latest_record()
        if not rec:
            return ""
        prods = [p for p in (rec.get("products") or []) if isinstance(p, dict)][:3]
        hits = [h for h in (rec.get("hits") or []) if isinstance(h, dict)]
        forb = [h for h in (rec.get("forbidden") or []) if isinstance(h, dict)]
        if not prods and not hits and not forb:
            return ""
        lines = ["\n━━━ 框架识别 + 专属目录（确定性事实，优先按这些路径打）━━━\n"]
        if prods:
            def _sig(p: dict) -> str:
                sig = [str(x) for x in (p.get("signals") or [])[:3]]
                return f"（{'/'.join(sig)}）" if sig else ""
            lines.append("识别: " + "、".join(
                f"{p.get('name') or p.get('id')}{_sig(p)}" for p in prods) + "\n")
        if hits:
            lines.append("命中:\n" + "\n".join(
                f"  · {h.get('path')} → {h.get('status')}（{h.get('note') or '无说明'}）"
                for h in hits[:10]) + "\n")
        if forb:
            lines.append("存在但需鉴权(401/403):\n" + "\n".join(
                f"  · {h.get('path')} → {h.get('status')}（{h.get('note') or '无说明'}）"
                for h in forb[:6]) + "\n")
        if prods and not hits and not forb:
            lines.append("该框架的专属目录本次均未命中（可能被软404/403遮挡），改用 http_surface 与源码审计确认入口与版本。\n")
        lines.append("用法: 直接 http_request 打上面命中的路径（保留原始路径与参数名）；"
                     "不要再拿通用字典扫同一批名字；用框架路径探测与源码审计确认入口。\n")
        return "".join(lines)[:1600]

    # ── 前端情报 / Caido 观测（用户 2026-12-01：JS 与代理记录都应进上下文）────
    def _goal_target_url(self, state: DeepAgentState) -> str:
        """从当前目标文本或测绘结果里取一个可用的目标 URL。"""
        try:
            m = re.search(r"https?://[^\s\u4e00-\u9fff\"'<>]+", state.current_goal or "")
            if m:
                return m.group(0).rstrip(".,;)")
        except Exception:  # noqa: BLE001
            pass
        try:
            surf = state.planner.surface or {}
            if isinstance(surf, dict):
                for key in ("target", "url"):
                    val = str(surf.get(key) or "").strip()
                    if val.startswith("http"):
                        return val
        except Exception:  # noqa: BLE001
            pass
        return ""

    def _js_intel_view(self, state: DeepAgentState) -> str:
        """JS/HTML 抽出的接口、参数名、版本、硬编码凭据（预扫登记，按 origin 取）。"""
        try:
            from .. import js_intel as _ji
        except Exception:  # noqa: BLE001
            return ""
        target = self._goal_target_url(state)
        data = _ji.get_record(target) if target else {}
        if not data:
            try:
                rec = _ji.latest(target) if target else {}
                if rec:
                    data = rec
            except Exception:  # noqa: BLE001
                data = {}
        if not data:
            return ""
        try:
            text = _ji.render(data, 1100)
        except Exception:  # noqa: BLE001
            return ""
        return text or ""

    def _caido_view(self, state: DeepAgentState) -> str:
        """Caido 观测到的本目标真实路径（预扫或工具登记，按 origin 取）。"""
        try:
            from .. import caido_intel as _ci
        except Exception:  # noqa: BLE001
            return ""
        target = self._goal_target_url(state)
        data = _ci.get_record(target) if target else {}
        if not data:
            return ""
        try:
            return _ci.render(data, 1400) or ""
        except Exception:  # noqa: BLE001
            return ""

    def _build_planner_summary(self, state: DeepAgentState) -> str:
        summary = []

        # ── 上一轮实际执行结果（含关键响应片段，让 LLM 看到服务端真实返回）──
        if state.current_results:
            result_lines = []
            for r in state.current_results[:4]:
                task_desc = r.get("task", {}).get("description", "")[:50]
                if r.get("success"):
                    out = r.get("output", {})
                    if isinstance(out, dict):
                        text = (out.get("stdout") or out.get("result") or
                                out.get("data") or out.get("content") or "")
                    else:
                        text = str(out)
                    # 优先截取含关键字的片段
                    text = str(text)
                    snippet = text[:150]
                    result_lines.append(f"  ✓ {task_desc} → {snippet}")
                else:
                    err = str(r.get("error", ""))[:100]
                    warn = r.get("same_output_warning", "")
                    extra = f" [{warn}]" if warn else ""
                    result_lines.append(f"  ✗ {task_desc} → {err}{extra}")
            summary.append("上一轮结果:\n" + "\n".join(result_lines))

        # ── 最新反思（含具体下一步建议）──────────────────────────────────
        if state.planner.latest_reflection:
            refl = state.planner.latest_reflection
            summary.append(f"反思({refl.get('finding_level','?')}): {refl.get('summary','')[:120]}")
            if refl.get("key_findings"):
                summary.append(f"关键发现: {refl['key_findings'][:3]}")
            if refl.get("next_direction"):
                summary.append(f"下一步: {refl['next_direction']}")
            if refl.get("next_payloads"):
                # 历史里的 payload 一律不回灌给 LLM：只保留“还差多少条建议”，
                # 具体载荷必须按本轮源码/响应重新构造（flow-n29314b 抄旧探针写坏数据表）。
                summary.append(
                    f"建议payload: 共 {len(refl.get('next_payloads') or [])} 条（内容已隐藏，需按本轮证据自行构造）")

        # ── 上上轮反思（帮助 LLM 看出趋势）──────────────────────────────
        if len(state.reflector.reflection_log) >= 2:
            prev = state.reflector.reflection_log[-2]
            summary.append(f"上上轮({prev.get('finding_level','?')}): {prev.get('summary','')[:120]}")

        if state.planner.confirmed_vulns:
            types = [v.get("vuln_type") for v in state.planner.confirmed_vulns]
            summary.append(f"已确认漏洞: {types}")

        if state.planner.completed_directions:
            summary.append(f"已完成方向: {state.planner.completed_directions}")

        if state.reflector.persistent_insights:
            recent_insights = state.reflector.persistent_insights[-3:]
            insight_lines = [f"  · {s.strategy} | 场景: {s.applicable_scenarios[:3]}" for s in recent_insights]
            summary.append(f"可复用经验:\n" + "\n".join(insight_lines))

        return scrub_payloads("\n".join(summary)) if summary else "无历史"

    def _scenario_recognition_hint(self, state, scn_hits=None, tm_eps=None) -> str:
        """首轮场景识别协议：方法论骨架 + 输出契约（方案 v2 附录 C.3）。

        LLM 才是场景标签的产出者；这里只给它"怎么识别"的认知框架，
        以及"entries 必须可追溯"的硬约束（服务端在 _apply_llm_scenarios 里校验）。
        """
        parts: List[str] = []
        try:
            _blocks = getattr(self, "_skill_blocks_text", None)
            if callable(_blocks):
                for _fn, _mb, _mc in (
                    ("web-surface-mapping.md", 3, 1150),
                    ("web-engagement-strategy.md", 2, 820),
                    ("web-auth-surface.md", 2, 760),
                ):
                    _t = _blocks(_fn, max_blocks=_mb, max_chars=_mc, prefer="")
                    if _t:
                        parts.append(f"—— 《{_fn}》 ——\n{_t}")
        except Exception as e:  # noqa: BLE001
            logger.warning("scenario_recog_skill_load_failed", error=str(e)[:120])
        if not parts:
            return ""
        head = (
            "\n━━━ 场景识别协议（你来做判断，不是规则匹配）━━━\n"
            "先读下面的「攻击面事实」，再用方法论回答三件事：\n"
            "1) 这个站点有哪些业务场景（登录/注册/后台/搜索/上传/API/文件读取/评论/支付…），每条给出可追溯入口；\n"
            "2) 每个场景在本次授权范围内应做哪些基础测试动作（不求深、求覆盖：默认口令、注册→登录、越权、上传类型、参数反射…）；\n"
            "3) 哪些动作需要用户提供前提（凭据/验证码/OOB 域名/授权变更），把它记进链的 blocked_at，而不是跳过。\n"
            "结论写进 JSON 的 scenarios / chain_updates：entries 只能引用攻击面事实里的路径或威胁模型 EP 编号，越界条目会被服务端丢弃。\n"
        )
        text = head + "\n\n".join(parts)
        if scn_hits:
            _names = "、".join(str(h[0]) for h in scn_hits[:4] if h)
            if _names:
                text += f"\n规则命中的场景（仅供参考，需你确认后再写入 scenarios）: {_names}\n"
        return text[:3600]

    def _fetch_surface_hint(self, state) -> str:
        """首轮注入「攻击面测绘」骨架：先归纳路由语法，再谈猜路径。\n\n        实测动机：靶场上 41% 的请求是 404 —— Planner 在没有任何路由语法约束时\n        会每轮重新猜一遍已死路径。所以第一轮就把"语法族 + 死路由 + 404 语义"\n        三件事摆进提示词，而不是等它撞墙。\n        """
        try:
            if int(getattr(state, "execution_round", 0) or 0) > 1:
                return ""
        except (TypeError, ValueError):
            return ""
        snip = ""
        _blocks_text = getattr(self, "_skill_blocks_text", None)
        if callable(_blocks_text):
            snip = _blocks_text(
                "web-surface-mapping.md", max_blocks=3, max_chars=620, prefer="",
            )
        if not snip:
            snip = self._read_skill_snippet("web-surface-mapping.md", max_chars=1500)
        if not snip:
            return ""
        return (
            "\n━━━ 攻击面测绘骨架（首轮必须建立：先归纳路由语法族，再按名字表实例化 URL；"
            "连续 2 轮 404 的族记为 dead 并不再生成）━━━\n"
            + snip + "\n"
        )[:1900]

    async def _analyze_target_directions(self, state: DeepAgentState) -> None:
        """第一轮启动时，识别目标所属攻击面域，生成适用的方向清单（域 × 子方向）。\n\n        域判定（规则引擎先行）：\n        - web 域：默认适用（绝大多数目标含 Web 面；AI 应用也多带 Web 前端）\n        - ai-llm 域：目标描述命中 AI/LLM 关键词时追加（LLM/Prompt/Agent/MCP/RAG/\n          越狱/大模型/智能体/聊天机器人等；关键词取精确形式避免误判，如不用裸 "ai"/\n          "rag"/"模型"，防 "domain"/"storage"/"数据模型" 误命中）\n        子方向排除：web 域仍按 URL 特征排除明显不适用的方向（如无登录面则排除 A07）。\n        """
        url_match = re.search(r'https?://[^\s\u4e00-\u9fff]+', state.current_goal)
        target_url = url_match.group(0) if url_match else ""
        goal_low = state.current_goal.lower()

        # ── 域判定 ──
        _AI_KEYWORDS = (
            "llm", "大模型", "大语言模型", "agent", "智能体", "多agent", "多智能体",
            "prompt", "提示词", "提示注入", "mcp", "越狱", "jailbreak", "chatbot",
            "聊天机器人", "chatgpt", "claude", "openai", "检索增强", "rag投毒",
            "知识库问答", "对话系统", "模型窃取", "模型越狱",
        )
        is_ai_target = any(kw in goal_low for kw in _AI_KEYWORDS)

        # 方向全名：web 域默认全量 + ai-llm 域（命中 AI 目标时追加）
        web_dirs = [
            f"{code}-{name}" for code, name in _DIRECTION_CATALOG["web"]["directions"].items()
        ]
        ai_dirs = [
            f"{code}-{name}" for code, name in _DIRECTION_CATALOG["ai-llm"]["directions"].items()
        ]
        _all = web_dirs + (ai_dirs if is_ai_target else [])

        # ── 子方向排除（仅 web 域，规则引擎先行）──
        excluded = set()
        has_login = any(kw in state.current_goal for kw in ["login", "signin", "登录", "认证", "auth", "password"])
        if not has_login and target_url:
            parsed = target_url.split("/")[-1].lower()
            if not any(kw in parsed for kw in ["login", "signin", "auth", "admin", "user", "account"]):
                excluded.add("A07-身份认证失败")

        remaining = [d for d in _all if d not in excluded]

        if excluded:
            # LLM 快速确认排除是否合理
            prompt = f"""分析以下目标，判断是否需要排除任何测试方向。\n目标: {state.current_goal[:200]}\nURL: {target_url}\n目标域: {"Web + AI/LLM" if is_ai_target else "Web"}\n可能排除: {list(excluded)}\n如果排除合理，输出"确认"；如果需要额外保留某方向，输出需保留的方向编号。只输出结果。"""
            try:
                # fast=True：方向预筛是低温判定（首轮 1 次），走 LLM_FAST_MODEL 分流
                result = await graph_support._llm_invoke_with_retry(self.llm, prompt, temperature=0.2, fast=True, max_tokens=800)
                if "确认" in result:
                    state.planner.applicable_directions = remaining
                else:
                    state.planner.applicable_directions = _all
            except Exception:
                state.planner.applicable_directions = remaining
        else:
            state.planner.applicable_directions = _all

        if is_ai_target:
            logger.info("target_domain_ai_detected", ai_directions=ai_dirs)

        # ── 加载跨会话历史经验（从知识库持久化数据恢复）───────────────
        await self._load_session_context(state, target_url)

    def _state_to_messages(self, state: DeepAgentState) -> List:
        from langchain_core.messages import HumanMessage, AIMessage, SystemMessage

        messages = [SystemMessage(content="You are a capable Deep Agent.")]
        for msg in state.messages:
            role = msg.get("role", "")
            content = msg.get("content", "")
            if role == "user":
                messages.append(HumanMessage(content=content))
            elif role == "assistant":
                messages.append(AIMessage(content=content))
        return messages

    def _messages_to_dicts(self, messages: List) -> List[Dict[str, Any]]:
        result = []
        for msg in messages:
            role = "system"
            if hasattr(msg, "type"):
                if msg.type == "human":
                    role = "user"
                elif msg.type == "ai":
                    role = "assistant"
            content = msg.content if hasattr(msg, "content") else str(msg)
            result.append({"role": role, "content": content})
        return result
