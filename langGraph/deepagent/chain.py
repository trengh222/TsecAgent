"""利用链：LLM 主产出，服务端只做校验、合并与渲染。

Planner 每轮在 JSON 里输出 ``chain_updates``::

    [{"id": "chanzhi-rce", "name": "后台模板编辑 → RCE",
      "steps": [{"node": "/admin.php?m=user&f=login 登录页",
                 "kind": "surface", "state": "have",
                 "evidence": "200/9513，表单 account/password"},
                {"node": "管理员会话", "kind": "credential", "state": "missing"},
                {"node": "模板写入点", "kind": "upload", "state": "missing"}],
      "blocked_at": "管理员会话", "next": "注册普通账号后测会员中心越权"}]

服务端职责（见 docs/attack-surface-chain-plan.md 附录 C.4）：

- **三态校验**：``have`` 必须有可追溯证据（已确认漏洞标题 / 资产 desc / existence=real
  的路由）；引用软404 路由或空证据的一律降为 ``unknown`` 并写明原因。
- **合并**：同 id 的链按节点 upsert，状态取更强的一态，不丢 LLM 之前写过的节点。
- **known_chains 兜底**：LLM 没产出链时用离线已知链（带 assumption 标记）补骨架；
  只补不覆盖，来源写 ``known-chain:<product>``。
- **渲染**：planner 提示词用 ``render_prompt``，最终报告用 ``render_md``。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .surface_facts import find_route, route_index

_STATE_RANK = {"have": 2, "missing": 1, "unknown": 0}
_STEP_KINDS = {
    "surface", "entry", "credential", "session", "upload", "file_read", "file_write",
    "rce", "db", "admin", "ssrf", "interact", "verify", "prereq", "sink", "other",
}
_CHAIN_LIMIT = 4
_STEP_LIMIT = 8


# ── 归一 ──────────────────────────────────────────────────────────────────

def _slug(text: str) -> str:
    s = re.sub(r"[^0-9a-zA-Z\u4e00-\u9fff]+", "-", str(text or "")).strip("-").lower()
    return s[:48] or "chain"


def _norm_state(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    return s if s in _STATE_RANK else "unknown"


def _norm_step(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    node = str(raw.get("node") or raw.get("name") or raw.get("desc") or "").strip()
    if not node:
        return None
    kind = str(raw.get("kind") or "other").strip().lower()
    return {
        "node": node[:160],
        "kind": kind if kind in _STEP_KINDS else "other",
        "state": _norm_state(raw.get("state")),
        "evidence": str(raw.get("evidence") or "")[:240],
        "note": str(raw.get("note") or "")[:160],
    }


def _have_is_traceable(
    step: Dict[str, Any],
    surface: Dict[str, Any],
    confirmed: List[Dict[str, Any]],
    assets: List[Dict[str, Any]],
) -> (bool, str):
    ev = str(step.get("evidence") or "").strip()
    if len(ev) < 4:
        return False, "have 缺证据原文"
    low = ev.lower()
    if "confirmed" in low or "已确认" in ev:
        return True, ""
    for c in confirmed or []:
        title = str(c.get("vuln_type") or c.get("title") or c.get("vuln") or "")
        if title and title.lower()[:24] in low:
            return True, ""
    for a in assets or []:
        desc = str(a.get("desc") or "")
        if desc and desc.lower()[:16] in low:
            return True, ""
    for url, route in route_index(surface).items():
        if url in ev:
            if route.get("existence") == "soft":
                return False, f"证据路由 {url} 命中软404兜底页"
            return True, ""
    return False, "证据不可追溯到确认漏洞/资产/真实路由"


def normalize_chain(
    raw: Dict[str, Any],
    surface: Dict[str, Any],
    confirmed: List[Dict[str, Any]],
    assets: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """校验单条 LLM 链；返回归一后的链，完全无效时返回 None。"""
    if not isinstance(raw, dict):
        return None
    steps: List[Dict[str, Any]] = []
    downgraded = 0
    for rs in (raw.get("steps") or [])[:_STEP_LIMIT]:
        st = _norm_step(rs)
        if not st:
            continue
        if st["state"] == "have":
            ok, why = _have_is_traceable(st, surface, confirmed, assets)
            if not ok:
                st["state"] = "unknown"
                st["note"] = (st["note"] + "；" if st["note"] else "") + f"降级: {why}"
                downgraded += 1
        steps.append(st)
    if not steps:
        return None
    name = str(raw.get("name") or raw.get("id") or steps[-1]["node"])[:120]
    blocked = str(raw.get("blocked_at") or "").strip()
    if blocked and not any(blocked[:40] in st["node"] or st["node"][:40] in blocked for st in steps):
        blocked = ""
    return {
        "id": str(raw.get("id") or _slug(name))[:48],
        "name": name,
        "steps": steps,
        "blocked_at": blocked[:160],
        "next": str(raw.get("next") or "")[:200],
        "source": str(raw.get("source") or "llm")[:60],
        "confidence": str(raw.get("confidence") or "medium")[:16],
        "assumption": bool(raw.get("assumption")),
        "downgraded": downgraded,
    }


def _active_incomplete(chains: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """返回「有进展但还没走完、也不曾被卡住」的链（用于"链未走完不开新链"）。

    判定：至少一个节点 have、且仍有非 have 节点、且没有 blocked_at。
    这类链正是"下一步就该推它"，此时另开一条新链通常是把注意力打散。
    """
    for c in chains or []:
        steps = [s for s in (c.get("steps") or []) if isinstance(s, dict)]
        if not steps or str(c.get("blocked_at") or "").strip():
            continue
        have = sum(1 for s in steps if s.get("state") == "have")
        if have and have < len(steps):
            return c
    return None


def apply_updates(
    chains: List[Dict[str, Any]],
    updates: Any,
    surface: Dict[str, Any],
    confirmed: List[Dict[str, Any]],
    assets: List[Dict[str, Any]],
    max_chains: int = _CHAIN_LIMIT,
    defer_new_when_active: bool = True,
) -> Dict[str, Any]:
    """把 LLM 的 chain_updates 合并进已有链。

    ``defer_new_when_active``：已有链"部分完成且未被卡住"时，新链延后
    （计入 ``deferred``，而不是 ``rejected``），避免同一轮把注意力摊到
    多条半成品链上。
    """
    out = [dict(c) for c in (chains or []) if isinstance(c, dict)]
    accepted = rejected = downgraded = deferred = 0
    if not isinstance(updates, list):
        return {"chains": out, "accepted": 0, "rejected": 0,
                "downgraded": 0, "deferred": 0}

    for raw in updates[: max_chains + 2]:
        new = normalize_chain(raw, surface, confirmed, assets)
        if not new:
            rejected += 1
            continue
        downgraded += int(new.pop("downgraded", 0))
        idx = next((i for i, c in enumerate(out) if c.get("id") == new["id"]), -1)
        if idx < 0:
            if defer_new_when_active and _active_incomplete(out):
                deferred += 1
                continue
            if len(out) >= max_chains:
                rejected += 1
                continue
            out.append(new)
            accepted += 1
            continue
        old = out[idx]
        merged = _merge_steps(old.get("steps") or [], new["steps"])
        old.update({
            "name": new.get("name") or old.get("name"),
            "steps": merged,
            "blocked_at": new.get("blocked_at") or old.get("blocked_at") or "",
            "next": new.get("next") or old.get("next") or "",
            "confidence": new.get("confidence") or old.get("confidence") or "medium",
            "source": new.get("source") or old.get("source") or "llm",
        })
        accepted += 1
    return {"chains": out, "accepted": accepted, "rejected": rejected,
            "downgraded": downgraded, "deferred": deferred}


def _merge_steps(old: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = [dict(s) for s in (old or []) if isinstance(s, dict)]
    for st in new or []:
        idx = next((i for i, o in enumerate(out)
                    if _same_node(str(o.get("node") or ""), st["node"])), -1)
        if idx < 0:
            out.append(st)
            continue
        cur = out[idx]
        if _STATE_RANK[st["state"]] >= _STATE_RANK.get(str(cur.get("state")), 0):
            cur["state"] = st["state"]
        if len(str(st.get("evidence") or "")) >= len(str(cur.get("evidence") or "")):
            cur["evidence"] = st.get("evidence") or ""
        if st.get("note"):
            cur["note"] = st["note"]
        if st.get("kind") and st["kind"] != "other":
            cur["kind"] = st["kind"]
    return out[:_STEP_LIMIT]


def _same_node(a: str, b: str) -> bool:
    a, b = a.strip().lower(), b.strip().lower()
    if not a or not b:
        return False
    return a == b or a[:40] in b or b[:40] in a


# ── 已知链兜底 ────────────────────────────────────────────────────────────

def merge_known(
    chains: List[Dict[str, Any]],
    product: str,
    version: str = "",
    max_chains: int = _CHAIN_LIMIT,
    limit: int = 2,
) -> List[Dict[str, Any]]:
    """用离线 known-chains 给 LLM 链补骨架（只补不覆盖）。"""
    out = [dict(c) for c in (chains or []) if isinstance(c, dict)]
    if not product or len(out) >= max_chains:
        return out
    try:
        from .knowledge.known_chains import lookup
        data = lookup(product, version or "", limit=limit)
    except Exception:
        return out
    for kc in (data.get("chains") or [])[:limit]:
        if not isinstance(kc, dict):
            continue
        name = str(kc.get("name") or "").strip()
        if not name:
            continue
        if any(_same_node(name, str(c.get("name") or "")) for c in out):
            continue
        if len(out) >= max_chains:
            break
        steps: List[Dict[str, Any]] = []
        for label, kind, text in (
            ("前置", "prereq", kc.get("prereq")),
            ("入口", "entry", kc.get("entry")),
            ("结果", "sink", kc.get("sink")),
        ):
            val = str(text or "").strip()
            if val:
                steps.append({
                    "node": val[:160], "kind": kind, "state": "unknown",
                    "evidence": "", "note": f"{label}（known-chain 骨架，未验证）",
                })
        out.append({
            "id": _slug("known-" + product + "-" + name)[:48],
            "name": name[:120],
            "steps": steps[:_STEP_LIMIT],
            "blocked_at": "",
            "next": "验证入口是否可达，再从已知链里找到可复用的前提",
            "source": f"known-chain:{product}"[:60],
            "confidence": str(kc.get("confidence") or "low")[:16],
            "assumption": True,
        })
    return out


def fallback_chains(
    surface: Dict[str, Any],
    confirmed: List[Dict[str, Any]],
    product: str = "",
    max_chains: int = 2,
) -> List[Dict[str, Any]]:
    """LLM 一条链都没给出时的最小兜底（从事实出发，不编造）。"""
    out: List[Dict[str, Any]] = []
    for v in (confirmed or [])[:max_chains]:
        title = str(v.get("vuln_type") or v.get("title") or "已确认漏洞")[:80]
        proof = str(v.get("proof_brief") or v.get("evidence") or "见确认记录")[:200]
        out.append({
            "id": _slug("confirmed-" + title),
            "name": f"{title}（已确认，待扩展为完整利用链）",
            "steps": [{
                "node": title, "kind": "sink", "state": "have",
                "evidence": proof, "note": "来自 confirmed_vulns",
            }],
            "blocked_at": "", "next": "评估该漏洞能拿到什么（凭据/文件/命令），再向后利用",
            "source": "fallback:confirmed", "confidence": "high", "assumption": False,
        })
    if not out and surface and (surface.get("routes") or []):
        real = [r for r in surface["routes"] if r.get("existence") == "real"][:3]
        if real:
            out.append({
                "id": "fallback-surface",
                "name": "枚举入口 → 参数/认证测试 → 待确认",
                "steps": [{
                    "node": f"{r.get('method')} {r.get('url')}",
                    "kind": "surface", "state": "have",
                    "evidence": f"{r.get('status')}/{r.get('size')}", "note": "真实路由",
                } for r in real],
                "blocked_at": "", "next": "对真实入口做参数探测与认证面测试",
                "source": "fallback:surface", "confidence": "low", "assumption": True,
            })
    return out[:max_chains]


# ── 渲染 ──────────────────────────────────────────────────────────────────

def _state_mark(state: str) -> str:
    return {"have": "[have]", "missing": "[missing]"}.get(state, "[unknown]")


def render_prompt(chains: List[Dict[str, Any]], max_chars: int = 1500) -> str:
    chains = [c for c in (chains or []) if isinstance(c, dict) and c.get("steps")]
    if not chains:
        return ""
    lines = ["", "━━━ 利用链（你自己维护的结构化链；state=have 必须有可追溯证据；"
                 "卡点写 blocked_at，下一步写 next）━━━"]
    for i, c in enumerate(chains[:_CHAIN_LIMIT], 1):
        src = str(c.get("source") or "llm")
        # 已知链只是一条“待验证假设”，必须在提示词里显式标注，
        # 否则模型会把 known-chains 的骨架当成已确认事实写进报告。
        hyp = "（假设·未验证，不计入已确认）" if c.get("assumption") else ""
        lines.append(f"{i}. [{src}]{hyp} {str(c.get('name'))[:100]}（置信度 {c.get('confidence', '?')}）")
        for s in (c.get("steps") or [])[:_STEP_LIMIT]:
            ev = f" — 证据: {str(s.get('evidence'))[:90]}" if s.get("evidence") else ""
            lines.append(f"   {_state_mark(str(s.get('state')))} {str(s.get('node'))[:110]}{ev}")
        if c.get("blocked_at"):
            lines.append(f"   卡点: {str(c.get('blocked_at'))[:110]}")
        if c.get("next"):
            lines.append(f"   下一跳: {str(c.get('next'))[:120]}")
    text = "\n".join(lines) + "\n"
    return text[:max_chars]


def render_md(chains: List[Dict[str, Any]], max_chars: int = 2600) -> str:
    chains = [c for c in (chains or []) if isinstance(c, dict) and c.get("steps")]
    if not chains:
        return "（本轮未形成可用利用链）"
    out: List[str] = []
    for i, c in enumerate(chains[:_CHAIN_LIMIT], 1):
        _has_missing = any(str(s.get("state")) == "missing" for s in c.get("steps") or [])
        _has_unknown = any(str(s.get("state")) == "unknown" for s in c.get("steps") or [])
        if c.get("suspended") and c.get("blocked_at"):
            # 等用户回答的链不写"受阻"（那读起来像失败）：挂起，回答后从卡点继续。
            _qids = [str(x) for x in (c.get("suspended_qids") or []) if x]
            status = ("⏸ 挂起（等 " + "/".join(_qids[:3]) + " 的回答）") if _qids else \
                     "⏸ 挂起（等你回答）"
        else:
            status = "受阻" if c.get("blocked_at") else (
                "待补前提" if _has_missing else ("待验证" if _has_unknown else "已成立"))
        out.append(f"{i}. **{str(c.get('name'))[:100]}**（来源：{c.get('source', 'llm')}；"
                   f"置信度：{c.get('confidence', '?')}；状态：{status}）")
        for s in (c.get("steps") or [])[:_STEP_LIMIT]:
            mark = {"have": "✅ 已有", "missing": "❌ 缺失"}.get(str(s.get("state")), "❔ 未验证")
            out.append(f"   - {mark}：{str(s.get('node'))[:120]}")
            if s.get("evidence"):
                out.append(f"     证据：{str(s['evidence'])[:160]}")
        if c.get("blocked_at"):
            out.append(f"   - 卡点：{str(c['blocked_at'])[:160]}")
        if c.get("next"):
            out.append(f"   - 下一步：{str(c['next'])[:160]}")
    text = "\n".join(out)
    return text[:max_chars]


def summary(chains: List[Dict[str, Any]]) -> Dict[str, int]:
    chains = [c for c in (chains or []) if isinstance(c, dict) and c.get("steps")]
    have = missing = 0
    for c in chains:
        for s in c.get("steps") or []:
            if s.get("state") == "have":
                have += 1
            elif s.get("state") == "missing":
                missing += 1
    return {
        "chains": len(chains),
        "have": have,
        "missing": missing,
        "blocked": sum(1 for c in chains if c.get("blocked_at")),
    }


def mark_suspended(chains: List[Dict[str, Any]], qids: Optional[List[str]] = None) -> int:
    """把"有卡点、且正在等用户回答"的链标成挂起，返回标记条数。

    挂起 ≠ 受阻：它表示"这次运行先停在这里，用户回答后从 blocked_at 继续"，
    报告和前端都按这个语义展示（实现见 §26 之后的"卡点不结束会话"改造）。
    """
    _q = [str(x) for x in (qids or []) if x]
    n = 0
    for c in chains or []:
        if not isinstance(c, dict):
            continue
        if not str(c.get("blocked_at") or "").strip():
            continue
        c["suspended"] = True
        c["suspended_qids"] = _q[:3]
        n += 1
    return n


def blocked_lines(chains: List[Dict[str, Any]]) -> List[str]:
    """卡点清单（报告/提问用户都用它，避免同一句话各写一份）。"""
    out: List[str] = []
    for c in chains or []:
        if not isinstance(c, dict):
            continue
        node = str(c.get("blocked_at") or "").strip()
        nxt = str(c.get("next") or "").strip()
        if not node:
            missing = [str(s.get("node")) for s in (c.get("steps") or [])
                       if str(s.get("state")) == "missing"]
            if not missing:
                continue
            node = missing[0]
        out.append(f"{str(c.get('name'))[:60]}：卡在「{node[:60]}」"
                   + (f"，下一步 {nxt[:80]}" if nxt else ""))
    return out[:6]


# ── 链自动推进（P0，Layer 2a）─────────────────────────────────────────────
# 事故（2026-12-05，24868 无线索跑）：cred_spray 命中 admin/12345、后台会话
# 也验证通过了，但 planner 没有把"后台文件读取"这条链的下一步排成任务，
# 整轮停在 rounds_exhausted。规则：拿到会话后，按链的 next/blocked_at 直接
# 生成确定性 confirm_* 任务（不依赖模型临场发挥）。

_FILE_STEP_HINTS = ("file", "download", "theme", "path", "read", "读取", "下载",
                    "模板", "导出", "备份", "export", "backup")
_UPLOAD_STEP_HINTS = ("upload", "template", "write", "上传", "写入", "webshell",
                      "getshell", "install")
_FILE_PARAMS = ("theme", "path", "file", "template", "name", "src", "url", "page")


def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _origin_of(url: str) -> str:
    m = re.match(r"^(https?://[^/]+)", str(url or ""), re.I)
    return m.group(1) if m else ""


def _origin_from_goal(goal: str) -> str:
    m = re.search(r"https?://[^\s'\"<>)\]]+", str(goal or ""))
    return _origin_of(m.group(0)) if m else ""


def _planner_routes(planner: Any) -> List[str]:
    """候选路由：surface.routes + facts 里的 endpoint（都可能是相对路径）。"""
    urls: List[str] = []
    surface = _attr(planner, "surface", {}) or {}
    for r in (surface.get("routes") or []) if isinstance(surface, dict) else []:
        u = str((r or {}).get("url") or "")
        if u and u not in urls:
            urls.append(u)
    try:  # 事实层补充（按当前会话/目标隔离）
        from . import caido_facts as _cf
        for f in _cf.for_session().all("endpoint"):
            v = f.value if isinstance(f.value, dict) else {}
            u = str(v.get("url") or "")
            if u and u not in urls:
                urls.append(u)
    except Exception:  # noqa: BLE001
        pass
    return urls


def _file_candidates(planner: Any, goal: str = "", limit: int = 2,
                     chain_text: str = "") -> List[str]:
    scored: List[tuple] = []
    origin = _origin_from_goal(goal)
    # 链描述里的入口优先（known-chains 的 entry 才是真正可打的下载/主题口，
    # surface 路由往往只有后台首页里的 editTemplate 之类，实测会挑错）。
    for u in _urls_in_text(chain_text):
        low = u.lower()
        s = 8
        if "downloadtheme" in low or "theme=" in low:
            s += 6
        full = u if u.lower().startswith("http") else (origin + u if origin and u.startswith("/") else u)
        scored.append((s, full))
    for u in _planner_routes(planner):
        low = u.lower()
        s = 0
        if "downloadtheme" in low or "theme=" in low:
            s += 5
        if "f=download" in low or "f=read" in low or "download" in low:
            s += 3
        if "file" in low:
            s += 1
        if s:
            scored.append((s, u))
    scored.sort(key=lambda x: -x[0])
    out: List[str] = []
    for _, u in scored:
        full = u if u.lower().startswith("http") else (origin + u if origin and u.startswith("/") else u)
        if full and full not in out:
            out.append(full)
    return out[:limit]


def _urls_in_text(text: str) -> List[str]:
    """从链描述里抠出可打的路径（known-chains 的 entry 常常只写在文本里）。

    踩坑：蝉知链的 entry `/admin.php?m=ui&f=downloadtheme` 只出现在
    `chain["entry"]`，而 surface 是归一化的 6 条路由，`_file_candidates`
    从 routes 里挑不到 → 链自动推进没有任务可派（2026-12-05 实测）。
    """
    out: List[str] = []
    try:
        for m in re.finditer(r"(/[A-Za-z0-9_./-]+\.php(?:\?[^\s\"'<>]+)?)", str(text or "")):
            u = m.group(1)
            if u and u not in out:
                out.append(u)
    except Exception:  # noqa: BLE001
        pass
    return out[:4]


def _params_of(url: str) -> List[str]:
    try:
        from urllib.parse import parse_qs, urlsplit
        keys = list(parse_qs(urlsplit(url).query).keys())
    except Exception:  # noqa: BLE001
        keys = []
    out = [k for k in keys if k.lower() in _FILE_PARAMS]
    return out or ["theme", "path"]


def _session_of(planner: Any) -> str:
    return str(_attr(planner, "auth_session", "") or "")


def next_tasks(planner: Any, product: str = "", goal: str = "") -> List[Dict[str, Any]]:
    """链上下一步 → 确定性任务（confirm_file_read / enumerate_actions / confirm_upload）。

    只在"已有认证会话"时推进文件读取/上传类步骤；没有会话时返回空，交给 planner。
    """
    if planner is None:
        return []
    chains = [c for c in (_attr(planner, "chains", []) or []) if isinstance(c, dict)]
    if not chains:
        return []

    def _chain_score(c: Dict[str, Any]) -> int:
        blob = " ".join([
            str(c.get("name") or ""), str(c.get("blocked_at") or ""),
            str(c.get("next") or ""), str(c.get("entry") or ""),
        ] + [str(s.get("node") or "") + " " + str(s.get("kind") or "")
             for s in (c.get("steps") or []) if isinstance(s, dict)]).lower()
        score = 0
        if any(k in blob for k in ("downloadtheme", "theme=", "主题下载", "读文件", "file_read")):
            score += 6
        if any(k in blob for k in ("download", "f=read", "读取", "下载")):
            score += 3
        if c.get("status") not in ("done", "blocked") and not c.get("blocked_by_prereq"):
            score += 1
        return score

    chain = max(chains, key=_chain_score)
    if _chain_score(chain) <= 0:
        chain = _active_incomplete(chains) or chains[0]
    if not isinstance(chain, dict):
        return []
    session = _session_of(planner)
    if not session:
        return []

    text = " ".join([
        str(chain.get("name") or ""),
        str(chain.get("blocked_at") or ""),
        str(chain.get("next") or ""),
        str(chain.get("entry") or ""),
    ] + [str(s.get("node") or "") + " " + str(s.get("note") or "")
         for s in (chain.get("steps") or []) if isinstance(s, dict)]).lower()
    kinds = {str(s.get("kind") or "") for s in (chain.get("steps") or []) if isinstance(s, dict)}
    has_upload_kind = "upload" in kinds
    has_file_kind = "file_read" in kinds
    wants_upload = has_upload_kind
    wants_file = has_file_kind or (not has_upload_kind and any(k in text for k in _FILE_STEP_HINTS))

    tasks: List[Dict[str, Any]] = []
    # 文件读取优先：链里往往同时有"上传写 webshell"和"主题/文件读取"两步，
    # 先跑上传是错的方向（2026-12-05 本地 28935：链卡在后台会话，却选了
    # enumerate_actions+confirm_upload，theme 读 flag 一次没试）。
    if wants_file or (not has_upload_kind and any(k in text for k in _FILE_STEP_HINTS)):
        origin = _origin_from_goal(goal)
        cands = _file_candidates(planner, goal=goal, limit=2, chain_text=text)
        if not cands:
            # 路由里没有下载/主题入口时，退回链描述里的 entry
            cands = [u for u in _urls_in_text(text)
                     if any(k in u.lower() for k in ("download", "theme", "file", "read"))]
            cands = [(origin + u if origin and u.startswith("/") else u) for u in cands][:2]
        for url in cands:
            _params = list(_params_of(url))
            for _up in (getattr(planner, "untried_params", None) or []):
                if _up and _up not in _params:
                    _params.append(str(_up))
            for param in _params[:2]:
                tasks.append({
                    "tool": "confirm_file_read",
                    "arguments": {"url": url, "param": param, "value": "/flag",
                                  "session": session},
                    "description": (f"链自动推进：{str(chain.get('name'))[:40]} 卡在"
                                    f"「{str(chain.get('blocked_at') or '文件读取')[:30]}」，"
                                    f"用已建立的会话确认 {param} 参数是否读到 /flag"),
                    "source": "chain_auto_advance",
                })
        if tasks:
            return tasks[:2]

    if wants_upload or any(k in text for k in _UPLOAD_STEP_HINTS):
        origin = _origin_from_goal(goal)
        if origin:
            tasks.append({
                "tool": "enumerate_actions",
                "arguments": {"url": origin + "/", "session": session},
                "description": "链自动推进：枚举后台可用动作，找上传/模板写入点",
                "source": "chain_auto_advance",
            })
            tasks.append({
                "tool": "confirm_upload",
                "arguments": {"url": origin + "/admin.php", "session": session},
                "description": "链自动推进：确认上传点是否接受文件（弱证据，仅作 PoC 起点）",
                "source": "chain_auto_advance",
            })
    return tasks[:2]


# ── 凭据/会话到手后的链推进（服务端确定性）────────────────────────────────

_IDENTITY_STEP_KINDS = {"credential", "session", "auth", "admin", "prereq"}
_IDENTITY_HINTS = ("会话", "登录", "凭据", "认证", "后台", "admin", "credential", "session", "auth")


def advance_by_session(chains, *, session="", evidence=""):
    """把 blocked_at 指向的身份类节点标 ``have`` 并清空 ``blocked_at``。

    LLM 每轮都会重新输出"卡在后台会话"的 blocked_at；即使 cred_spray 已命中、
    服务端已建立会话，模型仍照抄旧链，reflector 便判 blocked_by_user 提前收尾
    （2026-12-06 chanzhi-nohint 实测）。这里由服务端在凭据/会话到手后确定性推进。
    """
    advanced: List[str] = []
    ev_text = evidence or ("凭据/会话已获得" + (f"（session={session}）" if session else ""))
    for ch in chains or []:
        if not isinstance(ch, dict):
            continue
        blocked = str(ch.get("blocked_at") or "").strip()
        if not blocked:
            continue
        steps = [s for s in (ch.get("steps") or []) if isinstance(s, dict)]
        idx = None
        for i, s in enumerate(steps):
            node = str(s.get("node") or "")
            if node and (node == blocked or blocked in node or node in blocked):
                idx = i
                break
        hit = idx is not None and str(steps[idx].get("kind") or "") in _IDENTITY_STEP_KINDS
        if not hit:
            low = blocked.lower()
            hit = any(k in blocked or k in low for k in _IDENTITY_HINTS)
        if not hit:
            continue
        if idx is not None:
            st = steps[idx]
            st["state"] = "have"
            ev = st.get("evidence")
            if isinstance(ev, list):
                ev.append(ev_text)
            elif ev:
                st["evidence"] = [ev, ev_text]
            else:
                st["evidence"] = [ev_text]
        ch["blocked_at"] = ""
        nxt = ""
        for s in (steps[idx + 1:] if idx is not None else steps):
            if str(s.get("state") or "") in ("missing", "unknown"):
                nxt = "推进：" + str(s.get("node") or "")
                break
        ch["next"] = nxt
        ch["advanced_by"] = "server-session"
        advanced.append(str(ch.get("id") or ""))
    return advanced


# ── 凭据/会话到手后的链推进（服务端确定性）────────────────────────────────

_IDENTITY_STEP_KINDS = {"credential", "session", "auth", "admin", "prereq"}
_IDENTITY_HINTS = ("会话", "登录", "凭据", "认证", "后台", "admin", "credential", "session", "auth")


def advance_by_session(chains, *, session="", evidence=""):
    """把 blocked_at 指向的身份类节点标 ``have`` 并清空 ``blocked_at``。

    LLM 每轮都会重新输出"卡在后台会话"的 blocked_at；即使 cred_spray 已命中、
    服务端已建立会话，模型仍照抄旧链，reflector 便判 blocked_by_user 提前收尾
    （2026-12-06 chanzhi-nohint 实测）。这里由服务端在凭据/会话到手后确定性推进。
    """
    advanced: List[str] = []
    ev_text = evidence or ("凭据/会话已获得" + (f"（session={session}）" if session else ""))
    for ch in chains or []:
        if not isinstance(ch, dict):
            continue
        blocked = str(ch.get("blocked_at") or "").strip()
        if not blocked:
            continue
        steps = [s for s in (ch.get("steps") or []) if isinstance(s, dict)]
        idx = None
        for i, s in enumerate(steps):
            node = str(s.get("node") or "")
            if node and (node == blocked or blocked in node or node in blocked):
                idx = i
                break
        hit = idx is not None and str(steps[idx].get("kind") or "") in _IDENTITY_STEP_KINDS
        if not hit:
            low = blocked.lower()
            hit = any(k in blocked or k in low for k in _IDENTITY_HINTS)
        if not hit:
            continue
        if idx is not None:
            st = steps[idx]
            st["state"] = "have"
            ev = st.get("evidence")
            if isinstance(ev, list):
                ev.append(ev_text)
            elif ev:
                st["evidence"] = [ev, ev_text]
            else:
                st["evidence"] = [ev_text]
        ch["blocked_at"] = ""
        nxt = ""
        for s in (steps[idx + 1:] if idx is not None else steps):
            if str(s.get("state") or "") in ("missing", "unknown"):
                nxt = "推进：" + str(s.get("node") or "")
                break
        ch["next"] = nxt
        ch["advanced_by"] = "server-session"
        advanced.append(str(ch.get("id") or ""))
    return advanced
