"""利用链：LLM 主产出，服务端只做校验、合并与渲染。

Planner 每轮在 JSON 里输出 ``chain_updates``::

    [{"id": "chain-1", "name": "后台模板编辑 → RCE",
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
from typing import Any, Dict, List, Optional, Sequence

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

_READ_STEP_HINTS = ("file", "download", "read", "export", "path", "template",
                    "attachment", "backup", "log", "include", "fetch", "preview",
                    "读取", "下载", "读文件", "文件", "导出", "备份", "附件")
_UPLOAD_STEP_HINTS = ("upload", "write", "save", "import", "edit", "update",
                      "上传", "写入", "导入", "编辑", "保存", "getshell", "webshell")
_EXEC_STEP_HINTS = ("exec", "cmd", "command", "ping", "system", "eval", "shell",
                    "命令", "执行")
_FILE_PARAMS = ("file", "path", "theme", "template", "name", "src", "url", "page",
                "filename", "target", "download", "attachment", "dir")


def _read_hint(text):
    """读取类关键词命中。短词 log 用词边界，避免 login 被当成日志读取。"""
    low = str(text or "").lower()
    for k in _READ_STEP_HINTS:
        if k == "log":
            if re.search(r"(?<![a-z0-9])log(?![a-z0-9])", low):
                return True
        elif k in low:
            return True
    return False


# 按 URL/参数词的语义给动作分类：read/upload/exec/write，认不出返回空。
# 只依赖通用 Web 词汇（download/read/upload/exec...），不含产品名。
def classify_action(url, params=(), method="GET"):
    blob = (str(url or "") + " " + " ".join(str(p or "") for p in (params or []))).lower()
    if any(k in blob for k in _EXEC_STEP_HINTS):
        return "exec"
    if any(k in blob for k in _UPLOAD_STEP_HINTS):
        return "upload"
    if _read_hint(blob):
        return "read"
    if str(method or "").upper() in ("POST", "PUT", "PATCH"):
        return "write"
    return ""


# 探测取值：优先用目标里显式给出的路径，其次按 flag 痕迹推断，最后通用路径。
def probe_values(goal=""):
    g = str(goal or "")
    vals = []
    for m in re.finditer(r"(?<![:/\w])/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", g):
        u = m.group(0)
        if u.startswith("//") or u.lower().startswith("/http"):
            continue
        if u not in vals:
            vals.append(u)
    if not vals and re.search(r"flag", g, re.I):
        vals.append("/flag")
    if not vals:
        vals = ["/etc/passwd", "/etc/hosts"]
    return vals[:3]


# 从 surface 的路由/表单推导可打动作（read/upload/write/exec），去重。
def surface_actions(planner):
    surface = _attr(planner, "surface", {}) or {}
    if not isinstance(surface, dict):
        return []
    out = []
    for r in (surface.get("routes") or []):
        if not isinstance(r, dict):
            continue
        url = str(r.get("url") or "")
        if not url:
            continue
        params = _params_of(url)
        kind = classify_action(url, params, str(r.get("method") or "GET"))
        if kind in ("read", "upload", "exec"):
            out.append({"kind": kind, "url": url, "params": params, "source": "route"})
    for f in (surface.get("forms") or []):
        if not isinstance(f, dict):
            continue
        url = str(f.get("action") or f.get("url") or "")
        raw_fields = f.get("fields") or f.get("params") or []
        params = [str(x.get("name") if isinstance(x, dict) else x or "")
                  for x in raw_fields if (isinstance(x, dict) and x.get("name")) or isinstance(x, str)]
        params = [p for p in params if p]
        kind = classify_action(url, params, str(f.get("method") or "POST"))
        if kind in ("read", "upload", "write", "exec"):
            out.append({"kind": kind, "url": url, "params": params, "source": "form"})
    seen = set()
    uniq = []
    for a in out:
        key = (a["kind"], a["url"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(a)
    return uniq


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


def _file_candidates(planner, goal="", limit=2, chain_text=""):
    # 读取类候选 URL：链描述里的入口优先，其次 surface 路由，按通用关键词打分。
    scored = []
    origin = _origin_from_goal(goal)

    def _score_url(u):
        low = u.lower()
        sc = sum(1 for k in _READ_STEP_HINTS if k != "log" and k in low)
        if re.search(r"(?<![a-z0-9])log(?![a-z0-9])", low):
            sc += 1
        return sc

    for u in _urls_in_text(chain_text):
        full = u if u.lower().startswith("http") else (origin + u if origin and u.startswith("/") else u)
        if _score_url(u):
            scored.append((6 + _score_url(u), full))
    for u in _planner_routes(planner):
        sc = _score_url(u)
        if sc:
            full = u if u.lower().startswith("http") else (origin + u if origin and u.startswith("/") else u)
            scored.append((sc, full))
    scored.sort(key=lambda x: -x[0])
    out = []
    for _, u in scored:
        if u and u not in out:
            out.append(u)
    return out[:limit]


def _urls_in_text(text):
    # 从链描述里抠出可打的路径（已知链的 entry 常常只写在文本里）。
    out = []
    try:
        for m in re.finditer(r"(/[A-Za-z0-9_./-]+(?:\?[^\s\"'<>]+)?)", str(text or "")):
            u = m.group(1).rstrip(".,;:)]")
            if u and u not in out:
                out.append(u)
    except Exception:
        pass
    return out[:4]


def _params_of(url):
    # URL 查询串里与文件/路径相关的参数名（没有就返回空，调用方自行兜底）。
    try:
        from urllib.parse import parse_qs, urlsplit
        keys = list(parse_qs(urlsplit(url).query).keys())
    except Exception:
        keys = []
    return [k for k in keys if k.lower() in _FILE_PARAMS]


def _session_of(planner: Any) -> str:
    return str(_attr(planner, "auth_session", "") or "")


def _finding_rows(planner: Any):
    """planner.findings / confirmed_vulns 归一成 dict 列表（两者都可能是 list 或 dict）。"""
    rows = []
    for attr in ("findings", "confirmed_vulns"):
        raw = getattr(planner, attr, None)
        items = list(raw.values()) if isinstance(raw, dict) else list(raw or [])
        for f in items:
            if isinstance(f, dict):
                rows.append(f)
    return rows


# 漏洞类 → 确定性确证工具。finding/confirmed_vulns 里只有“怀疑/弱证据”时，
# 下一步不是再让 LLM 猜，而是直接调对应 confirm_*；判据在 confirm.py 内。
_VULN_ALIASES = (
    ("sql注入", "sqli"), ("sql", "sqli"), ("sqli", "sqli"),
    ("ssrf", "ssrf"), ("xxe", "xxe"),
    ("命令注入", "cmdi"), ("cmdi", "cmdi"),
    ("ssti", "ssti"), ("模板注入", "ssti"),
    ("越权", "idor"), ("idor", "idor"),
    ("jwt", "jwt"),
    ("上传", "upload"), ("upload", "upload"),
)
_CONFIRM_BY_CLASS = {
    "sqli": "confirm_sqli", "ssrf": "confirm_ssrf", "xxe": "confirm_xxe",
    "cmdi": "confirm_cmdi", "ssti": "confirm_ssti", "idor": "confirm_idor",
}


def _vuln_class(text: Any) -> str:
    blob = str(text or "").lower()
    if "java" in blob and ("反序列化" in blob or "deserialize" in blob or "deser" in blob):
        return "java_deser"
    if "反序列化" in blob or "deser" in blob or "unserialize" in blob:
        return "deser"
    for alias, cls in _VULN_ALIASES:
        if alias in blob:
            return cls
    return ""


def _first_action(planner: Any, kinds: Sequence[str]) -> Dict[str, Any]:
    for action in surface_actions(planner):
        if str(action.get("kind") or "") in kinds and action.get("url"):
            return action
    return {}


def vuln_advance_tasks(planner: Any, goal: str = "") -> List[Dict[str, Any]]:
    """已发现的漏洞类 → 对应的确定性确证任务（SQli/SSRF/XXE/命令注入/SSTI/越权/上传）。

    只有拿到 url/param 才排任务；没有入口就不猜。Java 反序列化没有可用构造器时
    只排 ``gadget_scan(language="java")``，让源码给出 gadget 类/依赖/sink 证据。

    抑制重复：同一 ``类|url|param`` 最多下发 2 次（``planner.vuln_advance_counts``）。
    否则每轮都会把同一条 confirm_* 插到队首，几十秒一次白耗轮次——2026-12-14 的
    CMS 靶场实测就是空参数 ``confirm_sqli`` 反复注入，5 轮预算被耗光。
    """
    pl = planner
    session = str(_attr(pl, "auth_session", "") or "")
    if not session:
        return []
    origin = _origin_from_goal(goal or str(_attr(pl, "target", "") or ""))
    counts = getattr(pl, "vuln_advance_counts", None)
    if not isinstance(counts, dict):
        counts = {}
    tasks: List[Dict[str, Any]] = []
    for fnd in _finding_rows(pl):
        status = str(fnd.get("status") or "").upper()
        if status in ("CONFIRMED", "REFUTED"):
            continue
        cls = _vuln_class(fnd.get("vuln_type") or fnd.get("vuln") or fnd.get("title"))
        if not cls:
            continue
        url = str(fnd.get("url") or "")
        param = str(fnd.get("param") or "")
        if not url:
            action = _first_action(pl, ("read", "write", "exec", "upload"))
            url = str(action.get("url") or "")
            param = param or ";".join(action.get("params") or [])
        if url and not url.lower().startswith("http") and origin and url.startswith("/"):
            url = origin + url
        if not param and url:
            param = next(iter(_params_of(url)), "")

        if cls in ("java_deser", "deser"):
            # PHP 反序列化走 DeserAgent；Java 走源码扫描（无源码就不排任务）。
            if cls == "java_deser":
                root = str(_attr(pl, "gadget_scan_root", "") or "")
                if root and not _attr(pl, "gadget_scan_requested", False):
                    tasks.append({
                        "tool": "gadget_scan",
                        "arguments": {"root": root, "language": "java", "limit": 8},
                        "description": "链自动推进：Java 反序列化缺 gadget，扫源码/依赖找 readObject→sink",
                        "source": "chain_auto_advance",
                    })
            continue
        if cls == "upload":
            key = f"upload|{url}|"
            if not url or int(counts.get(key, 0)) >= 2:
                continue
            counts[key] = int(counts.get(key, 0)) + 1
            tasks.append({
                "tool": "confirm_upload",
                "arguments": {"url": url, "session": session},
                "description": f"链自动推进：确认 {url} 是否接受上传（弱证据，PoC 起点）",
                "source": "chain_auto_advance",
            })
            continue
        tool = _CONFIRM_BY_CLASS.get(cls, "")
        # 没有参数就没有“可打的入口”，排了也只是空跑（confirm_sqli 需要 param）。
        if not tool or not url or not param:
            continue
        key = f"{cls}|{url}|{param}"
        if int(counts.get(key, 0)) >= 2:
            continue
        if _is_refuted(pl, url, param, ""):
            continue
        counts[key] = int(counts.get(key, 0)) + 1
        args: Dict[str, Any] = {"url": url, "session": session}
        args["param"] = param
        if cls == "idor":
            args["session_auth"] = session
            args["session_anon"] = str(_attr(pl, "anon_session", "") or "")
        tasks.append({
            "tool": tool,
            "arguments": args,
            "description": (f"链自动推进：{str(fnd.get('vuln_type') or cls)} 的候选入口 "
                            f"{url}，用 {tool} 拿确定性证据"),
            "source": "chain_auto_advance",
        })
        if len(tasks) >= 2:
            break
    try:
        pl.vuln_advance_counts = counts
    except Exception:  # noqa: BLE001
        pass
    return tasks[:2]


def handoff_tasks(planner: Any, goal: str = "") -> List[Dict[str, Any]]:
    """消费子代理写的 pending handoffs：有入口（url/param）的转成确定性任务。

    - url+param → 对应 confirm_*（upload 例外只需 url）；
    - 纯源码线索先用 handoffs.derive_endpoint 从 source_audit（actions/deser/sinks）
      与证据片段推入口/参数，推不出的保持 pending，留给对应代理/root 读；
    - java_deser 且有源码根 → gadget_scan(language="java")；
    下发即标记 status="scheduled"，避免每轮重复排队。
    """
    if planner is None:
        return []
    try:
        from .subagents import handoffs as _ho
    except Exception:  # noqa: BLE001
        return []
    rows = _ho.pending(planner)
    if not rows:
        return []
    session = str(_attr(planner, "auth_session", "") or "")
    origin = _origin_from_goal(goal or str(_attr(planner, "target", "") or ""))
    counts = getattr(planner, "vuln_advance_counts", None)
    if not isinstance(counts, dict):
        counts = {}
    tasks: List[Dict[str, Any]] = []
    for h in rows:
        if len(tasks) >= 2:
            break
        if not isinstance(h, dict):
            continue
        cls = str(h.get("vuln_class") or "").strip().lower()
        if str(h.get("to") or "").strip().lower() == "rce":
            # RCE 升级链由独立的 RceAgent 统一消费（cmdi/webshell/其它漏洞升级）；
            # 链不替它排 confirm_cmdi，否则会把它写的 handoff 提前标成 scheduled。
            continue
        try:
            _ho.derive_endpoint(planner, h)
        except Exception:  # noqa: BLE001
            pass
        url = str(h.get("url") or "")
        param = str(h.get("param") or "")
        if url and not url.lower().startswith("http") and origin and url.startswith("/"):
            url = origin + url
            try:
                h["url"] = url
            except Exception:  # noqa: BLE001
                pass
        if cls == "java_deser":
            root = str(_attr(planner, "gadget_scan_root", "") or "")
            if root and not _attr(planner, "gadget_scan_requested", False):
                tasks.append({
                    "tool": "gadget_scan",
                    "arguments": {"root": root, "language": "java", "limit": 8},
                    "description": f"handoff {h.get('id')}：Java 反序列化线索 → 扫源码/依赖",
                    "source": "handoff",
                })
                _ho.mark(planner, str(h.get("id") or ""), "scheduled")
            continue
        tool = _CONFIRM_BY_CLASS.get(cls, "")
        if cls == "upload":
            tool = "confirm_upload"
        if not tool or not url:
            continue
        if tool != "confirm_upload" and not param:
            continue
        if not session and tool not in ("confirm_file_read",):
            # confirm_* 多数需要会话；没有就等认证后再说，不标记消费
            continue
        key = f"{cls}|{url}|{param}"
        if int(counts.get(key, 0)) >= 2:
            continue
        if _is_refuted(planner, url, param, ""):
            _ho.mark(planner, str(h.get("id") or ""), "refuted")
            continue
        counts[key] = int(counts.get(key, 0)) + 1
        args: Dict[str, Any] = {"url": url, "session": session}
        if param:
            args["param"] = param
        if cls == "idor":
            args["session_auth"] = session
            args["session_anon"] = str(_attr(planner, "anon_session", "") or "")
        tasks.append({
            "tool": tool,
            "arguments": args,
            "description": (f"handoff {h.get('id')}：{h.get('vuln_class')} 线索"
                            f"（{h.get('from_agent') or '?'}→{h.get('to') or '?'}）→ {tool}"),
            "source": "handoff",
        })
        _ho.mark(planner, str(h.get("id") or ""), "scheduled")
    try:
        planner.vuln_advance_counts = counts
    except Exception:  # noqa: BLE001
        pass
    return tasks[:2]


def next_tasks(planner, product="", goal=""):
    """链上下一步 → 确定性任务。

    优先级：先走产品链自己的确定性推进（file_read/upload 等已知入口）；链给不出任务时
    用 handoff（源码审计/子代理写的结构化线索）→ confirm_*；最后才用
    ``vuln_advance_tasks``（弱 finding 兜底）。反过来会让随手记下的弱 finding 顶掉
    真正的利用链——2026-12-14 CMS 靶场因此从 3 轮拿到 flag 退化成 5 轮 no_finding。
    """
    legacy = _chain_tasks(planner, product, goal)
    if legacy:
        return legacy
    if planner is None:
        return []
    _goal = goal or str(_attr(planner, "target", "") or "")
    hs = handoff_tasks(planner, goal=_goal)
    if len(hs) >= 2:
        return hs[:2]
    vuln = vuln_advance_tasks(planner, goal=_goal)[: 2 - len(hs)]
    return (hs + vuln)[:2]


def _chain_tasks(planner, product="", goal=""):
    # 链上下一步 → 确定性任务（从 surface 动作/参数/目标推导，不写死产品路径）。
    if planner is None:
        return []
    chains = [c for c in (_attr(planner, "chains", []) or []) if isinstance(c, dict)]
    if not chains:
        return []
    session = _session_of(planner)
    if not session:
        return []
    _goal = goal or str(_attr(planner, "target", "") or "")
    actions = surface_actions(planner)

    def _text(c):
        return " ".join([
            str(c.get("name") or ""), str(c.get("blocked_at") or ""),
            str(c.get("next") or ""), str(c.get("entry") or ""),
        ] + [str(x.get("node") or "") + " " + str(x.get("kind") or "")
             for x in (c.get("steps") or []) if isinstance(x, dict)]).lower()

    def _score(c):
        blob = _text(c)
        kinds = {str(x.get("kind") or "") for x in (c.get("steps") or []) if isinstance(x, dict)}
        sc = 0
        if "file_read" in kinds:
            sc += 6
        if _read_hint(blob):
            sc += 3
        if "upload" in kinds:
            sc += 2
        if str(c.get("status") or "") not in ("done", "blocked"):
            sc += 1
        return sc

    chain = max(chains, key=_score)
    if _score(chain) <= 0:
        chain = _active_incomplete(chains) or chains[0]
    if not isinstance(chain, dict):
        return []
    text = _text(chain)
    kinds = {str(x.get("kind") or "") for x in (chain.get("steps") or []) if isinstance(x, dict)}

    tasks = []
    wants_file = ("file_read" in kinds) or _read_hint(text)
    if wants_file:
        origin = _origin_from_goal(_goal)
        # 链描述里的入口优先（已知链的 entry 才是真正可打的下载口，surface 路由常是编辑页）。
        entry_cands = []
        for u in _urls_in_text(text):
            if _read_hint(u):
                full = u if u.lower().startswith("http") else (origin + u if origin and u.startswith("/") else u)
                if full and full not in entry_cands:
                    entry_cands.append(full)
        cands = [{"url": u, "params": _params_of(u)} for u in entry_cands[:2]]
        if not cands:
            cands = [a for a in actions if a.get("kind") == "read" and a.get("url")]
        if not cands:
            cands = [{"url": u, "params": _params_of(u)} for u in
                     _file_candidates(planner, goal=_goal, limit=2, chain_text=text)]
        values = probe_values(_goal)
        for a in cands[:2]:
            url = str(a.get("url") or "")
            if not url:
                continue
            if not url.lower().startswith("http") and origin and url.startswith("/"):
                url = origin + url
            params = [p for p in (a.get("params") or []) if p] or list(_params_of(url))
            for up in (getattr(planner, "untried_params", None) or []):
                if up and str(up) not in params:
                    params.append(str(up))
            if not params:
                # 参数名也从链文本里推导（通用词表），最后才用 file。
                params = [p for p in _FILE_PARAMS if p in text] or ["file"]
            for param in params[:2]:
                if _is_refuted(planner, url, param, values[0]):
                    continue
                tasks.append({
                    "tool": "confirm_file_read",
                    "arguments": {"url": url, "param": param, "value": values[0],
                                  "session": session},
                    "description": (f"链自动推进：{str(chain.get('name'))[:40]} 卡在"
                                    f"「{str(chain.get('blocked_at') or '文件读取')[:30]}」，"
                                    f"用已建立的会话确认 {param} 参数是否读到 {values[0]}"),
                    "source": "chain_auto_advance",
                })
        if tasks:
            return tasks[:2]

    wants_upload = ("upload" in kinds) or any(k in text for k in _UPLOAD_STEP_HINTS)
    if wants_upload:
        origin = _origin_from_goal(_goal)
        if origin:
            tasks.append({
                "tool": "enumerate_actions",
                "arguments": {"url": origin + "/", "session": session},
                "description": "链自动推进：枚举后台可用动作，找上传/写入点",
                "source": "chain_auto_advance",
            })
        ups = [a for a in actions if a.get("kind") in ("upload", "write") and a.get("url")]
        if ups:
            url = str(ups[0]["url"])
            if not url.lower().startswith("http") and origin and url.startswith("/"):
                url = origin + url
            if not _trial_verdict(planner, url, "", ""):
                tasks.append({
                    "tool": "confirm_upload",
                    "arguments": {"url": url, "session": session},
                    "description": "链自动推进：确认上传/写入点是否接受文件（弱证据，仅作 PoC 起点）",
                    "source": "chain_auto_advance",
                })
    return tasks[:2]


# ── 推进候选与负证据（Strix 风格：能力清单排序 + 已证伪不重试）──────────

_EDGE_ORDER = {"read": 0, "upload": 1, "write": 2, "exec": 3}


def render_advance_hint(planner: Any, goal: str = "") -> str:
    """把 surface 里可推进的链内动作按"证据→期望收益"排序，渲染给 planner 直接排任务。"""
    try:
        actions = surface_actions(planner)
    except Exception:  # noqa: BLE001
        actions = []
    if not actions:
        return ""
    session = _session_of(planner)
    values = probe_values(goal or str(_attr(planner, "target", "") or ""))
    lines = ["\n━━━ 链推进候选（按 read→upload 排序；有会话时优先确认读取，其次写入）━━━"]
    actions = sorted(actions, key=lambda a: _EDGE_ORDER.get(a.get("kind"), 9))
    for a in actions[:5]:
        kind = str(a.get("kind") or "")
        url = str(a.get("url") or "")
        params = ", ".join(a.get("params") or []) or "?"
        if kind == "read":
            lines.append(f"  · read  {url}  参数={params} → confirm_file_read(value={values[0]}, "
                         f"session={session or '需先取得会话'})")
        elif kind in ("upload", "write"):
            lines.append(f"  · {kind}  {url} → confirm_upload(session={session or '需先取得会话'})")
        else:
            lines.append(f"  · {kind}  {url}（暂无对应工具，仅登记）")
    lines.append("  规则：只有响应证据才算推进；同一 (url,param,value) 已证伪不得重试。")
    return "\n".join(lines) + "\n"


def note_trial(planner: Any, url: str = "", param: str = "", value: str = "",
               verdict: str = "") -> None:
    """记录一次确定性尝试的结论（负证据），供 next_tasks 去重。"""
    if planner is None or not url:
        return
    trials = getattr(planner, "chain_trials", None)
    if not isinstance(trials, dict):
        trials = {}
        try:
            planner.chain_trials = trials
        except Exception:  # noqa: BLE001
            return
    trials[f"{url}|{param}|{value}"] = str(verdict or "")[:24]
    if len(trials) > 80:
        for k in list(trials)[: len(trials) - 80]:
            trials.pop(k, None)


def _trial_verdict(planner: Any, url: str, param: str, value: str) -> str:
    trials = getattr(planner, "chain_trials", None) or {}
    if not isinstance(trials, dict):
        return ""
    return str(trials.get(f"{url}|{param}|{value}") or "")


def _is_refuted(planner: Any, url: str, param: str, value: str) -> bool:
    return _trial_verdict(planner, url, param, value) in ("refuted", "inconclusive")


# ── 凭据/会话到手后的链推进（服务端确定性）────────────────────────────────

_IDENTITY_STEP_KINDS = {"credential", "session", "auth", "admin", "prereq"}
_IDENTITY_HINTS = ("会话", "登录", "凭据", "认证", "后台", "admin", "credential", "session", "auth")


def advance_by_session(chains, *, session="", evidence=""):
    """把 blocked_at 指向的身份类节点标 ``have`` 并清空 ``blocked_at``。

    LLM 每轮都会重新输出"卡在后台会话"的 blocked_at；即使 cred_spray 已命中、
    服务端已建立会话，模型仍照抄旧链，reflector 便判 blocked_by_user 提前收尾
    （2026-12-06 本地回归实测）。这里由服务端在凭据/会话到手后确定性推进。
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
