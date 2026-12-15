"""会话级结构化状态（跨 run 持久化）。

为什么需要它
-----------
2026-12-03 实测：同一会话里用户追问「还有什么接口可以利用」，服务端把这句话
当成新的测试任务，重新预扫、重新规划；而"记忆"只有 `_session_memory` 里每轮
500 字的自然语言摘要，模型拿不到上一轮的入口/参数/后台动作，于是答不出
"上次还有哪些接口"，只能再跑一遍。

本模块只做一件事：把**机器可复用的结构化事实**按会话落盘，供
`session_chat` 回答追问、供下一次 run 复用（避免重复预扫）。

文件：`deepagent/data/sessions/<sid>.session.json`（可用 SESSIONS_DIR 覆盖目录）
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import structlog

logger = structlog.get_logger(__name__)

_DEFAULT_DIR = Path(__file__).resolve().parent / "data" / "sessions"
_FRESH_SECONDS = float(os.environ.get("SESSION_FRESH_SECONDS", "1800"))


def _dir() -> Path:
    raw = (os.environ.get("SESSIONS_DIR") or "").strip()
    return Path(raw) if raw else _DEFAULT_DIR


def _safe(session_id: str) -> str:
    sid = re.sub(r"[^\w.\-]", "_", str(session_id or "default"))
    return (sid or "default")[:80]


def path_for(session_id: str) -> Path:
    return _dir() / f"{_safe(session_id)}.session.json"


def report_path_for(session_id: str) -> Path:
    """整份报告的落盘位置（`report_digest` 只有 1200 字，用户要"把报告发我"时不够）。"""
    return _dir() / f"{_safe(session_id)}.report.md"


def save_report(session_id: str, text: str, *, max_chars: int = 120_000) -> bool:
    """保存上次运行的完整报告（截断到 max_chars），失败只告警。"""
    p = report_path_for(session_id)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(str(text or "")[:max_chars], encoding="utf-8")
        return True
    except Exception as e:  # noqa: BLE001
        logger.warning("session_report_save_failed", session_id=session_id, error=str(e)[:120])
        return False


def load_report(session_id: str) -> str:
    p = report_path_for(session_id)
    try:
        return p.read_text(encoding="utf-8") if p.exists() else ""
    except Exception as e:  # noqa: BLE001
        logger.warning("session_report_load_failed", session_id=session_id, error=str(e)[:120])
        return ""


# ── 读写 ──────────────────────────────────────────────────────────────────
def load(session_id: str) -> Dict[str, Any]:
    """读会话状态；不存在/损坏返回 {}（绝不抛）。"""
    p = path_for(session_id)
    try:
        if not p.exists():
            return {}
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception as e:  # noqa: BLE001
        logger.warning("session_state_load_failed", session_id=session_id, error=str(e)[:120])
        return {}


def save(session_id: str, data: Dict[str, Any]) -> bool:
    """原子写（临时文件 + replace），失败只告警。"""
    p = path_for(session_id)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = dict(data or {})
        payload["updated_at"] = time.time()
        payload["version"] = 1
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, p)
        return True
    except Exception as e:  # noqa: BLE001
        logger.warning("session_state_save_failed", session_id=session_id, error=str(e)[:120])
        return False


def update(session_id: str, **patch: Any) -> Dict[str, Any]:
    data = load(session_id)
    data.update(patch or {})
    save(session_id, data)
    return data


def clear(session_id: str) -> None:
    try:
        p = path_for(session_id)
        if p.exists():
            p.unlink()
    except Exception:  # noqa: BLE001
        pass


# ── 查询 ──────────────────────────────────────────────────────────────────
def target_of(session_id: str) -> str:
    return str((load(session_id) or {}).get("target") or "")


def age(session_id: str) -> float:
    ts = float((load(session_id) or {}).get("updated_at") or 0)
    return max(0.0, time.time() - ts) if ts else 1e9


def fresh(session_id: str, max_age: float = 0.0) -> bool:
    """会话状态是否还新鲜（默认取 SESSION_FRESH_SECONDS=1800s）。"""
    limit = float(max_age or _FRESH_SECONDS)
    return bool(load(session_id)) and age(session_id) <= limit


def same_target(a: str, b: str) -> bool:
    """宽松比较两个目标（去掉 scheme 差异 / 末尾斜杠）。"""
    def _n(u: str) -> str:
        s = str(u or "").strip().lower().rstrip("/")
        s = re.sub(r"^https?://", "", s)
        return s
    x, y = _n(a), _n(b)
    return bool(x) and x == y


# ── 写入（run 结束时调用） ────────────────────────────────────────────────
def _trim_surface(surface: Any, max_routes: int = 120, max_forms: int = 24) -> Dict[str, Any]:
    """裁剪 surface：保留回答追问所需的最小集合，避免会话文件无限增长。"""
    if not isinstance(surface, dict) or not surface:
        return {}
    out: Dict[str, Any] = {}
    for k in ("target", "title", "server", "powered_by", "generator", "grammar", "params"):
        if surface.get(k):
            out[k] = surface[k]
    if isinstance(surface.get("tech"), list):
        out["tech"] = [str(t)[:60] for t in surface["tech"][:20]]
    routes = [r for r in (surface.get("routes") or []) if isinstance(r, dict)]
    # real/unknown 优先，soft 噪声只留少量，保证"还有哪些接口"能答全
    real = [r for r in routes if str(r.get("existence") or "") in ("real", "unknown")]
    soft = [r for r in routes if r not in real][:20]
    keep = (real + soft)[:max_routes]
    out["routes"] = [
        {"url": str(r.get("url") or "")[:300],
         "method": str(r.get("method") or "GET")[:10],
         "existence": str(r.get("existence") or "unknown")[:12],
         "note": str(r.get("note") or "")[:120]}
        for r in keep if r.get("url")
    ]
    forms = [f for f in (surface.get("forms") or []) if isinstance(f, dict)][:max_forms]
    out["forms"] = [
        {"action": str(f.get("action") or "")[:300],
         "method": str(f.get("method") or "GET")[:10],
         "fields": [str(x)[:40] for x in (f.get("fields") or [])[:12]]}
        for f in forms
    ]
    sof = surface.get("soft404") or {}
    if isinstance(sof, dict):
        out["soft404"] = {k: sof.get(k) for k in ("known", "baseline", "filtered") if sof.get(k) is not None}
    st = surface.get("stats") or {}
    if isinstance(st, dict):
        out["stats"] = {k: st.get(k) for k in ("routes", "real", "unknown", "soft", "soft_filtered", "forms") if st.get(k) is not None}
    return out


def _trim_chains(chains: Any, limit: int = 12) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for c in (chains or [])[:limit]:
        if not isinstance(c, dict):
            continue
        nodes = [n for n in (c.get("nodes") or []) if isinstance(n, dict)]
        out.append({
            "id": c.get("id"),
            "name": str(c.get("name") or "")[:80],
            "product": str(c.get("product") or "")[:60],
            "blocked_at": str(c.get("blocked_at") or "")[:200],
            "next": str(c.get("next") or "")[:200],
            "nodes": [{"name": str(n.get("name") or "")[:80], "status": str(n.get("status") or "")[:16]}
                      for n in nodes[:12]],
        })
    return out


def _trim_confirmed(vulns: Any, limit: int = 12) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for v in (vulns or [])[:limit]:
        if not isinstance(v, dict):
            continue
        out.append({
            "vuln_type": str(v.get("vuln_type") or "")[:40],
            "url": str(v.get("url") or "")[:300],
            "param": str(v.get("param") or "")[:40],
            "proof": str(v.get("proof_brief") or v.get("payload") or "")[:200],
        })
    return out


def _trim_findings(items: Any, limit: int = 20) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for f in (items or []):
        if not isinstance(f, dict):
            continue
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        out.append({
            "id": str(f.get("id") or "")[:40],
            "vuln_type": str(f.get("vuln_type") or "")[:40],
            "title": str(f.get("title") or "")[:120],
            "severity": str(f.get("severity") or "")[:20],
            "cwe": str(f.get("cwe") or "")[:24],
            "status": str(f.get("status") or "")[:20],
            "confidence": str(f.get("confidence") or "")[:4],
            "url": str((ev.get("entry") or {}).get("url") or "")[:300],
            "param": str(((ev.get("requests") or [{}])[0] or {}).get("param") or "")[:40],
            "artifact": str(ev.get("artifact") or "")[:200],
            "poc_script_code": str(f.get("poc_script_code") or "")[:400],
            "assumptions": [str(a)[:160] for a in (f.get("assumptions") or [])[:6]],
            "exchange_ids": [str(x)[:40] for x in (f.get("exchange_ids") or [])[:6]],
            "round": int(f.get("round") or 0),
            "reportable": str(f.get("status") or "") in ("CONFIRMED", "SURVIVED")
            and str(f.get("confidence") or "") in ("L1", "L2"),
        })
        if len(out) >= limit:
            break
    return out


def remember_run(
    session_id: str,
    *,
    target: str = "",
    goal: str = "",
    stop_reason: str = "",
    surface: Any = None,
    chains: Any = None,
    confirmed: Any = None,
    questions: Any = None,
    findings: Any = None,
    report: str = "",
    rounds: int = 0,
    seeds: Any = None,
    max_iter: int = 0,
    artifact: str = "",
) -> bool:
    """一次 run 结束后落盘（结构化部分）。"""
    data = load(session_id)
    if target:
        data["target"] = str(target)[:300]
    if goal:
        data["last_goal"] = str(goal)[:400]
    if stop_reason:
        data["stop_reason"] = str(stop_reason)[:40]
    data["rounds"] = int(rounds or 0)
    if max_iter:
        data["max_iter"] = int(max_iter)  # 诊断用：记录本次实际轮数上限
    _surf = _trim_surface(surface)
    if _surf:
        data["surface"] = _surf
    _ch = _trim_chains(chains)
    if _ch:
        data["chains"] = _ch
    _fd = _trim_findings(findings)
    if _fd:
        data["findings"] = _fd
    _cf = _trim_confirmed(confirmed)
    if _cf:
        data["confirmed"] = _cf
    if isinstance(questions, list):
        data["pending_questions"] = [
            {"id": q.get("id"), "kind": q.get("kind"), "question": str(q.get("question") or "")[:200]}
            for q in questions[:8] if isinstance(q, dict)
        ]
    if report:
        data["report_digest"] = str(report)[:1200]
        data["has_report"] = True
        # 完整报告单独落盘：用户追问"把上次报告发我"时要能整篇取回
        save_report(session_id, str(report))
    if isinstance(seeds, list) and seeds:
        data["seeds"] = seeds[:80]
    if artifact:
        data["artifact"] = str(artifact)[:200]
    return save(session_id, data)

def _fmt_ts(value: Any) -> str:
    """epoch 秒 → 本地时间字符串；解析不了就原样返回。"""
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(value)))
    except (TypeError, ValueError, OSError):
        return str(value or "-")


def build_report(session_id: str) -> str:
    """用会话快照拼一份规范报告（不调 LLM）。用户点名要报告时兜底。"""
    snap = load(session_id)
    if not snap:
        return ""
    target = str(snap.get("target") or "")
    stop = str(snap.get("stop_reason") or "")
    findings = [f for f in (snap.get("findings") or []) if isinstance(f, dict)]
    chains = snap.get("chains") or []
    surface = snap.get("surface") or {}
    art = snap.get("artifact") or snap.get("artifacts") or []
    if isinstance(art, str):
        art = [art] if art else []
    digest = str(snap.get("report_digest") or "")
    if not art and digest:
        _m = re.search(r"(?i)\b(?:[a-z0-9_]{2,16}ctf|flag)\{[^{}\s\"'<>]{4,120}\}", digest)
        if _m:
            art = [_m.group(0)]
    lines = [f"# 渗透测试报告", "", f"- 目标：{target or '（未知）'}",
             f"- 结束状态：{stop or '（未知）'}",
             f"- 轮次/时间：{snap.get('rounds') or '-'} 轮 / {_fmt_ts(snap.get('updated_at'))}", ""]
    lines += ["## 一、结论", ""]
    if art:
        lines.append(f"已拿到目标物：`{'`, `'.join(str(a) for a in art[:3])}`")
    elif findings:
        lines.append("本轮没有拿到目标物，以下为已确认/待复核发现。")
    else:
        lines.append("本轮没有拿到目标物，也没有可上报的确认发现。")
    lines += ["", "## 二、发现", ""]
    if findings:
        lines += ["| # | 类型 | 状态 | 置信度 | 标题 |", "|---|---|---|---|---|"]
        for i, f in enumerate(findings[:20], 1):
            lines.append("| {} | {} | {} | {} | {} |".format(
                i, f.get("vuln_type") or "-", f.get("status") or "-",
                f.get("confidence") or "-", (f.get("title") or "-")[:60]))
    else:
        lines.append("（无）")
    lines += ["", "## 三、攻击面与链路", ""]
    routes = len(((surface or {}).get("routes") or []))
    lines.append(f"- 测绘路由：{routes} 条；挂起链路：{len(chains)} 条")
    for c in chains[:5]:
        if isinstance(c, dict):
            lines.append(f"  - {c.get('name') or c.get('product') or 'chain'}：{c.get('missing') or c.get('status') or ''}")
    lines += ["", "## 四、附件", ""]
    lines.append(f"- 会话事件：`data/sessions/{session_id}.events.jsonl`")
    lines += ["", "---", "（本报告由会话数据生成；如需 LLM 完整叙述，可再要求“详细报告”。）"]
    if digest:
        lines += ["", "> 上一轮摘要：" + digest[:500]]
    text = "\n".join(lines)
    save_report(session_id, text)
    return text
