# -*- coding: utf-8 -*-
"""P1 子代理基类与共享工具。

P1 只做「影子模式」：子代理只产计划（TaskSpec），不改变旧 planner 的执行；
编排器的计划与旧任务列表对账后写进 `planner.shadow_stats`。
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

import structlog

from ..runtime.contracts import AgentResult, CoverageUpdate, STATUS_FAILED, STATUS_OK, TaskSpec
from .session import (
    STATUS_BUDGET,
    STATUS_FAILED as SESSION_FAILED,
    STATUS_STOPPED,
    TERMINAL,
    save_session,
    session_of,
    summarize,
)

logger = structlog.get_logger(__name__)


def state_get(state: Any, key: str, default: Any = None) -> Any:
    if isinstance(state, dict):
        return state.get(key, default)
    return getattr(state, key, default)


def planner_of(state: Any) -> Any:
    return state_get(state, "planner")


def session_id_of(state: Any) -> str:
    return str(state_get(state, "session_id", "") or "")


def target_of(state: Any) -> str:
    """目标 origin：优先 surface.target，其次 goal 里的 URL，最后首条绝对路由。"""
    pl = planner_of(state)
    surface = getattr(pl, "surface", None) or {}
    if isinstance(surface, dict):
        t = str(surface.get("target") or "").strip()
        if t:
            return t.rstrip("/")
    goal = str(state_get(state, "current_goal", "") or state_get(state, "goal", "") or "")
    import re

    m = re.search(r"https?://[^\s'\"<>)\]]+", goal)
    if m:
        return m.group(0).rstrip(".,;)/").rstrip("/")
    if isinstance(surface, dict):
        for r in surface.get("routes") or []:
            u = str((r or {}).get("url") or "")
            if u.startswith("http"):
                return u.split("?")[0].rstrip("/")
    return ""


def task_key(task: TaskSpec) -> str:
    """去重/对账键：工具 + 方法 + 去参数 URL；带 payload 的工具再把 payload 计入。

    confirm_deser 的多次调用 URL 相同、只有 payload 不同（gadget 候选逐个试）。
    若只按 URL 计键，第 3 个候选起会被「同一任务已试 2 次」过滤掉，永远跑不到。
    """
    args = task.arguments or {}
    url = str(args.get("url") or args.get("target") or "")
    url = url.split("?")[0].rstrip("/")
    method = str(args.get("method") or ("POST" if task.tool in ("confirm_upload",) else "GET")).upper()
    key = f"{task.tool}|{method}|{url}"
    payload = str(args.get("payload") or "")
    if not payload:
        # confirm_jwt 只按 URL 去重会把不同 token 的尝试合并成一条；token 也计入键。
        payload = str(args.get("token") or "")
    if payload:
        import hashlib

        key += "|" + hashlib.sha1(payload.encode("utf-8", "replace")).hexdigest()[:10]
    return key


class BaseAgent:
    """子代理：plan() 只读状态产任务；handle() 通过 ToolGateway 执行单条任务。"""

    name = "base"
    tools: List[str] = []

    def __init__(self, gateway: Any = None):
        self.gateway = gateway

    # ── 计划 ──────────────────────────────────────────────
    def plan(self, state: Any, *, limit: int = 3) -> List[TaskSpec]:
        return []

    async def aplan(self, state: Any, *, limit: int = 3) -> List[TaskSpec]:
        """异步规划入口：默认转发给同步 plan()；LLM 驱动的动态代理覆写它。"""
        return list(self.plan(state, limit=limit) or [])

    # ── 执行 ──────────────────────────────────────────────
    async def handle(self, task: TaskSpec, *, timeout: Optional[float] = None) -> AgentResult:
        start = time.time()
        if self.gateway is None:
            return AgentResult(status=STATUS_FAILED, agent=self.name, task_id=task.id,
                               error="gateway 未注入", elapsed_ms=0)
        explicit = str(getattr(task, "source", "") or "") == "goal_spec"
        if task.tool not in self.tools and not (explicit and self._explicit_tool_allowed(task.tool)):
            return AgentResult(status=STATUS_FAILED, agent=self.name, task_id=task.id,
                               error=f"工具 {task.tool} 不在 {self.name} 的工具集",
                               elapsed_ms=int((time.time() - start) * 1000))
        out = await self.gateway.call(task.tool, task.arguments, timeout=timeout)
        status = STATUS_OK if out.get("ok") else STATUS_FAILED
        return AgentResult(
            status=status,
            agent=self.name,
            task_id=task.id,
            summary=f"{task.tool} {'ok' if out.get('ok') else 'failed'}",
            evidence=[{"tool": task.tool, "output": out.get("output")}] if out.get("ok") else [],
            coverage=self._coverage(task, out, bool(out.get("ok"))),
            findings=self._findings(task, out),
            elapsed_ms=int(out.get("elapsed_ms") or (time.time() - start) * 1000),
            error=str(out.get("error") or ""),
        )

    # ── 独立循环（P9）────────────────────────────────────
    def _after_result(self, state: Any, task: TaskSpec, res: AgentResult,
                      out: Any) -> None:
        """一步执行完后的即时回写（默认不做；子类可把结果并入 planner 供下一步用）。"""
        return None

    def _explicit_tool_allowed(self, tool: str) -> bool:
        """显式步骤可用工具：本代理工具集，或当前网关实际提供的普通工具。

        编排工具永远不交给子代理执行；自主规划（aplan）仍只允许 self.tools。
        """
        tool = str(tool or "").strip()
        if not tool:
            return False
        if tool in self.tools:
            return True
        if tool in ("spawn_agent", "wait_agents", "finish_scan", "list_subagent_skills"):
            return False
        names = getattr(self.gateway, "names", None)
        if not callable(names):
            return False
        try:
            available = {str(x) for x in (names() or [])}
        except Exception:  # noqa: BLE001
            return False
        return tool in available

    def _explicit_steps(self, state: Any, *, limit: int = 3) -> List[TaskSpec]:
        """取 root 在 GoalSpec.steps 里指定的显式步骤。

        显式步骤可由 root 指定本代理工具集之外的网关普通工具（如让 deser 调
        execute_python 生成载荷），未知工具与编排工具仍丢弃；自主规划仍按
        self.tools 白名单。两者用 ``planner.agent_steps`` 交接。
        """
        pl = planner_of(state)
        store = getattr(pl, "agent_steps", None)
        if not isinstance(store, dict):
            return []
        raw = store.get(self.name)
        if not isinstance(raw, list) or not raw:
            return []
        out: List[TaskSpec] = []
        while raw and len(out) < max(1, int(limit)):
            item = raw.pop(0)
            if not isinstance(item, dict):
                continue
            tool = str(item.get("tool") or "").strip()
            if not tool or not self._explicit_tool_allowed(tool):
                logger.info("agent_explicit_step_skipped", agent=self.name, tool=tool or "?")
                continue
            args = item.get("arguments")
            out.append(self.make_task(
                goal=f"按 goal 指定的步骤执行 {tool}", tool=tool,
                arguments=dict(args) if isinstance(args, dict) else {},
                source="goal_spec", target=target_of(state),
            ))
        try:
            store[self.name] = raw
            pl.agent_steps = store
        except Exception:  # noqa: BLE001
            pass
        return out

    async def run(self, state: Any, *, max_rounds: int = 2,
                  max_steps_per_round: int = 3,
                  max_steps_total: Optional[int] = None,
                  timeout: Optional[float] = None) -> Dict[str, Any]:
        """代理自己的 plan→act→observe 循环，跨 root 轮次保留会话。

        停止条件：confirmed（拿到确证）/ no_plan（没活了）/ no_progress（一轮
        没有任何成功或新 finding）/ rounds_exhausted（预算用完）/ error。
        返回值是给 root 读的结构化结果，含 results、report、findings、session。
        """
        pl = planner_of(state)
        sess = session_of(pl, self.name)
        # 每次 root 激活给代理一套新的轮次预算；tried/findings 跨激活保留，
        # 避免同一任务在后续轮次被重复执行。
        if sess.status in TERMINAL:
            sess.status = "running"
            sess.rounds = 0
            sess.stopped_reason = ""
        sess.max_rounds = max(1, int(max_rounds))
        sess.max_steps_per_round = max(1, int(max_steps_per_round))
        try:
            goals = getattr(pl, "agent_goals", None)
            goal = str(goals.get(self.name) or "") if isinstance(goals, dict) else ""
        except Exception:  # noqa: BLE001
            goal = ""
        if goal:
            sess.observe({"objective": goal[:300]})
        results: List[Dict[str, Any]] = []
        stop = sess.stopped_reason if sess.status in TERMINAL else ""
        step_limit = max(0, int(max_steps_total or 0))
        steps_base = sess.steps

        while not stop and sess.rounds < sess.max_rounds and (not step_limit or sess.steps - steps_base < step_limit):
            planned = self._explicit_steps(state, limit=sess.max_steps_per_round)
            if planned:
                logger.info("agent_explicit_steps", agent=self.name, steps=len(planned))
            else:
                try:
                    raw = await self.aplan(state, limit=sess.max_steps_per_round)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("agent_aplan_failed", agent=self.name, error=str(exc)[:160])
                    raw = []
                planned = [t for t in (raw or [])
                           if sess.tried.get(task_key(t), 0) < 2]
            planned = planned[: sess.max_steps_per_round]
            if not planned:
                sess.observe({"round": sess.rounds + 1, "planned": 0, "note": "no_plan"})
                stop = "no_plan" if not results else "no_progress"
                break
            progressed = False
            executed = 0
            confirmed = False
            for task in planned:
                try:
                    res = await self.handle(task, timeout=timeout)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("agent_task_failed", agent=self.name,
                                   tool=getattr(task, "tool", "?"), error=str(exc)[:160])
                    sess.observe({"round": sess.rounds + 1, "tool": getattr(task, "tool", "?"),
                                  "error": str(exc)[:160]})
                    continue
                sess.steps += 1
                executed += 1
                sess.bump_tried(task_key(task))
                out = res.evidence[0].get("output") if res.evidence else None
                try:
                    self._after_result(state, task, res, out)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("agent_after_result_failed", agent=self.name,
                                   tool=getattr(task, "tool", "?"), error=str(exc)[:160])
                if not res.ok and "不在" in str(res.error or ""):
                    logger.warning("agent_tool_missing", agent=self.name,
                                   tool=getattr(task, "tool", "?"), error=str(res.error)[:120])
                item = {
                    "task": task.to_dict(),
                    "success": bool(res.ok),
                    "output": out,
                    "error": str(res.error or ""),
                    "elapsed_ms": res.elapsed_ms,
                    "subagent": self.name,
                    "tool": getattr(task, "tool", ""),
                    "agent_result": res.to_dict(),
                }
                results.append(item)
                if res.findings:
                    sess.findings.extend(res.findings)
                    progressed = True
                if res.ok:
                    progressed = True
                if self._is_confirmed(res):
                    confirmed = True
                    break
                if step_limit and sess.steps - steps_base >= step_limit:
                    sess.stop("budget", STATUS_BUDGET)
                    stop = "budget"
                    break
            if stop:
                break
            sess.rounds += 1
            sess.observe({
                "round": sess.rounds,
                "planned": len(planned),
                "executed": executed,
                "findings": len(sess.findings),
                "progress": progressed,
            })
            logger.info("agent_round", agent=self.name, round=sess.rounds,
                        executed=executed, findings=len(sess.findings),
                        progress=progressed)
            if confirmed:
                sess.stop("confirmed")
                stop = "confirmed"
                break
            if not progressed:
                sess.stop("no_progress", STATUS_STOPPED)
                stop = "no_progress"
                break

        if not stop:
            if sess.rounds >= sess.max_rounds:
                sess.stop("rounds_exhausted", STATUS_BUDGET)
                stop = "rounds_exhausted"
            else:
                sess.stop("stopped", STATUS_STOPPED)
                stop = "stopped"
        elif sess.status == "running":
            sess.stop(stop, STATUS_STOPPED)
        save_session(pl, sess)

        coverage: List[CoverageUpdate] = []
        aggregate_findings: List[Dict[str, Any]] = []
        for item in results:
            payload = item.get("agent_result") or {}
            for c in payload.get("coverage", []) or []:
                try:
                    coverage.append(c if isinstance(c, CoverageUpdate) else CoverageUpdate(**c))
                except Exception:  # noqa: BLE001
                    pass
            aggregate_findings.extend(payload.get("findings", []) or [])
        if not aggregate_findings:
            aggregate_findings = list(sess.findings)

        report = summarize(sess, results, stop)
        logger.info("agent_run_done", agent=self.name, rounds=sess.rounds,
                    steps=sess.steps, stop=stop, findings=len(aggregate_findings))
        return {
            "agent": self.name,
            "session": sess.to_dict(),
            "rounds": sess.rounds,
            "steps": sess.steps,
            "stop_reason": stop,
            "results": results,
            "findings": aggregate_findings,
            "coverage": [c.to_dict() for c in coverage],
            "report": report,
        }

    @staticmethod
    def _is_confirmed(res: AgentResult) -> bool:
        if res.findings:
            return True
        for ev in res.evidence or []:
            out = ev.get("output") if isinstance(ev, dict) else None
            if isinstance(out, dict) and str(out.get("verdict", "")).lower() == "confirmed":
                return True
        return False

    def _findings(self, task: TaskSpec, out: Dict[str, Any]) -> List[Dict[str, Any]]:
        """confirm 引擎给出 confirmed 时，把这条结论变成账本里的 CONFIRMED finding。

        2026-12-13 实测 25421：子代理 confirm_deser 已返回 verdict=confirmed，但
        AgentResult.findings 一直是空 → 覆盖只记 reported，findings 账本没有条目，
        链路仍停在「反序列化触发点」，后面主 planner 再确证一次拿到 refuted 反而
        把结论写成 REFUTED。确证结论必须由子代理自己带出来。
        """
        raw = out.get("output")
        if not isinstance(raw, dict):
            return []
        if str(raw.get("verdict") or "").lower() != "confirmed":
            return []
        args = task.arguments or {}
        url = str(raw.get("url") or args.get("url") or args.get("write_url") or "")
        if not url:
            return []
        try:
            from .. import finding as _finding

            f = _finding.from_vuln_dict({
                "vuln_type": str(raw.get("vuln_type") or "unknown"),
                "url": url,
                "param": str(raw.get("param") or args.get("param") or ""),
                "evidence": str(raw.get("evidence") or "")[:600],
                "proof_brief": str(raw.get("probe") or "")[:300],
                "weak": bool(raw.get("weak")),
            })
        except Exception:  # noqa: BLE001
            return []
        if f is None:
            return []
        f.status = _finding.STATUS_CONFIRMED
        f.confidence = "L2"
        return [f.to_dict()]

    def _coverage(self, task: TaskSpec, out: Dict[str, Any], ok: bool) -> List[CoverageUpdate]:
        """把一次执行转成覆盖账本的增量：confirm 结论 → reported/ruled_out，其余按成败。"""
        args = task.arguments or {}
        url = str(args.get("url") or args.get("login_url") or args.get("target") or "")
        if not url:
            return []
        method = str(args.get("method") or
                     ("POST" if task.tool in ("confirm_upload", "login_session") else "GET")).upper()
        verdict = ""
        raw = out.get("output")
        if isinstance(raw, dict):
            verdict = str(raw.get("verdict") or "").lower()
        if verdict == "confirmed":
            state = "reported"
        elif verdict == "refuted":
            state = "ruled_out"
        elif ok:
            state = "no_issue_found"
        else:
            state = "needs_follow_up"
        return [CoverageUpdate(
            url=url, state=state, param=str(args.get("param") or ""), method=method,
            agent=self.name, evidence=f"{task.tool} {'ok' if ok else 'failed'}"[:200],
            task_id=task.id,
        )]

    def make_task(self, *, goal: str, tool: str, arguments: Dict[str, Any],
                  hypothesis: str = "", expected: str = "",
                  preconditions: Optional[List[str]] = None,
                  target: str = "", source: str = "shadow") -> TaskSpec:
        return TaskSpec(goal=goal, agent=self.name, tool=tool, arguments=arguments,
                        hypothesis=hypothesis, expected=expected,
                        preconditions=list(preconditions or []),
                        target=target, source=source)
