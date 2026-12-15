# -*- coding: utf-8 -*-
"""CodeAuditAgent：对本地源码（zip/目录）做 PHP+Python 审计，产出结构化线索。

它只读本地源码，不发包：
1. `code_audit_scan` 得到候选（vuln_class/to/file/line/sink/evidence）；
2. `_after_result` 把候选写成 handoffs，供 rce/sqli/ssrf/... 子代理与 chain 消费。

root 没下载源码时它会返回 no_plan（不空转、不猜）。
"""
from __future__ import annotations

import os
from typing import Any, Dict, List

import structlog

from ..runtime.contracts import TaskSpec
from .base import BaseAgent, planner_of, target_of

logger = structlog.get_logger(__name__)


class CodeAuditAgent(BaseAgent):
    name = "code_audit"
    tools = ["code_audit_scan"]

    def __init__(self, gateway: Any = None, llm: Any = None):
        super().__init__(gateway)
        self.llm = llm

    def _root(self, pl: Any) -> str:
        try:
            from .. import gadget as _gadget
        except Exception:  # noqa: BLE001
            return ""
        candidates: List[str] = []
        sa = getattr(pl, "source_audit", None)
        if isinstance(sa, dict):
            candidates.append(str(sa.get("target") or ""))
        gs = getattr(pl, "gadget_scan", None)
        if isinstance(gs, dict):
            candidates.append(str(gs.get("root") or ""))
        candidates.append(str(getattr(pl, "gadget_scan_root", "") or ""))
        tree = getattr(pl, "tree", None)
        if isinstance(tree, dict):
            for asset in (tree.get("assets") or []):
                if isinstance(asset, dict):
                    candidates.append(str(asset.get("target") or ""))
        for c in candidates:
            if not str(c).strip():
                continue
            try:
                resolved = _gadget._resolve_root(c)
            except Exception:  # noqa: BLE001
                resolved = c
            if os.path.exists(str(resolved)):
                return str(resolved)
        return ""

    def plan(self, state: Any, *, limit: int = 1) -> List[TaskSpec]:
        pl = planner_of(state)
        root = self._root(pl)
        if not root:
            logger.info("code_audit_plan_skip", reason="no_source")
            return []
        done = getattr(pl, "code_audit_scan", None)
        if isinstance(done, dict) and str(done.get("root") or "") and \
                os.path.abspath(str(done.get("root"))) == os.path.abspath(root):
            return []
        return [self.make_task(
            goal="审计本地源码：找 PHP/Python 里的危险 sink 与可控输入入口",
            tool="code_audit_scan",
            arguments={"root": root, "limit": 12},
            hypothesis="源码审计能把不可见入口变成结构化线索（vuln_class/to/file/line/sink）",
            expected="返回候选列表，按分数排序；每条可转成 handoff 交给对应代理",
            target=target_of(state),
            source="subagent",
        )]

    def _after_result(self, state: Any, task: TaskSpec, res: Any, out: Any) -> None:
        if str(getattr(task, "tool", "")) != "code_audit_scan":
            return
        if not isinstance(out, dict):
            return
        pl = planner_of(state)
        cands = [c for c in (out.get("candidates") or []) if isinstance(c, dict)]
        try:
            pl.code_audit_scan = {
                "ok": bool(out.get("ok")),
                "root": str(out.get("root") or ""),
                "language": str(out.get("language") or ""),
                "php_files": int(out.get("php_files") or 0),
                "python_files": int(out.get("python_files") or 0),
                "total": int(out.get("total") or 0),
                "candidates": cands[:20],
            }
        except Exception:  # noqa: BLE001
            pass
        if not cands:
            logger.info("code_audit_empty", root=str(out.get("root") or "")[-60:])
            return
        try:
            from . import handoffs
        except Exception:  # noqa: BLE001
            return
        added = 0
        for c in cands[:12]:
            cls = str(c.get("vuln_class") or "")
            to = str(c.get("to") or "")
            if not cls and not to:
                continue
            row = handoffs.add(
                pl, from_agent=self.name, vuln_class=cls, to=to,
                target=target_of(state), file=str(c.get("file") or ""),
                line=int(c.get("line") or 0), sink=str(c.get("sink") or ""),
                param=str(c.get("param") or ""), method=str(c.get("method") or "GET"),
                source="code_audit", evidence=str(c.get("evidence") or ""),
                confidence="medium")
            if row:
                added += 1
        logger.info("code_audit_handoffs", added=added,
                    total=int(out.get("total") or 0),
                    by=[c.get("vuln_class") for c in cands[:6]])
