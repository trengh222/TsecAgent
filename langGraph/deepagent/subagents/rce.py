# -*- coding: utf-8 -*-
"""RceAgent：独立的命令执行/RCE 升级代理（不属于 injection 族）。

命令执行是跨漏洞的公共升级目标，不是某一种注入的子环节。本代理接受的来源：

1. 任意代理写出的 ``handoffs(to="rce")``：code_audit 的命令执行 sink、上传后的
   webshell、SSTI/SQLi/XXE/SSRF 等漏洞 confirmed 后发出的升级线索；
   有 url+param 的命令入口用 ``confirm_cmdi``，已经是 webshell 入口的用
   ``webshell_exec`` 打回显标记；
2. ``planner.param_diffs`` 里 signal=cmdi/rce/command 的参数；
3. injection 族（sqli/ssti/ssrf/xxe）只负责各自的确证，不再派生 cmdi 孙子代理。

拿到 confirmed 后把对应 handoff 标记 consumed（refuted 标记 refuted）。
flag 读取继续由后续读链/报告完成，不在这里写死命令。
"""
from __future__ import annotations

import hashlib
from typing import Any, List
from urllib.parse import urlsplit

import structlog

from ..runtime.contracts import TaskSpec
from .base import BaseAgent, planner_of, target_of

logger = structlog.get_logger(__name__)

_SIGNALS = ("cmdi", "rce", "command")
_WEBSHELL_CLASSES = ("upload", "webshell", "shell", "file_write")
_SHELL_EXTS = (".php", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".phtml", ".py", ".pl")
_CMD_PARAMS = ("cmd", "command", "exec", "shell", "code", "run", "c", "q")


def _shell_token(url: str) -> str:
    return "tsecrce" + hashlib.sha1(str(url or "").encode("utf-8")).hexdigest()[:10]


def _looks_webshell(url: str, hint: str = "") -> bool:
    path = str(url or "").split("?")[0].lower()
    if any(path.endswith(ext) for ext in _SHELL_EXTS):
        return True
    return False


def _origin_of(target: str) -> str:
    try:
        sp = urlsplit(str(target or ""))
    except Exception:  # noqa: BLE001
        return ""
    if sp.scheme and sp.netloc:
        return f"{sp.scheme}://{sp.netloc}"
    return ""


class RceAgent(BaseAgent):
    name = "rce"
    tools = ["confirm_cmdi", "webshell_exec"]

    def plan(self, state: Any, *, limit: int = 2) -> List[TaskSpec]:
        pl = planner_of(state)
        session = str(getattr(pl, "auth_session", "") or "")
        seen = set()
        out: List[TaskSpec] = []

        def _exec_task(url: str, param: str, method: str, why: str) -> None:
            key = ("exec", url.split("?")[0].rstrip("/"), param)
            if not url or not param or key in seen:
                return
            seen.add(key)
            args = {"url": url, "param": param,
                    "method": (method or "GET").upper()}
            if session:
                args["session"] = session
            out.append(self.make_task(
                goal=f"确证命令执行 {url} param={param}",
                tool="confirm_cmdi",
                arguments=args,
                hypothesis=f"{why}：参数 {param} 可能进入命令执行 sink",
                expected="响应含命令输出/标记（confirmed），否则 inconclusive",
                target=target_of(state),
                source="subagent",
            ))

        def _shell_task(url: str, param: str, method: str, why: str) -> None:
            key = ("shell", url.split("?")[0].rstrip("/"), param)
            if not url or key in seen:
                return
            seen.add(key)
            token = _shell_token(url)
            args = {"url": url, "cmd": f"echo {token}",
                    "param": param or "cmd",
                    "method": (method or "GET").upper()}
            if session:
                args["session"] = session
            out.append(self.make_task(
                goal=f"webshell 命令执行升级：{url} param={param}",
                tool="webshell_exec",
                arguments=args,
                hypothesis=f"{why}：该入口是已落地的 webshell/命令入口",
                expected=f"回显包含独有标记 {token} 才算 confirmed",
                target=target_of(state),
                source="subagent",
            ))

        # 1) 任意漏洞写出的 handoffs(to="rce")
        try:
            from . import handoffs
            for h in handoffs.pending(pl, to="rce"):
                if len(out) >= limit:
                    break
                if not isinstance(h, dict):
                    continue
                try:
                    handoffs.derive_endpoint(pl, h)
                except Exception:  # noqa: BLE001
                    pass
                url = str(h.get("url") or "")
                param = str(h.get("param") or "")
                method = str(h.get("method") or "GET")
                if url and not url.lower().startswith("http") and url.startswith("/"):
                    origin = _origin_of(str(h.get("target") or "") or target_of(state))
                    if origin:
                        url = origin + url
                        try:
                            h["url"] = url
                        except Exception:  # noqa: BLE001
                            pass
                cls = str(h.get("vuln_class") or "").strip().lower()
                hint = " ".join([
                    str(h.get("sink") or ""), str(h.get("payload_hint") or ""),
                    str(h.get("evidence") or ""), str(h.get("source") or ""),
                ])
                if cls in ("webshell", "shell") or _looks_webshell(url):
                    p = param if param.lower() in _CMD_PARAMS else "cmd"
                    _shell_task(url, p, method, f"handoff({cls or 'webshell'})")
                elif cls in _WEBSHELL_CLASSES:
                    # 上传入口本身不是 webshell：等落地路径明确后再由 rce 执行
                    continue
                elif url and param:
                    _exec_task(url, param, method, f"handoff({cls or 'rce'})")
        except Exception:  # noqa: BLE001
            pass

        # 2) param_diffs 的 cmdi/rce/command 信号（与谁发现无关）
        pd = getattr(pl, "param_diffs", None)
        rows = pd.values() if isinstance(pd, dict) else (pd or [])
        for row in rows:
            if len(out) >= limit:
                break
            if not isinstance(row, dict):
                continue
            if str(row.get("signal") or "").lower() not in _SIGNALS:
                continue
            _exec_task(str(row.get("url") or ""), str(row.get("param") or ""),
                       str(row.get("method") or "GET"), "param_diff")
        return out[:limit]

    def _after_result(self, state: Any, task: TaskSpec, res: Any, out: Any) -> None:
        if not isinstance(out, dict):
            return
        tool = str(getattr(task, "tool", "") or "")
        args = getattr(task, "arguments", None) or {}
        url = str(args.get("url") or "")
        param = str(args.get("param") or "")
        pl = planner_of(state)
        if tool == "webshell_exec":
            token = _shell_token(url)
            text = str(out.get("output") or "")
            if token and token in text:
                out["verdict"] = "confirmed"
                out["vuln_type"] = "命令执行"
                out["url"] = url
                out["param"] = param or "cmd"
                out["evidence"] = f"webshell 回显含标记 {token}：{text[:300]}"
                out["probe"] = "已确认：webshell_exec 命令执行回显"
                self._append_finding(res, out)
                logger.info("rce_webshell_confirmed", url=url[:80], param=param or "cmd")
                self._mark(pl, url, param, "consumed")
            return
        if tool != "confirm_cmdi":
            return
        verdict = str(out.get("verdict") or "").lower()
        if verdict == "confirmed":
            self._mark(pl, url, param, "consumed")
        elif verdict == "refuted":
            self._mark(pl, url, param, "refuted")

    @staticmethod
    def _append_finding(res: Any, out: dict) -> None:
        if res is None:
            return
        try:
            from .. import finding as _finding
            f = _finding.from_vuln_dict({
                "vuln_type": str(out.get("vuln_type") or "命令执行"),
                "url": str(out.get("url") or ""),
                "param": str(out.get("param") or ""),
                "evidence": str(out.get("evidence") or "")[:600],
                "proof_brief": str(out.get("probe") or "")[:300],
                "weak": bool(out.get("weak")),
            })
        except Exception:  # noqa: BLE001
            return
        if f is None:
            return
        try:
            f.status = _finding.STATUS_CONFIRMED
            f.confidence = "L2"
            res.findings.append(f.to_dict())
        except Exception:  # noqa: BLE001
            pass

    @staticmethod
    def _mark(pl: Any, url: str, param: str, status: str) -> None:
        if pl is None:
            return
        try:
            from . import handoffs
        except Exception:  # noqa: BLE001
            return
        marked = 0
        for h in handoffs.pending(pl, to="rce"):
            if str(h.get("url") or "") != url:
                continue
            if param and str(h.get("param") or "") and str(h.get("param") or "") != param:
                continue
            handoffs.mark(pl, str(h.get("id") or ""), status)
            marked += 1
        if marked:
            logger.info("rce_handoff_marked", url=url[:80], param=param,
                        status=status, n=marked)
