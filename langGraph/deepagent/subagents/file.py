# -*- coding: utf-8 -*-
"""FileAgent：文件读取/下载类确证，以及带文件字段的上传点确证。"""
from __future__ import annotations

from typing import Any, List

import structlog

from .base import BaseAgent, planner_of, target_of

logger = structlog.get_logger(__name__)

_FILE_HINTS = ("file", "path", "template", "theme", "download", "read",
               "export", "lang", "filename", "doc", "src", "page")


def _looks_fileish(name: str) -> bool:
    n = str(name or "").lower()
    return any(h in n for h in _FILE_HINTS)


class FileAgent(BaseAgent):
    name = "file"
    tools = ["confirm_file_read", "confirm_upload"]

    def plan(self, state: Any, *, limit: int = 0) -> List[Any]:
        pl = planner_of(state)
        if pl is None:
            return []
        # 1) 参数差异里出现文件类参数
        for d in (getattr(pl, "param_diffs", None) or []):
            if not isinstance(d, dict):
                continue
            url = str(d.get("url") or "")
            param = str(d.get("param") or "")
            if not (url and param):
                continue
            if str(d.get("signal") or "") == "file" or _looks_fileish(param):
                return [self.make_task(
                    goal=f"文件读取确证：{param} @ {url}",
                    tool="confirm_file_read",
                    arguments={"url": url, "param": param, "value": "", "method": "GET"},
                    hypothesis=f"参数 {param} 被当作文件路径/模板名使用",
                    expected="响应出现目标文件内容或独有标记；仅长度变化不算确认",
                    target=url, source="subagent",
                )]
        # 2) 表单里有文件字段 → 上传点
        surface = getattr(pl, "surface", None) or {}
        forms = surface.get("forms") if isinstance(surface, dict) else None
        origin = target_of(state)
        for f in (forms or []):
            if not isinstance(f, dict):
                continue
            action = str(f.get("action") or "")
            params = [str(p) for p in (f.get("params") or [])]
            field = next((p for p in params if _looks_fileish(p)), "")
            if not (action and field):
                continue
            url = action if action.startswith("http") else (origin + action if origin and action.startswith("/") else "")
            if not url:
                continue
            return [self.make_task(
                goal=f"文件上传确证：{field} @ {url}",
                tool="confirm_upload",
                arguments={"url": url, "field": field, "method": "POST"},
                hypothesis=f"上传点 {url} 接受 {field} 且无类型/内容校验",
                expected="上传被接受且无拒绝特征（弱证据，需结合落地路径判断）",
                target=url, source="subagent",
            )]
        return []

    def _after_result(self, state: Any, task: Any, res: Any, out: Any) -> None:
        """上传 confirmed 后把线索交给独立的 rce 代理（RCE 不专属 injection）。

        上传入口本身还不是 webshell：这里只写到 rce 的 pending handoff，等落地
        路径明确后由 root 或 rce 代理决定是否调用 webshell_exec。
        """
        if not isinstance(out, dict) or str(getattr(task, "tool", "")) != "confirm_upload":
            return
        if str(out.get("verdict") or "").lower() != "confirmed":
            return
        pl = planner_of(state)
        if pl is None:
            return
        args = getattr(task, "arguments", None) or {}
        url = str(out.get("url") or args.get("url") or "")
        if not url:
            return
        try:
            from . import handoffs
            handoffs.escalate(
                pl, from_agent=self.name, vuln_class="upload", url=url,
                param=str(args.get("field") or ""),
                method=str(args.get("method") or "POST"), sink="upload",
                source="file_agent", evidence=str(out.get("evidence") or "")[:200],
                payload_hint="上传已 confirmed；确定落地 webshell 路径后由 rce 代理验证命令执行",
            )
        except Exception:  # noqa: BLE001
            pass
