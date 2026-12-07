# -*- coding: utf-8 -*-
"""红蓝对抗裁决（P3）：红队复现 + 蓝队证伪。

规范里的 Refuter 是「独立一方，专门找理由推翻候选发现」。我们的 confirm_*
只做了「正向确认」，没有主动构造**证伪请求**，于是"确认"可能在下列情况下
站不住，却仍被写成漏洞：

  1. 复现失败：证据只出现过一次（目标抖动、会话过期、响应被缓存）。
  2. 不需要权限：匿名请求同样拿到目标物 → 这不是「越权/会话相关」的证据。
  3. 不区分输入：把参数换成诱饵值（__rb_decoy__）仍"确认" → 判据本身失灵。

红蓝裁决对一条 finding 做三件事：

  red    用原工具、原参数重放一次，必须再次得到 confirmed；
  anon   去掉会话再打一次（仅 confirm_file_read / confirm_idor）；
  decoy  把目标参数换成诱饵值再打一次（confirm_file_read 的 value、confirm_upload 的 filename）。

裁决结果写回 Finding.verification 与 status/confidence：

  red 失败（明确 refuted）→ REFUTED / L4
  decoy 仍 confirmed    → SURVIVED / L2（值不敏感：仍可上报，但不能声称"特定值读特定文件"）
  anon 仍 confirmed 且证据声明需要会话 → SURVIVED / L2（未授权访问，不能算"越权"）
  其余                  → 保持原档，记一票 SURVIVED

这里不直接调 HTTP，而是复用 executor 的工具执行器（confirm_* 自己会处理
编码矩阵、Cookie、预检），避免第二套请求实现。
"""
from __future__ import annotations

from typing import Any, Awaitable, Callable, Dict, List

import structlog

from . import finding as finding_lib

logger = structlog.get_logger(__name__)

#: 能参与裁决的确认工具
CONFIRM_TOOLS = (
    "confirm_file_read",
    "confirm_sqli",
    "confirm_idor",
    "confirm_upload",
)

#: 诱饵值：正常目标不会返回它的内容
DECOY = "__rb_decoy__"

RunTool = Callable[[str, Dict[str, Any]], Awaitable[Dict[str, Any]]]


def _out(res: Any) -> Dict[str, Any]:
    if isinstance(res, dict):
        return res
    return {}


def _confirmed(res: Any) -> bool:
    return str(_out(res).get("verdict") or "") == "confirmed"


def _with(base: Dict[str, Any], **over) -> Dict[str, Any]:
    out = dict(base or {})
    out.update(over)
    return out


async def _safe(run_tool: RunTool, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return _out(await run_tool(tool, args))
    except Exception as exc:  # noqa: BLE001
        logger.warning("redblue_probe_failed", tool=tool, error=str(exc)[:160])
        return {"ok": False, "verdict": "error", "error": str(exc)[:160]}


async def adjudicate(
    finding: finding_lib.Finding,
    *,
    tool: str,
    arguments: Dict[str, Any],
    run_tool: RunTool,
    target_fp: str = "",
) -> finding_lib.Finding:
    """对一条 finding 做红蓝裁决，返回（原地修改后的）finding。"""
    if finding is None or str(tool) not in CONFIRM_TOOLS:
        return finding
    base = dict(arguments or {})
    votes: List[Dict[str, Any]] = []

    # ── 红队：原样重放 ────────────────────────────────────────────
    red = await _safe(run_tool, tool, base)
    red_ok = _confirmed(red)
    votes.append({"kind": finding_lib.KIND_REPLAY, "engine": "redblue.red",
                  "verdict": str(red.get("verdict") or ""), "ok": red_ok})

    if not red_ok:
        # 只有"明确 refuted"才降级；blocked/inconclusive/error 是环境问题
        # （会话过期、登录页、目标抖动），不能拿来否定已有证据。
        if str(red.get("verdict") or "") == "refuted":
            _set(finding, finding_lib.STATUS_REFUTED, finding_lib.L4,
                 "复现失败：同一请求第二次被明确判为 refuted", votes)
            finding.provenance["redblue"] = {"verdict": "REFUTED", "target_fp": target_fp}
            logger.info("redblue_adjudicated", fid=finding.id, verdict="REFUTED",
                        reason="red_failed")
        else:
            finding.verification = list(finding.verification or []) + votes
            finding.provenance["redblue"] = {"verdict": "INCONCLUSIVE",
                                             "reason": "red_" + str(red.get("verdict") or ""),
                                             "target_fp": target_fp}
            logger.info("redblue_adjudicated", fid=finding.id, verdict="INCONCLUSIVE",
                        reason="red_" + str(red.get("verdict") or ""))
        return finding

    # ── 蓝队 1：诱饵值（判据是否区分输入）──────────────────────────
    decoy_args = None
    if tool == "confirm_file_read" and base.get("value"):
        decoy_args = _with(base, value="/%s" % DECOY)
    elif tool == "confirm_upload":
        decoy_args = _with(base, filename="%s.txt" % DECOY)
    if decoy_args is not None:
        decoy = await _safe(run_tool, tool, decoy_args)
        decoy_ok = _confirmed(decoy)
        votes.append({"kind": finding_lib.KIND_REPLAY, "engine": "redblue.decoy",
                      "verdict": str(decoy.get("verdict") or ""), "ok": decoy_ok,
                      "args": decoy_args})
        if decoy_ok:
            # 诱饵值也 confirmed：说明该端点对"值"不敏感（任意值都能取到目标物）。
            # 这不足以否定漏洞本身（仍可能是任意文件读取），但不足以支撑 L1
            # "特定值读到了特定文件"的强证据 → 降为 L2（仍可上报）。
            _set(finding, finding_lib.STATUS_SURVIVED, finding_lib.L2,
                 "诱饵值也 confirmed：端点对参数值不敏感，目标物不是该值的专属证据", votes)
            finding.provenance["redblue"] = {"verdict": "WEAK", "reason": "decoy_confirmed",
                                             "target_fp": target_fp}
            logger.info("redblue_adjudicated", fid=finding.id, verdict="WEAK",
                        reason="decoy_confirmed")
            return finding

    # ── 蓝队 2：匿名是否同样成立（是否真的依赖会话）────────────────
    if tool in ("confirm_file_read", "confirm_idor") and base.get("session"):
        anon_args = _with(base, session="")
        anon = await _safe(run_tool, tool, anon_args)
        anon_ok = _confirmed(anon)
        votes.append({"kind": finding_lib.KIND_REPLAY, "engine": "redblue.anon",
                      "verdict": str(anon.get("verdict") or ""), "ok": anon_ok})
        if anon_ok and _claims_session(finding):
            # 匿名也 confirmed：证据不再证明"需要会话"，但仍是可复现的漏洞
            # （未授权访问），降为 L2 而不是剔除。
            _set(finding, finding_lib.STATUS_SURVIVED, finding_lib.L2,
                 "匿名请求同样 confirmed：不能作为越权证据，但属未授权访问", votes)
            finding.provenance["redblue"] = {"verdict": "WEAK", "reason": "anon_confirmed",
                                             "target_fp": target_fp}
            logger.info("redblue_adjudicated", fid=finding.id, verdict="WEAK",
                        reason="anon_confirmed")
            return finding

    # ── 全部通过：保持原档 ────────────────────────────────────────
    votes.append({"kind": finding_lib.KIND_REPLAY, "engine": "redblue", "verdict": "SURVIVED"})
    finding.verification = list(finding.verification or []) + votes
    finding.provenance["redblue"] = {"verdict": "SURVIVED", "target_fp": target_fp}
    logger.info("redblue_adjudicated", fid=finding.id, verdict="SURVIVED",
                checks=len(votes))
    return finding


def _claims_session(finding: finding_lib.Finding) -> bool:
    """证据卡是否声称'需要会话/权限'。"""
    try:
        return bool(finding.evidence.reachability.get("auth_required"))
    except Exception:  # noqa: BLE001
        return False


def _set(finding: finding_lib.Finding, status: str, confidence: str,
         reason: str, votes: List[Dict[str, Any]]) -> None:
    finding.status = status
    finding.confidence = confidence
    finding.verification = list(finding.verification or []) + votes
    finding.fix = (finding.fix + "；红蓝裁决：" + reason) if finding.fix else reason


__all__ = ["CONFIRM_TOOLS", "DECOY", "adjudicate"]
