"""反思节点：结果评分/证据提取/证伪陪审团/收尾判定。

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
from urllib.parse import urlparse

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import InMemorySaver
from langchain_core.language_models import BaseChatModel
import structlog

from ..context import DeepAgentState, STEExperience, PlannerContext, ReflectorContext, ExecutorContext
from .. import surface_facts
from .. import chain as chain_lib
from .. import baseline_probes
from .. import param_hunt
from ..guard import AntiAddictionGuard
from ..mcp.executors.meta_executor import MetaToolExecutor
from ..memory import ContextCompressor
from ..agents import AgentOrchestrator

logger = structlog.get_logger(__name__)

# 连接层失败（端口关闭/拒绝/超时）的判定。只在 HTTP 类结果上生效：成功响应头里
# 也会出现 "connection: close"，所以必须同时看 status，避免把正常 200 判成掉线。
_CONN_FAIL_RE = re.compile(
    r"拒绝|refused|1006[01]|10013|10035|timed? ?out|超时|unreachable|"
    r"failed to establish|max retries exceeded|getaddrinfo|no route",
    re.I,
)
_HTTP_TOOLS = frozenset({
    "http_request", "http_surface", "probe_param", "enumerate_actions",
    "confirm_ssrf", "cred_spray", "browser_navigate",
})


def _is_http_result(result: Any) -> bool:
    """工具结果是否是"对目标发 HTTP 请求"的那一类。"""
    if not isinstance(result, dict):
        return False
    tool = str(result.get("tool") or "")
    return tool in _HTTP_TOOLS or result.get("status") is not None


def _connection_failed(result: Any) -> bool:
    """结果是否是连接层失败（没有拿到任何 HTTP 状态码 + 错误文本像掉线）。"""
    if not isinstance(result, dict):
        return False
    status = result.get("status")
    if status not in (None, 0, "", "None"):
        return False
    txt = " ".join(
        str(result.get(k) or "") for k in ("error", "output", "text", "body", "message")
    )
    return bool(_CONN_FAIL_RE.search(txt))



def _report_requested(state) -> bool:
    """用户这一轮是否点名要「报告」——只有点名时才跑完整报告生成。"""
    parts = [str(getattr(state, "current_goal", "") or "")]
    try:
        parts += [str(x) for x in (getattr(state.planner, "steering", None) or [])]
    except Exception:  # noqa: BLE001
        pass
    blob = " ".join(parts)
    return bool(re.search(r"报告|report|导出|总结文档", blob, re.I))


from .. import graph_support
from ..chain import mark_suspended
from ..graph_support import *
from .. import interaction as interaction_lib  # noqa: F401,F403


# 反思提示词的静态前缀（不含任何本轮数据）。
# provider 的前缀缓存只认「从头开始逐字节相同」的部分；旧实现把目标/轮次/结果放在最前面，
# 每轮都不同，于是 2026-11-27 实测 24 轮 reflector 调用 cache_hit_tok 恒为 0、每轮 6~18k 字符全价输入。
# 这里把判断标准/判断规则/输出格式固化成常量，动态数据一律接在后面。
_REFLECT_RULES = """你是一名严谨的渗透测试工程师，深度分析本轮测试结果，提取有价值的发现。\n\n━━━ 漏洞证据判断标准（严格执行）━━━\nconfirmed（已确认）— 必须同时满足：\n  · 有明确的技术证据（报错含 SQL 关键词 / SLEEP 延迟≥5s / 成功提取数据库数据 /\n    未授权访问到真实敏感内容 / SSRF 收到外联回调 / JWT alg:none 被接受）\n  · 证据与 payload 有直接因果关系，可复现\n\nsuspected（疑似）— 有迹象但缺乏确定性证据：\n  · 响应有差异但未获取实质数据\n  · 存在注入入口但被过滤，尚未成功提取\n  ⚠️ suspected 不算完成，下一轮必须继续深挖获取确定性证据\n\nno_finding — 结果为空、无响应差异、工具失败\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n判断规则：\n1. confirmed 漏洞 → has_new_finding=true，填写 confirmed_vuln 详情\n2. suspected → has_new_finding=false，在 next_direction 中说明需要继续的具体方向，并在 next_payloads 中给出3个具体可执行的 payload 变体\n3. no_finding → has_new_finding=false，next_payloads 给出换方向的思路或下一种注入类型\n4. ⚠️ goal_achieved 触发条件（缺一不可）：\n   - 所有适用方向（A01-A10 中未被预筛排除的不适用方向）均已被思考过\n   - 每个适用方向要么有 confirmed 证据，要么已被确认无漏洞（stalled 或 completed）\n   - 未完成（适用）方向数 = 0\n   - ⛔ 仅找到一个漏洞不能触发 goal_achieved：必须把所有适用方向都覆盖完（confirmed 或 stalled/completed），单点确认不构成测试完成\n5. 【轮数建议】rounds_suggestion 基于本轮进展评估总轮数是否需要调整：\n   - extend：confirmed 漏洞需深挖提取 / 当前方向刚出现有效响应且 pending 用例充足\n   - shrink：连续无发现且被拒策略堆积 / 剩余 pending 均为低价值重复\n   - keep：进展正常，按既定轮数推进\n6. 【组合利用沉淀】资产面板/门槛/下一跳是跨轮组合利用的关键，必须如实填写：\n   - asset_updates：本轮新获得且未来可利用的资产（获取到的源码/接口/参数/凭据/cookie/\n     可用的注入原语/文件读原语/已识别的过滤规则等），desc 一句话说清"这是什么牌"，\n     evidence 必须粘贴结果原文片段（不要复述）\n   - blocker_updates：本轮遇到但未突破的门槛（过滤/权限/二次校验），下一轮必须继续攻\n   - blockers_solved：本轮已突破的门槛（与 blocker_updates 的 desc 对应）\n   - suggested_next_steps：基于已有资产的组合利用下一跳候选（如"用已读到的源码中\n     X 函数的过滤缺陷，构造 Y 绕过读取 flag.php"），供 Planner 优先采纳\n7. 【字面值必须原样重放】若本轮响应/源码里读到了具体字面量（表单 value="…"、\n   token=…、验证码、csrf 值），必须在 summary/key_findings 里保留原文，并在\n   next_payloads 中给出「用该字面值原样提交」的 payload。\n   ⛔ 未用该字面值重放过之前，不允许判 no_finding，只能判 suspected：\n   用自己改写的变体（0000 / 123456 / x）测不通，不等于页面上那个原值不通。\n\n请以 JSON 格式输出:\n{\n    "summary": "本轮测试摘要（必须含：状态码/响应长度/关键响应片段/延迟时间，不要只写结论）",\n    "goal_achieved": false,\n    "has_new_finding": false,\n    "finding_level": "confirmed | suspected | no_finding",\n    "rounds_suggestion": {"action": "extend | shrink | keep", "reason": "调整理由（一句话）"},\n    "confirmed_vuln": {\n        "vuln_type": "漏洞类型（如 A03-SQL注入）",\n        "proof_brief": "证据一句话（如：SLEEP(5) 触发 5.2s 延迟，确认时间盲注）",\n        "proof_detail": "完整证据（响应片段/报错内容/数据/延迟时间）",\n        "payload": "使用的 payload"\n    },\n    "key_findings": ["发现要点1（含具体状态码/响应长度/片段）", "要点2"],\n    "next_direction": "下一步方向（suspected时必须说明：哪个参数/位置/注入类型还未测）",\n    "next_payloads": ["具体 payload 变体1", "具体 payload 变体2", "具体 payload 变体3"],\n    "asset_updates": [{"kind": "endpoint|param|source-code|credential|cookie|filter-rule|injection-primitive|file-read-primitive|other", "desc": "一句话", "evidence": "结果原文片段"}],\n    "blocker_updates": [{"desc": "一句话", "evidence": "结果原文片段"}],\n    "blockers_solved": ["已突破门槛的 desc"],\n    "suggested_next_steps": ["下一跳候选1", "下一跳候选2"],\n    "hypothesis_updates": [{"id": "已有假设填 H1；新假设留空", "claim": "一句话判断", "test": "怎么验证", "expected_signal": "看到什么算成立", "status": "open|confirmed|refuted|blocked", "evidence": "结果原文片段", "note": "否证原因/阻塞点"}],\n    "state_brief": "≤1200字滚动状态：目标/已确认/已否证/开放假设/阻塞/下一手"\n}"""


class ReflectorMixin:
    """反思节点：结果评分/证据提取/证伪陪审团/收尾判定。"""

    _EVIDENCE_SOURCE_PAT = re.compile(
        r"<\?php|class\s+\w+|function\s+\w+|def\s+\w+|preg_match"
        r"|file_get_contents|unserialize|SELECT\s|UNION\s|flag\{|token|session"
        r"|cookie|authorization|base64_decode|system\s*\(|eval\s*\(",
        re.IGNORECASE,
    )

    _SRC_CLASS_PAT = re.compile(r"(?<![\$\w@])class\s+(\w+)\s*[\{:]")

    _SRC_MAGIC_PAT = re.compile(
        r"function\s+__(construct|destruct|toString|wakeup|sleep|call|get|set|invoke|debugInfo)\s*\(",
        re.IGNORECASE,
    )

    _SRC_PROP_PAT = re.compile(r"(?:public|private|protected)\s+\$(\w+)")

    _SRC_DANGER_PAT = re.compile(
        r"(file_get_contents|unserialize|eval\s*\(|system\s*\(|exec\s*\(|shell_exec|passthru|include\s*\(|require\s*\()",
        re.IGNORECASE,
    )

    async def _reflector_node(self, state: DeepAgentState) -> DeepAgentState:
        """反思节点 - LLM 分析结果，判断目标完成度，触发压缩"""
        state = _normalize_state(state)
        logger.info("reflector_start", result_count=len(state.current_results))

        failures = [r for r in state.current_results if not r.get("success")]

        # 记录失败模式 / 触发 veto
        for failure in failures:
            error = failure.get("error", "")
            if error:
                state.reflector.record_failure(error)

        if failures and len(failures) > len(state.current_tasks) // 2:
            state.veto_triggered = True
            for failure in failures:
                tool = failure.get("task", {}).get("tool", "unknown")
                state.planner.rejected_strategies[tool] = failure.get("error", "执行失败")

        # LLM 反思
        if state.current_results:
            # 检查是否已经有确认的漏洞，如果有则减少重复测试
            has_confirmed_vulns = len(state.planner.confirmed_vulns) > 0

            # P0-1：本轮全部成功、没有新增事实、也没有拿到目标物时，反思的增量信息≈0，
            # 跳过 LLM 调用直接给最小反思（长跑每轮省 10~30s）。
            _facts_added = 0
            for _r in (state.current_results or []):
                if not isinstance(_r, dict):
                    continue
                _fa = _r.get("facts_added")
                _facts_added += len(_fa) if isinstance(_fa, list) else int(_fa or 0)
            _can_skip = (
                not failures
                and _facts_added == 0
                and int(getattr(state, "execution_round", 0) or 0) >= 2
                and bool(getattr(state.planner, "hypotheses", None))
                and not (state.planner.goal_artifact or {}).get("token")
            )
            if _can_skip:
                logger.info("reflector_llm_skipped", round=state.execution_round,
                            facts_added=0, results=len(state.current_results))
                reflection = {
                    "summary": "本轮任务全部成功，但没有新增事实或证据；按已登记的开放假设继续推进，不换方向。",
                    "findings": [],
                    "should_continue": True,
                    "confidence": "low",
                }
            else:
                reflection = await self._generate_reflection(state, has_confirmed_vulns)
            state.reflector.add_reflection(reflection)
            state.planner.latest_reflection = reflection

            # P0-1/P0-2：合并假设账本 + 记录滚动状态卡（失败不影响主流程）
            try:
                from .. import hypothesis as _hyp_mod
                _ups = reflection.get("hypothesis_updates")
                if not (isinstance(_ups, list) and _ups):
                    _ups = _hyp_mod.from_reflection(reflection)
                _led = _hyp_mod.merge(getattr(state.planner, "hypotheses", None) or [], _ups)
                state.planner.hypotheses = _led
                _brief = str(reflection.get("state_brief") or "").strip()
                if _brief:
                    state.planner.state_brief = _brief[:2000]
                logger.info("reflector_hypothesis_updated",
                            total=len(_led), open=_hyp_mod.counts(_led).get("open"))
            except Exception as _ehh:  # noqa: BLE001
                logger.warning("reflector_hypothesis_failed", error=str(_ehh)[:120])

            # ── 目标物机器实证：本轮工具原文出现 flag 形态就记下来 ──
            # 判据不交给 LLM（它会把"读到 flag 的提示页/正文"判成 no_finding）；
            # 只记第一条，后续不覆盖（报告要写最早拿到的那条）。
            if not (state.planner.goal_artifact or {}).get("token"):
                _artifact = _find_goal_artifact(state.current_results, state.execution_round)
                if _artifact:
                    state.planner.goal_artifact = _artifact
                    state.planner.chain_notes.append(
                        f"[R{state.execution_round}] 目标物实证：{_artifact['token']}"
                        f"（来自 {_artifact.get('tool') or '工具输出'}"
                        f"{'：' + _artifact['url'] if _artifact.get('url') else ''}）"
                    )
                    logger.info("goal_artifact_found",
                                token=str(_artifact.get("token"))[:60],
                                tool=_artifact.get("tool"),
                                url=str(_artifact.get("url") or "")[:120],
                                round=state.execution_round)

            # ── 「引用即验证」：本轮执行里用掉的字面值销账；反思里新读到
            #    的字面值登记为待闭环项，下一轮 Planner 必须原样重放 ──
            _exec_text = " ".join(
                json.dumps(r, ensure_ascii=False) for r in (state.current_results or [])
            )
            _rest, _verified = _consume_pending_verifications(
                state.planner.pending_verifications, _exec_text
            )
            for _p in _verified:
                state.planner.chain_notes.append(
                    f"[R{state.execution_round}] 引用即验证：字面值 {_p.get('token')} 已重放"
                )
                logger.info("pending_verification_consumed", token=_p.get("token"))
            _reflect_text = " ".join([
                str(reflection.get("summary") or ""),
                " ".join(str(k) for k in (reflection.get("key_findings") or [])),
                json.dumps(reflection.get("confirmed_vuln") or {}, ensure_ascii=False),
            ])
            state.planner.pending_verifications = _merge_pending_verifications(
                _rest,
                _extract_literal_tokens(_reflect_text),
                state.execution_round,
                state.planner.current_vuln_focus or "",
            )
            # 连续两轮都没被重放 → 放弃（避免清单卡死后续规划）
            _keep: List[Dict[str, Any]] = []
            for _p in state.planner.pending_verifications:
                if int(_p.get("tries") or 0) >= 2:
                    logger.warning(
                        "pending_verification_dropped",
                        token=_p.get("token"), tries=_p.get("tries"),
                    )
                    continue
                _keep.append(_p)
            state.planner.pending_verifications = _keep
            if _keep:
                logger.info(
                    "pending_verifications",
                    tokens=[p.get("token") for p in _keep],
                )

            # ── 对抗式验证（VerifierAgent 独立裁决角色）+ Finding 机器校验 ──
            # 模型只当"提出者"：confirmed 候选交独立裁决 Agent——证伪陪审团
            # (SURVIVED) → 机器硬校验（字段完备性 + L1/L2 定级）→ 复现协议；
            # 任一关不过即驳回降级。
            _cand = reflection.get("confirmed_vuln")
            _refute_record: Dict[str, Any] | None = None
            _machine_check: Dict[str, Any] | None = None
            _needs_evidence = False
            if _cand and reflection.get("finding_level") == "confirmed":
                _cand["round"] = state.execution_round
                if _cand.get("vuln_type"):
                    _cand["vuln_type"] = _norm_dir(_cand["vuln_type"])

                _verdict = await self.orchestrator.verifier.evaluate(_cand, state.current_results)

                # 2026-12-02 实测：弱口令命中是"301 + len=0"，而错误口令是"200 + 错误页"，
                # 证伪者看 status 与 len 自相矛盾就判 REFUTED，把真命中打回 suspected；
                # 但服务端已经用命中会话回访过后台页（200 且非登录页），这是机器级证据，
                # 应当压过证伪者的文本推断。
                _auth_proven = bool(getattr(state.planner, "auth_session", "") or "")
                _cand_text = json.dumps(_cand, ensure_ascii=False, default=str)
                _override_refute = bool(
                    _verdict.verdict == "REFUTED"
                    and _auth_proven
                    and ("凭据" in _cand_text or "弱口令" in _cand_text
                         or "cred_spray" in _cand_text or "身份认证" in _cand_text)
                )
                if _override_refute:
                    logger.info(
                        "vuln_refute_overridden_by_verified_session",
                        vuln_type=_cand.get("vuln_type"),
                        session=getattr(state.planner, "auth_session", ""),
                        rebuttal=str(_verdict.refutation.rebuttal)[:120]
                        if _verdict.refutation else "",
                    )

                # 回写为持久化 dict（下游 _survived 判定 / chain_notes /
                # summarizer 依赖这些键名与嵌套结构，必须与旧结构一致）
                if _verdict.refutation:
                    _refute_record = {
                        "verdict": _verdict.refutation.verdict,
                        "rebuttal": str(_verdict.refutation.rebuttal)[:200],
                        "votes": _verdict.refutation.votes,
                    }
                    _cand["refute"] = _refute_record
                if _verdict.machine_check:
                    _machine_check = _verdict.machine_check.model_dump()

                if _verdict.verdict == "REFUTED" and not _override_refute:
                    # 证伪者多数裁定驳回
                    _cand["refute_reason"] = str(
                        (_verdict.refutation.refuted_check
                         if _verdict.refutation else "")
                        or (_verdict.refutation.rebuttal
                            if _verdict.refutation else "") or ""
                    )[:200]
                    state.planner.suspected_vulns.append(_cand)
                    reflection["finding_level"] = "suspected"
                    logger.warning(
                        "vuln_refuted_downgraded",
                        vuln_type=_cand.get("vuln_type"),
                        rebuttal=str(_verdict.refutation.rebuttal)[:100]
                        if _verdict.refutation else "",
                    )
                elif _verdict.verdict == "INCONCLUSIVE":
                    # 证据链缺环（输出被截断 / 缺基线对照 / 缺响应体）：不丢弃，
                    # 降为 suspected 并登记"缺什么"，下一轮 Planner 必须补证。
                    _miss = list(_verdict.refutation.missing) if _verdict.refutation else []
                    _cand["inconclusive"] = {
                        "missing": _miss,
                        "rebuttal": str(_verdict.refutation.rebuttal)[:200]
                        if _verdict.refutation else "",
                        "votes": _verdict.refutation.votes if _verdict.refutation else {},
                    }
                    state.planner.suspected_vulns.append(_cand)
                    reflection["finding_level"] = "suspected"
                    reflection["evidence_gaps"] = _miss
                    _needs_evidence = True
                    state.planner.evidence_gaps = _merge_evidence_gaps(
                        state.planner.evidence_gaps, _miss,
                        state.planner.current_vuln_focus or "",
                        state.execution_round,
                    )
                    logger.warning(
                        "vuln_inconclusive_needs_evidence",
                        vuln_type=_cand.get("vuln_type"),
                        missing=_miss[:3],
                        votes=(_verdict.refutation.votes if _verdict.refutation else {}),
                    )
                else:
                    # SURVIVED → Finding 机器校验关卡：缺席项即驳回，通过定级 L1/L2
                    _cand["machine_check"] = _machine_check
                    if not _machine_check or not _machine_check["passed"]:
                        _cand["machine_reject"] = (_machine_check or {}).get("problems", [])
                        state.planner.suspected_vulns.append(_cand)
                        reflection["finding_level"] = "suspected"
                        logger.warning(
                            "vuln_machine_rejected",
                            vuln_type=_cand.get("vuln_type"),
                            problems=(_machine_check or {}).get("problems", []),
                        )
                    else:
                        # ── L5-3 证据回读：Planner 引用的 E{id} 必须真实存在，
                        #    且原文能对上 payload 或硬信号，否则同样降级 suspected
                        _ev_ok, _ev_reason = self.orchestrator.verifier.verify_evidence(
                            _cand, state.planner.evidence_vault
                        )
                        if not _ev_ok:
                            _cand["evidence_reject"] = _ev_reason
                            state.planner.suspected_vulns.append(_cand)
                            reflection["finding_level"] = "suspected"
                            logger.warning("vuln_evidence_unverifiable",
                                           vuln_type=_cand.get("vuln_type"),
                                           reason=_ev_reason)
                        else:
                            _cand["confidence_level"] = _verdict.confidence_level
                            # ── 复现协议：重放候选代码验证证据可重现；
                            #    L1 无复现证据 → 自动降 L2（文章 §7 机器规则）──
                            _poc = _verdict.poc
                            _cand["poc"] = _poc
                            if _cand["confidence_level"] == "L1" and not _poc.get("reproduced"):
                                _cand["confidence_level"] = "L2"
                                _poc["auto_downgraded"] = "L1->L2: 无复现证据"
                                logger.info(
                                    "poc_not_reproduced_downgraded",
                                    vuln_type=_cand.get("vuln_type"),
                                    reason=str(_poc.get("reason"))[:100],
                                )

            # ── 利用链进度沉淀：关键发现 + 确认证据写入 chain_notes，
            #    供下一轮 Planner 基于已有要素继续构造多步利用──────
            _chain_new: List[str] = []
            if reflection.get("finding_level") == "confirmed" and reflection.get("confirmed_vuln"):
                cv = reflection["confirmed_vuln"]
                _chain_new.append(
                    f"[R{state.execution_round + 1}] 确认(SURVIVED/{cv.get('confidence_level', 'L2')}) "
                    f"{str(cv.get('vuln_type', ''))[:36]}: {str(cv.get('proof_brief', ''))[:110]}"
                    f" | payload: {str(cv.get('payload', ''))[:110]}"
                )
                if cv.get("poc"):
                    _poc = cv["poc"]
                    _chain_new.append(
                        f"[R{state.execution_round + 1}] 复现验证: "
                        f"{'通过' if _poc.get('reproduced') else '未通过: ' + str(_poc.get('reason', ''))[:60]}"
                    )
            elif reflection.get("confirmed_vuln") and _refute_record and _refute_record.get("verdict") == "REFUTED":
                cv = reflection["confirmed_vuln"]
                _chain_new.append(
                    f"[R{state.execution_round + 1}] 候选被证伪: {str(cv.get('vuln_type', ''))[:40]} "
                    f"| 反驳: {str(cv.get('refute_reason', ''))[:120]}"
                )
            elif reflection.get("confirmed_vuln") and _refute_record and _refute_record.get("verdict") == "INCONCLUSIVE":
                cv = reflection["confirmed_vuln"]
                _miss = (cv.get("inconclusive") or {}).get("missing") or []
                _chain_new.append(
                    f"[R{state.execution_round + 1}] 候选待补证: {str(cv.get('vuln_type', ''))[:40]} "
                    f"| 缺: {'; '.join(str(m) for m in _miss)[:140]}"
                )
            elif reflection.get("confirmed_vuln") and _machine_check and not _machine_check.get("passed"):
                cv = reflection["confirmed_vuln"]
                _chain_new.append(
                    f"[R{state.execution_round + 1}] 候选被机器校验驳回: {str(cv.get('vuln_type', ''))[:40]} "
                    f"| 原因: {'; '.join(str(p) for p in cv.get('machine_reject', []))[:120]}"
                )
            for f in (reflection.get("key_findings") or [])[:4]:
                _chain_new.append(f"[R{state.execution_round + 1}] {str(f)[:150]}")
            if _chain_new:
                state.planner.chain_notes = (state.planner.chain_notes + _chain_new)[-16:]

            # ── 攻击资产面板结构化更新（LLM 提取，服务端按 kind+desc 去重合并；
            #    evidence 保留原文，禁止复述 → 下一轮可精确复用）─────────
            _round_no = state.execution_round + 1
            _a_keys = {f"{str(a.get('kind'))}|{str(a.get('desc'))[:60]}" for a in state.planner.assets}
            for a in (reflection.get("asset_updates") or [])[:6]:
                if not isinstance(a, dict) or not a.get("desc"):
                    continue
                _k = f"{str(a.get('kind'))}|{str(a.get('desc'))[:60]}"
                if _k in _a_keys:
                    continue
                a["round"] = _round_no
                a["evidence"] = str(a.get("evidence") or "")[:250]
                # 域标签：标记资产来源域，供跨域联动（如 web 域凭据 → ai-llm 域 MCP 攻击）
                a["domain"] = _CODE_TO_DOMAIN.get(_dir_code(state.planner.current_vuln_focus or ""), "")
                state.planner.assets.append(a)
                _a_keys.add(_k)
            state.planner.assets = state.planner.assets[-24:]

            # ── 未破门槛更新：新门槛入列、已突破的移出 ─────────────────
            _solved = {str(s)[:80] for s in (reflection.get("blockers_solved") or [])}
            if _solved:
                state.planner.blockers = [
                    b for b in state.planner.blockers
                    if str(b.get("desc"))[:80] not in _solved
                ]
            _b_keys = {str(b.get("desc"))[:80] for b in state.planner.blockers}
            for b in (reflection.get("blocker_updates") or [])[:4]:
                if not isinstance(b, dict) or not b.get("desc"):
                    continue
                if str(b.get("desc"))[:80] in _b_keys:
                    continue
                b["round"] = _round_no
                b["evidence"] = str(b.get("evidence") or "")[:250]
                state.planner.blockers.append(b)
                _b_keys.add(str(b.get("desc"))[:80])
            state.planner.blockers = state.planner.blockers[-8:]

            # ── 证据原文库自动提取（服务端，非 LLM 复述；复用智能截断保留
            #    错误码/源码片段等诊断原文，防止摘要丢细节）─────────────
            _new_ev = self._extract_evidence(state.current_results, _round_no)
            if _new_ev:
                state.planner.evidence_vault = (state.planner.evidence_vault + _new_ev)[-24:]

            # ── P0 强制层：路由语法族账本 + 信息增益计分 ──────────────
            # 死族由服务端按"同族累计 ≥4 次、0 次可达"判定，不靠 LLM 自省；
            # 增益 = 新唯一 URL 数 + 2×新证据数，连续 2 轮 0 增益即强制换向。
            _stats, _fresh_dead, _gain, _new_urls = _update_route_stats(
                state.planner.route_stats or {},
                state.current_results,
                state.planner.seen_urls or [],
            )
            state.planner.route_stats = _stats
            if _new_urls:
                state.planner.seen_urls = (state.planner.seen_urls + _new_urls)[-200:]
            _gain += 2 * len(_new_ev or [])
            state.planner.last_gain = _gain
            if _gain > 0:
                state.planner.zero_gain_streak = 0
            else:
                state.planner.zero_gain_streak = int(state.planner.zero_gain_streak or 0) + 1
            if _fresh_dead:
                state.planner.dead_routes = list(dict.fromkeys(
                    (state.planner.dead_routes or []) + _fresh_dead
                ))[-_ROUTE_MAX_DEAD:]
                logger.warning("route_grammar_dead", grammars=_fresh_dead,
                               stats={g: _stats.get(g) for g in _fresh_dead})
            logger.info("route_stats", gain=_gain, zero_streak=state.planner.zero_gain_streak,
                        grammars=len(_stats), dead=len(state.planner.dead_routes or []))

            # ── 源码情报强制衔接（问题二：信息收集 → 利用 脱节）────────
            # 服务端确定性解析本轮输出中的 类/魔术方法/属性/危险调用 → 结构
            # 化入资产面板（复用 _a_keys 去重 + 域标签），并写 chain_notes
            # 强制下一轮任务基于已解析结构构造 payload，禁止盲猜类名/属性。
            _src_intel = self._extract_source_intel(state.current_results, _round_no)
            _src_notes: List[str] = []
            for _si in _src_intel:
                _k = f"{str(_si.get('kind'))}|{str(_si.get('desc'))[:60]}"
                if _k in _a_keys:
                    continue
                _si["domain"] = str(_si.get("domain") or _CODE_TO_DOMAIN.get(
                    _dir_code(state.planner.current_vuln_focus or ""), ""))
                state.planner.assets.append(_si)
                _a_keys.add(_k)
                _src_notes.append(
                    f"[R{_round_no}] 源码情报: 类 {', '.join(_si.get('classes') or [])[:36]}"
                    f" 魔术方法 {', '.join(_si.get('magic_methods') or [])[:24]}"
                    f" → 下一轮构造 payload 必须基于此，禁止盲猜类名/属性名"
                )
            if _src_notes:
                state.planner.assets = state.planner.assets[-24:]
                state.planner.chain_notes = (state.planner.chain_notes + _src_notes)[-16:]

            # 确认漏洞 → 写入 confirmed_vulns，并标记方向完成、触发 pivot
            # 对抗式验证关卡：仅证伪者判 SURVIVED 的候选允许进入 confirmed_vulns
            confirmed_vuln = reflection.get("confirmed_vuln")
            _survived = (
                confirmed_vuln
                and reflection.get("finding_level") == "confirmed"
                and (confirmed_vuln.get("refute") or {}).get("verdict") == "SURVIVED"
                and (confirmed_vuln.get("machine_check") or {}).get("passed") is True
            )
            if _survived:
                # 该方向已定论：清掉它的补证缺口，避免下一轮继续挂碍
                state.planner.evidence_gaps = [
                    g for g in state.planner.evidence_gaps
                    if str(g.get("focus") or "")
                    != (state.planner.current_vuln_focus or "")
                ]
                confirmed_vuln["round"] = state.execution_round
                if confirmed_vuln.get("vuln_type"):
                    confirmed_vuln["vuln_type"] = _norm_dir(confirmed_vuln["vuln_type"])
                existing_types = {v.get("vuln_type") for v in state.planner.confirmed_vulns}
                if confirmed_vuln.get("vuln_type") not in existing_types:
                    state.planner.confirmed_vulns.append(confirmed_vuln)
                    logger.info(
                        "confirmed_vuln_added",
                        vuln_type=confirmed_vuln.get("vuln_type"),
                        proof=confirmed_vuln.get("proof_brief"),
                    )
                    # 自动将已确认漏洞写入知识库，供后续目标测试参考
                    self._save_vuln_to_knowledge(confirmed_vuln)
                # 将当前方向标记为已完成，自动推进到下一个 Top10 方向
                current_focus = state.planner.current_vuln_focus
                if current_focus and current_focus not in state.planner.completed_directions:
                    state.planner.completed_directions.append(current_focus)
                    logger.info("direction_completed", focus=current_focus)
                # 触发 pivot 继续测下一个方向（除非 goal_achieved）
                if not reflection.get("goal_achieved"):
                    state.planner.force_pivot = True
                    state.reflector.stall_counter = 0  # 重置停滞计数

            # 目标已完成 → 标记退出（首轮不可能完成，强制忽略 LLM 的误判）
            _has_artifact = bool((getattr(state.planner, "goal_artifact", None) or {}).get("token"))
            if reflection.get("goal_achieved") and state.execution_round >= 1 and _has_artifact:
                state.should_continue = False
                logger.info("goal_achieved", round=state.execution_round)
            elif reflection.get("goal_achieved") and not _has_artifact:
                reflection["goal_achieved"] = False
                logger.info("goal_achieved_blocked_no_artifact", round=state.execution_round)
            else:
                reflection["goal_achieved"] = False

            # 补证缺口按轮回流：每轮算一次"错过"，两轮没补上就自动放弃
            state.planner.evidence_gaps = _advance_evidence_gaps(
                state.planner.evidence_gaps
            )

            # ── 轮数收敛：连续多轮 no_finding 且无补证缺口 → 提前收尾 ─────
            # 空转的每一轮都要付一次 planner + reflector（≈1.5-2 万 token），
            # 目标已经没料时把计划轮数压到本轮，比跑满默认轮数更划算。
            _level_now = reflection.get("finding_level") or "no_finding"
            if _level_now == "no_finding" and not _needs_evidence:
                state.planner.no_finding_streak = int(
                    state.planner.no_finding_streak or 0) + 1
            else:
                state.planner.no_finding_streak = 0
            # suspected 也算"没确认"：它会反复重排同类任务却迟迟不落定，
            # 连续 N 轮都没 confirmed 就收敛收尾（可用 CONVERGE_UNPRODUCTIVE_ROUNDS 调）
            if _level_now == "confirmed":
                state.planner.unproductive_streak = 0
            else:
                state.planner.unproductive_streak = int(
                    state.planner.unproductive_streak or 0) + 1
            _maybe_converge_rounds(state)
            # 收敛标定埋点：每轮记录空窗/未确认进度，供事后用真实跑批标定阈值
            # （2026-11-29：3 轮空窗 / 5 轮未确认是拍脑袋定的，先用数据看分布）
            try:
                logger.info(
                    "round_streak",
                    round=int(getattr(state, "execution_round", 0) or 0),
                    level=_level_now,
                    no_finding_streak=int(state.planner.no_finding_streak or 0),
                    unproductive_streak=int(state.planner.unproductive_streak or 0),
                    needs_evidence=bool(_needs_evidence),
                    tasks=len(getattr(state, "current_tasks", None) or []),
                    confirmed=len(getattr(state.planner, "confirmed_vulns", None) or []),
                    chains=len(getattr(state.planner, "chains", None) or []),
                    pending_cases=graph_support._plan_pending_cases(
                        getattr(state.planner, "test_plan", None)),
                    open_scenarios=graph_support._scenarios_open(
                        getattr(state.planner, "scenarios", None) or []),
                    suspected=len(getattr(state.planner, "suspected_vulns", None) or []),
                    routes=len(((getattr(state.planner, "surface", None) or {}).get("routes")) or []),
                )
            except Exception:  # noqa: BLE001
                pass

            # 停滞检测：只有 confirmed 才算有新发现
            # stall_threshold 随 max_iterations 自动缩放，轮次少时切换更快
            stall_threshold = max(3, self.max_iterations // 6)

            # 如果已经有确认的漏洞，降低停滞阈值以更快切换
            if has_confirmed_vulns:
                stall_threshold = max(2, stall_threshold // 2)

            has_new_finding = (reflection.get("finding_level") == "confirmed")
            # 第一次 suspected 不推进停滞计数：刚看到证据的那一轮若立刻
            # pivot，字面量还没重放就被推走（实网靶场验证码案例）
            _streak = _update_suspected_streak(
                state.planner.suspected_streak,
                state.planner.current_vuln_focus or "",
                reflection.get("finding_level") or "no_finding",
            )
            if _stall_suppressed_by_suspected(_streak):
                should_pivot = False
                logger.info(
                    "suspected_grace_round",
                    focus=state.planner.current_vuln_focus,
                    streak=_streak,
                )
            else:
                should_pivot = state.reflector.tick_stall(
                    has_new_finding, state.planner.current_vuln_focus,
                    stall_threshold=stall_threshold,
                )
            if (should_pivot and not reflection.get("goal_achieved")
                    and not state.planner.force_pivot and not _needs_evidence):
                state.planner.force_pivot = True
                logger.warning(
                    "stall_detected_force_pivot",
                    focus=state.planner.current_vuln_focus,
                    stall_counter=state.reflector.stall_counter,
                    stall_threshold=stall_threshold,
                )

            # ── 信息增益硬门槛：连续 N 轮没拿到任何新 URL / 新证据 → 换向 ──
            # 与 stall 的区别：stall 看"有没有 confirmed"，这里看"有没有新信息"，
            # 专治"一直在猜路径、每轮都 404、但没有任何 confirmed 所以永不换向"。
            if (int(state.planner.zero_gain_streak or 0) >= _ZERO_GAIN_ROUNDS
                    and not state.planner.force_pivot
                    and not _needs_evidence
                    and not reflection.get("goal_achieved")):
                state.planner.force_pivot = True
                logger.warning(
                    "zero_gain_force_pivot",
                    focus=state.planner.current_vuln_focus,
                    zero_streak=state.planner.zero_gain_streak,
                )
                state.planner.zero_gain_streak = 0

            # 提取 STE 经验
            successful = [r for r in state.current_results if r.get("success")]
            if successful:
                ste = await self._extract_ste_experience(state, successful[0])
                if ste:
                    state.reflector.persistent_insights.append(ste)
                    if self.ste_callback:
                        try:
                            await self.ste_callback(ste)
                        except Exception as e:
                            logger.warning("ste_callback_failed", error=str(e))

        # ── 轮次记录：把本轮"决策+结果"压成一条消息写入 messages ──────────
        # 旧实现只把用户目标塞进 messages、之后从不追加，_state_to_messages 永远
        # 只有 1 条 → 压缩器空转（should_compress 恒 False，压缩节点从不执行）。
        state.messages.append({"role": "assistant", "content": self._round_record(state)})

        state.execution_round += 1

        # 检查是否需要压缩上下文（消息数 ≥20 即压缩：每轮一条，50 条的默认阈值
        # 在 max_iterations=50 的设定下等价于永不触发）
        lc_messages = self._state_to_messages(state)
        if (self.compressor.should_compress(lc_messages, state.execution_round)
                or len(state.messages) >= 20):
            state.compression_needed = True

        return state

    def _should_continue(self, state: DeepAgentState) -> Literal["continue", "compress", "summarize", "end", "pause"]:

        # 连接层失败（端口关闭/拒绝/超时）：不是"无漏洞"，单独停机。
        # 2026-12-13 24310：实例中途下线，结果里的错误文本落在 text/output 里、
        # 且一轮内混着本地工具结果，旧判定（只认 error/output 且要求全部结果失败）
        # 没命中，白烧两轮。改为只看 HTTP 类结果，连续两轮全不可达即收尾。
        _res = list(state.current_results or [])
        if _res and not (state.planner.goal_artifact or {}).get("token"):
            _http = [r for r in _res if _is_http_result(r)]
            _bad = [r for r in _http if _connection_failed(r)]
            if _http and len(_bad) == len(_http):
                state.planner.unreachable_rounds = int(
                    getattr(state.planner, "unreachable_rounds", 0) or 0) + 1
                logger.warning("target_unreachable_round",
                               round=state.execution_round,
                               rounds=state.planner.unreachable_rounds,
                               n=len(_http))
                if state.planner.unreachable_rounds >= 2 or len(_http) >= 3:
                    state.planner.stop_reason = "target_unreachable"
                    logger.info("target_unreachable_stop",
                                results=len(_http),
                                rounds=state.planner.unreachable_rounds)
                    return "summarize"
            elif _http:
                state.planner.unreachable_rounds = 0
        state = _normalize_state(state)
        if str(getattr(state.planner, "stop_reason", "") or "") == "no_threat_model":
            logger.error("no_threat_model_to_summarize",
                         failures=getattr(state.planner, "threat_model_failures", 0))
            return "summarize"
        _plan_total = state.planner.total_rounds or self.max_iterations

        # 目标物已实证（工具原文里读到 flag）→ 直接收尾并在报告里写"已拿到"。
        # 放在最前面：LLM 可能判 no_finding、场景可能挂着 blocked，但实物在手就是达成。
        _artifact = getattr(state.planner, "goal_artifact", None) or {}
        if isinstance(_artifact, dict) and _artifact.get("token"):
            if state.planner.stop_reason != _STOP_GOAL:
                logger.info("goal_artifact_achieved_to_summarize",
                            round=state.execution_round,
                            token=str(_artifact.get("token"))[:60],
                            tool=_artifact.get("tool"))
            state.planner.stop_reason = _STOP_GOAL
            return "summarize"

        # 停滞收敛（5.3）：连续多轮没新证据、也没有在等用户 → 确定性收尾。
        # 放在轮数判断之前：否则剩余轮次继续空转，每轮仍要付一次 planner + reflector。
        if bool(getattr(state.planner, "converged", False)):
            state.planner.stop_reason = _STOP_NO_FINDING
            logger.info("converged_to_summarize",
                        round=state.execution_round,
                        stop_reason=state.planner.stop_reason,
                        pending_cases=_plan_pending_cases(state.planner.test_plan),
                        open_scenarios=_scenarios_open(state.planner.scenarios or []))
            return "summarize"

        # ── 同轮交互暂停（S5）────────────────────────────────────
        # 有"待回答的卡点问题"时不收尾：走 pause 节点原地等用户回答，
        # 回答后同一张图从 planner 继续（不再新开一次 run、不重新测绘）。
        # 放在轮数判断之前——轮数用尽时如果还在等用户，也应该等而不是先总结。
        _pause_q = [q for q in _pending_questions(state.planner) if isinstance(q, dict)]
        # 只有"真有一次运行在等"才暂停：session_id 由 chat_server 在启动 run 时注入，
        # 单测/离线跑图没有它会走原来的收尾路径（语义不变，测试也就不用打桩）。
        if (interaction_lib.enabled() and _pause_q
                and str(getattr(self, "session_id", "") or "")
                and int(getattr(state.planner, "pause_count", 0) or 0) < interaction_lib.max_pauses()):
            logger.info("interaction_pause_requested", round=state.execution_round,
                        qids=[str(q.get("id")) for q in _pause_q][:4],
                        pause_count=int(getattr(state.planner, "pause_count", 0) or 0))
            return "pause"

        # 轮数耗尽（计划总轮数 或 max_iterations 硬上限）→ 一律进入 summarizer 生成最终报告。
        # 原实现 max_iterations 分支返回 "end" 静默退出、吞掉总结（summarizer 自身有兜底
        # 报告且异常不抛出，"end" 兜底路径只会导致无总结收场）。
        # state.execution_round 在 reflector 节点末尾已 +1，表示"下一轮索引"，
        # 因此用 >= 判断，确保实际执行 _plan_total 轮（而非提前一轮）。
        if state.execution_round >= min(_plan_total, self.max_iterations):
            # 已确认漏洞时优先判"目标达成"（历史 bug：成功读到 flag 仍报 blocked_by_user）
            _art = getattr(state.planner, "goal_artifact", None) or {}
            _art_ok = isinstance(_art, dict) and bool(_art.get("token"))
            if state.planner.confirmed_vulns and _art_ok:
                state.planner.stop_reason = _STOP_GOAL
                logger.info("plan_rounds_exhausted_goal_achieved",
                            round=state.execution_round,
                            confirmed=len(state.planner.confirmed_vulns))
                return "summarize"
            # 若停下时仍有待回答的卡点问题/被阻塞场景，语义上不是"轮数用完"，
            # 而是"在等用户提供前提"——报告与前端要据此提示用户去回答。
            _q_pending = _pending_questions(state.planner)
            _blocked_scn = any(str(s.get("status") or "") == "blocked"
                               for s in (state.planner.scenarios or [])
                               if isinstance(s, dict))
            # P0 卡点隔离：open blocker 也算"在等用户"，不能报成"轮数用完"
            _open_blk = _pending_blockers(state.planner)
            _has_gain = bool(state.planner.confirmed_vulns
                             or (state.planner.goal_artifact or {}).get("token"))
            # 只有"确实有一条问题在等回答"才算 blocked_by_user；仅模型自己把场景标成
            # blocked（没有任何待回答问题/开放卡点）时若报 blocked_by_user，报告会说
            # "请回答上方问题"而上面一条都没有（2026-11-29 e2e 实测）。
            # 只有"待答问题"才算等用户；仅开放链 blocker（模型没更新 blocked_at）
            # 不应把收尾判成 blocked_by_user（2026-12-07 26954：Q4 已答仍被误判）。
            _open_blk_q = [b for b in (_open_blk or []) if str(b.get("question_id") or "")]
            _waiting_user = bool(_q_pending or _open_blk_q)
            if _waiting_user:
                # 已经拿到部分战果、只是某条链还在等前提 → blocked_partial，
                # 报告要区分"全卡住"和"部分完成、部分等你给前提"
                state.planner.stop_reason = (_STOP_BLOCKED_PARTIAL if _has_gain
                                             else _STOP_BLOCKED)
                # 卡点没回答之前，这条链**挂起**而不是"结束/失败"：报告与前端都写
                # "等你回答，回答后从 blocked_at 继续"，并把状态落盘（chat_server 负责）。
                _qids = [str(q.get("id")) for q in _q_pending if isinstance(q, dict)]
                _n_susp = mark_suspended(state.planner.chains or [], _qids)
                state.planner.suspended = True
                logger.info("chains_suspended", count=_n_susp, qids=_qids[:4],
                            stop_reason=state.planner.stop_reason,
                            round=state.execution_round)
            elif _blocked_scn and _has_gain:
                state.planner.stop_reason = _STOP_BLOCKED_PARTIAL
            else:
                state.planner.stop_reason = _STOP_ROUNDS
            logger.info("plan_rounds_exhausted_to_summarize",
                        round=state.execution_round, total=_plan_total,
                        max_iter=self.max_iterations,
                        stop_reason=state.planner.stop_reason,
                        pending_questions=len(_q_pending),
                        open_blockers=len(_open_blk))
            return "summarize"

        # 目标达成 或 剩余最后一轮 → 收尾总结
        if not state.should_continue:
            # LLM 的 "goal_achieved" 只是自我判断：既没有机器实证的目标物、也没有
            # confirmed 漏洞时不能报"目标达成"（2026-11-27 gate1 实测出现过
            # stop_reason=goal_achieved 但报告首句写"尚未拿到 flag"的自相矛盾）。
            # 降级为"在等用户/轮数用完"，让报告如实说明缺口。
            # 2026-12-11 24753 实测：有 1 条 confirmed 但没目标物，仍被判 goal_achieved。
            # "拿到 flag"只能由机器目标物证明；confirmed 漏洞 ≠ 目标达成。
            _has_artifact = bool((state.planner.goal_artifact or {}).get("token"))
            _has_evidence = _has_artifact
            if not _has_evidence:
                _q_pending = _pending_questions(state.planner)
                _open_blk = _pending_blockers(state.planner)
                _blocked_scn = any(str(s.get("status") or "") == "blocked"
                                   for s in (state.planner.scenarios or [])
                                   if isinstance(s, dict))
                # 只有"确实有待答问题"才算等用户：open blocker 若没有对应的
                # pending 问题（已被回答/自动收口/仅模型标记），不能判 blocked_by_user
                # （2026-12-11 23831 实测：Q2 已 autoclose，收尾仍报 blocked_by_user）。
                _open_blk_q2 = [b for b in (_open_blk or [])
                                if str(b.get("question_id") or "")]
                if _open_blk and not _open_blk_q2:
                    logger.info("open_blockers_ignored_without_pending",
                                count=len(_open_blk), round=state.execution_round)
                state.planner.stop_reason = (_STOP_BLOCKED
                                             if (_q_pending or _open_blk_q2 or _blocked_scn)
                                             else _STOP_ROUNDS)
                if state.planner.stop_reason == _STOP_BLOCKED and _q_pending:
                    # 模型主动说"不继续"但确实是卡在提问上：同样把链挂起，
                    # 别让报告读起来像"这条链失败结束了"。
                    _qids = [str(q.get("id")) for q in _q_pending if isinstance(q, dict)]
                    _n_susp = mark_suspended(state.planner.chains or [], _qids)
                    state.planner.suspended = True
                    logger.info("chains_suspended", count=_n_susp, qids=_qids[:4],
                                stop_reason=state.planner.stop_reason,
                                round=state.execution_round)
                logger.info("goal_achieved_without_evidence_downgraded",
                            stop_reason=state.planner.stop_reason,
                            pending_questions=len(_q_pending),
                            open_blockers=len(_open_blk),
                            blocked_scenarios=_blocked_scn,
                            round=state.execution_round)
                return "summarize"
            state.planner.stop_reason = _STOP_GOAL
            logger.info("goal_achieved_to_summarize")
            return "summarize"

        # 计划驱动：测试文档全部用例达到终态（无 pending）→ 允许提前收尾。
        # 但必须"有战果"或"方向覆盖过半"：否则 Planner 只需把用例批量标 done 就能
        # 结束（跑空），这也是旧实现里 1-2 轮就收场的原因之一。
        _stop = _coverage_stop_reason(state)
        if _stop:
            state.planner.stop_reason = _stop
            logger.info("coverage_complete_to_summarize", round=state.execution_round,
                        stop_reason=_stop,
                        pending_cases=_plan_pending_cases(state.planner.test_plan),
                        open_scenarios=_scenarios_open(state.planner.scenarios),
                        chains=len(state.planner.chains or []))
            return "summarize"

        if state.compression_needed:
            return "compress"

        if state.veto_triggered:
            state.veto_triggered = False
            return "continue"

        return "continue"

    async def _pause_node(self, state: DeepAgentState) -> Dict[str, Any]:
        """原地等待用户回答（S5）：不结束 run，回答回来后继续 planner。

        与旧语义的区别：旧实现是"收尾 → 用户回答 → 前端再起一次 run"，
        会重新测绘、重新读记忆，观感像换了个会话；这里回答直接唤醒同一张图。
        """
        state = _normalize_state(state)
        planner = state.planner
        qs = [q for q in _pending_questions(planner) if isinstance(q, dict)]
        sid = str(getattr(self, "session_id", "") or "")
        if not qs or not sid:
            planner.pause_state = "skip"
            logger.info("interaction_pause_skipped", has_questions=bool(qs), has_session=bool(sid))
            return {"planner": planner}

        planner.pause_count = int(getattr(planner, "pause_count", 0) or 0) + 1
        planner.pause_state = "waiting"
        logger.info("interaction_pause_waiting", round=state.execution_round,
                    qids=[str(q.get("id")) for q in qs][:4],
                    pause_count=planner.pause_count)
        try:
            payload = await interaction_lib.wait(sid, qs)
        except asyncio.TimeoutError:
            planner.pause_state = "timeout"
            planner.stop_reason = _STOP_BLOCKED
            logger.info("interaction_pause_timeout",
                        round=state.execution_round,
                        qids=[str(q.get("id")) for q in qs][:4])
            return {"planner": planner}

        qid = str((payload or {}).get("qid") or "")
        answer = str((payload or {}).get("answer") or "")
        for q in (planner.user_questions or []):
            if str(q.get("id")) == qid:
                q["status"] = "answered"
                q["answer"] = answer[:1000]
        # 回答里的事实（账号/口令/Cookie/URL/参数）立刻进 PlannerContext，
        # 下一步 planner 就能直接拿来用，不必再问一遍。
        try:
            from .. import answer_facts
            facts = answer_facts.extract(answer)
            if facts:
                answer_facts.apply_to_planner(planner, facts, source="interactive")
                logger.info("interaction_answer_facts", qid=qid,
                            credentials=len(facts.get("credentials") or []),
                            cookies=len(facts.get("cookies") or []))
        except Exception as e:  # noqa: BLE001
            logger.warning("interaction_answer_facts_failed", error=str(e))
        try:
            _resolve_blockers(state, f"【用户已回答 {qid}】回答：{answer}。请据此推进")
        except Exception as e:  # noqa: BLE001
            logger.warning("interaction_answer_resolve_failed", error=str(e))
        # 让 planner 本轮就看到这条回答（steering 走 T0 档，不会被 hint 预算裁掉）
        self.steering.append(
            f"【用户已回答 {qid}】回答：{answer}。这是用户刚提供的前提，"
            f"直接使用，不要再问同一件事。"
        )
        planner.pause_state = "resumed"
        planner.stop_reason = ""
        logger.info("interaction_resumed", qid=qid, answer_chars=len(answer),
                    round=state.execution_round)
        return {"planner": planner}

    def _after_pause(self, state: DeepAgentState) -> Literal["resume", "timeout"]:
        state = _normalize_state(state)
        if str(getattr(state.planner, "pause_state", "") or "") == "resumed":
            return "resume"
        return "timeout"

    async def _generate_reflection(self, state: DeepAgentState, has_confirmed_vulns: bool = False) -> Dict[str, Any]:
        """调用 LLM 生成反思，判断目标是否达成。"""
        success_results = [r for r in state.current_results if r.get("success")]
        failed_results = [r for r in state.current_results if not r.get("success")]

        # 只取最近 3 条结果，每条限 1500 字符，附带诊断元数据
        def _brief(results, key, max_len=1500, max_items=3):
            out = []
            for r in results[:max_items]:
                raw_val = r.get(key, "")
                task = r.get("task", {})
                task_desc = task.get("description", "")[:80]
                tool = task.get("tool", "")

                # 诊断元数据：执行时间、状态码、输出长度
                meta = {}
                full_text = ""
                true_len = None
                if isinstance(raw_val, dict):
                    et = raw_val.get("execution_time")
                    if et:
                        meta["exec_time"] = f"{et:.1f}s"
                    sc = raw_val.get("status") or raw_val.get("status_code")
                    if sc:
                        meta["status_code"] = str(sc)
                    # 真实响应长度：优先工具自报（http_* 的 len 是响应字节数），
                    # 其次用截断前的文本长度。绝不能拿「已截断的可见片段长度」冒充——
                    # 实测 R3 里 Reflector 把 800 字符预览说成「响应 805 字节」，
                    # 进而误判「三个 payload 响应完全一致」。
                    for _f in ("content", "stdout", "text", "result", "data"):
                        _v = raw_val.get(_f)
                        if isinstance(_v, str) and _v:
                            full_text = _v
                            break
                    _rl = raw_val.get("len")
                    try:
                        true_len = int(_rl) if _rl is not None else (len(full_text) or None)
                    except (TypeError, ValueError):
                        true_len = len(full_text) or None
                    if true_len is not None:
                        meta["resp_len"] = str(true_len)

                if isinstance(raw_val, dict):
                    if "image_note" in raw_val:
                        val = raw_val["image_note"]
                    elif full_text:
                        val = full_text[:max_len]
                        if true_len is not None and true_len > len(val):
                            meta["shown"] = f"{len(val)}/{true_len} 字符（已截断）"
                    else:
                        stderr  = raw_val.get("stderr")  or ""
                        error   = raw_val.get("error")   or ""
                        if stderr:
                            val = stderr[:max_len]
                        elif error:
                            val = f"[error] {error[:max_len]}"
                        else:
                            parts = []
                            for k, v in raw_val.items():
                                if k in ("image_base64",):
                                    continue
                                parts.append(f"{k}={str(v)[:100]}")
                            val = "; ".join(parts)[:max_len]
                else:
                    val = str(raw_val)[:max_len]
                    if len(str(raw_val)) > max_len:
                        meta["shown"] = f"{max_len}/{len(str(raw_val))} 字符（已截断）"

                entry = {"tool": tool, "task": task_desc, key: val}
                if meta:
                    entry["meta"] = " | ".join(f"{k}={v}" for k, v in meta.items())

                # 响应指纹：结构化回传沙箱内 HTTP 响应的 status/length/片段，
                # 让 Reflector 做响应差异对比（而非只看 stdout 文本 / 只看"都返回 200"）
                fps = None
                if isinstance(raw_val, dict):
                    fps = raw_val.get("http_fingerprints") or []
                if fps:
                    fp_lines = []
                    for fp in fps[:20]:
                        fp_lines.append(
                            f"[{fp.get('status')}] len={fp.get('length')} "
                            f"{str(fp.get('url'))[:90]} :: {str(fp.get('snippet'))[:90]}"
                        )
                    entry["http_fingerprints"] = "\n".join(fp_lines)
                out.append(entry)
            return out

        # 从 enriched_goal 提取纯目标文本（去掉会话历史前缀）
        real_goal = _real_goal(state.current_goal)

        # 如果已经有确认的漏洞，调整提示词以加快收敛
        additional_guidance = ""
        if has_confirmed_vulns:
            additional_guidance = """\n注意：已经发现了确认的漏洞，现在应该：\n1. 优先探索其他类型的漏洞（A01-A10的其他方向）\n2. 如果当前方向已确认漏洞，应尽快切换到新方向\n3. 避免在已确认漏洞的方向上进行过多重复测试\n"""

        # ── 证据判据（P1 孤儿挂载）：方法论「2.4 验证利用」讲的是
        #    无害验证→最小 payload→逐步升级→证据留存，正好是反思下判定时
        #    最缺的东西（比再灌更多技巧更有用）──
        lessons_hint = ""
        for _lf in _SKILL_REFLECT_FILES:
            _got = self._skill_blocks_text(
                _lf, max_blocks=1, max_chars=600, prefer=_SKILL_REFLECT_PREFER,
            )
            if _got:
                lessons_hint += (
                    "\n━━━ 证据判据（方法论·验证利用）：无证据不判 confirmed ━━━\n"
                    + _got + "\n"
                )

        prompt = _REFLECT_RULES + f"""目标: {real_goal}\n执行轮次: {state.execution_round}\n当前漏洞方向: {state.planner.current_vuln_focus or "未指定"}\n已完成方向: {state.planner.completed_directions}\n已停滞方向: {state.planner.stalled_directions}\n已确认漏洞数: {len(state.planner.confirmed_vulns)}\n\n{additional_guidance}\n\n成功({len(success_results)}):\n{json.dumps(_brief(success_results, "output", max_len=3000, max_items=8), ensure_ascii=False, indent=2)}\n\n失败({len(failed_results)}):\n{json.dumps(_brief(failed_results, "error", max_len=800, max_items=8), ensure_ascii=False, indent=2)}\n\n注意：每条结果包含 tool（工具名）、meta（执行时间/状态码/响应长度等诊断信息），请结合这些元数据分析失败原因。\n{lessons_hint}\n\n\n请严格按上面的 JSON 格式输出。\n"""

        try:
            # 判定类调用使用低温：漏洞证据判定需要稳定可复现，避免同样证据一次 confirmed 一次 no_finding
            # fast=True：反思是每轮 1 次的高频判定，走 LLM_FAST_MODEL 分流
            content = await graph_support._llm_invoke_with_retry(self.llm, prompt, temperature=0.2, fast=True, max_tokens=4000)
            data = _extract_json(content) or {}
        except Exception as e:
            logger.error("reflection_llm_failed", error=str(e))
            data = {}

        # ── 字段校验：LLM 返回的 finding_level 必须是枚举值之一 ──
        _VALID_LEVELS = {"confirmed", "suspected", "no_finding"}
        raw_level = data.get("finding_level", "")
        if raw_level not in _VALID_LEVELS:
            if raw_level:
                logger.warning("reflection_invalid_level", level=raw_level, fallback="no_finding")
            data["finding_level"] = "no_finding"

        # ── 代码校验 goal_achieved：LLM 不可信，必须满足覆盖条件才真正结束 ──
        _goal_achieved_safe = self._goal_achieved_safe(state)
        # 如果 LLM 说完成但条件不满足，强制设为 False
        if data.get("goal_achieved") and not _goal_achieved_safe:
            _covered = {_dir_code(d) for d in
                        (state.planner.completed_directions + state.planner.stalled_directions)}
            logger.info("goal_achieved_blocked_by_check", covered=sorted(c for c in _covered if c))
            data["goal_achieved"] = False

        return {
            "round": state.execution_round,
            "success_count": len(success_results),
            "failure_count": len(failed_results),
            "summary": data.get(
                "summary",
                f"执行了 {len(state.current_tasks)} 个任务，成功 {len(success_results)} 个",
            ),
            "goal_achieved": data.get("goal_achieved", False),
            "has_new_finding": data.get("has_new_finding", False),
            "finding_level": data.get("finding_level", "no_finding"),
            "confirmed_vuln": data.get("confirmed_vuln"),
            "key_findings": data.get("key_findings", []),
            "next_direction": data.get("next_direction"),
            "next_payloads": data.get("next_payloads", []),
            # 动态轮数建议（透传给下一轮 Planner 决策参考）
            "rounds_suggestion": data.get("rounds_suggestion") if isinstance(data.get("rounds_suggestion"), dict) else None,
            # 组合利用：结构化资产/门槛/下一跳（透传给状态沉淀逻辑）
            "asset_updates": data.get("asset_updates", []) if isinstance(data.get("asset_updates"), list) else [],
            "blocker_updates": data.get("blocker_updates", []) if isinstance(data.get("blocker_updates"), list) else [],
            "blockers_solved": data.get("blockers_solved", []) if isinstance(data.get("blockers_solved"), list) else [],
            "suggested_next_steps": data.get("suggested_next_steps", []) if isinstance(data.get("suggested_next_steps"), list) else [],
        }

    async def _extract_ste_experience(
            self,
            state: DeepAgentState,
            successful_result: Dict[str, Any],
    ) -> Optional[STEExperience]:
        """调用 LLM 从成功执行中提取 STE 经验。"""
        task = successful_result.get("task", {})
        output = str(successful_result.get("output", ""))[:500]

        prompt = f"""从以下成功的工具执行中提取可复用的 STE（Strategy-Tactics-Example）经验。\n\n目标: {_real_goal(state.current_goal, max_len=200)}\n工具: {task.get("tool")}\n参数: {json.dumps(task.get("arguments", {}), ensure_ascii=False)}\n描述: {task.get("description", "")}\n输出: {output}\n\n请以 JSON 格式输出:\n{{\n    "strategy": "高层次战略原则（一句话）",\n    "tactics": ["战术步骤1", "步骤2"],\n    "example": "简短具体示例",\n    "applicable_scenarios": ["适用场景标签1", "标签2"]\n}}"""

        try:
            # fast=True：STE 经验提取是高频判定（每轮有成功结果即触发），走 LLM_FAST_MODEL 分流
            content = await graph_support._llm_invoke_with_retry(self.llm, prompt, fast=True, max_tokens=1500)
            data = _extract_json(content)
            if not data:
                return None
            return STEExperience(
                strategy=data.get("strategy", "使用工具完成任务"),
                tactics=data.get("tactics", [f"调用 {task.get('tool')}"]),
                example=data.get("example", f"成功调用 {task.get('tool')}"),
                applicable_scenarios=data.get("applicable_scenarios", []),
            )
        except Exception as e:
            logger.error("ste_extraction_failed", error=str(e))
            return None

    def _extract_evidence(self, results: List[Dict[str, Any]], round_no: int) -> List[Dict[str, Any]]:
        """服务端自动提取本轮执行结果中的高价值证据原文（防摘要丢细节）。\n\n        复用 meta_executor 的漏洞关键词智能截断，保留错误码/源码片段/\n        响应差异等诊断原文；实例级去重（前 60 字符指纹）防跨轮重复。\n        仅收录"有信号"的输出：命中漏洞关键词或源码特征的较长输出。\n        """
        from ..mcp.executors.meta_executor import _VULN_KEYWORDS, _smart_trim

        evs: List[Dict[str, Any]] = []
        for r in results or []:
            out = r.get("output") or r.get("stdout") or r.get("result") or ""
            if isinstance(out, dict):
                out = json.dumps(out, ensure_ascii=False)
            text = str(out)
            if len(text) < 40 or len(text) > 20000:
                continue
            low = text.lower()
            has_signal = any(kw in low for kw in _VULN_KEYWORDS) \
                or bool(self._EVIDENCE_SOURCE_PAT.search(text))
            if not has_signal:
                continue
            fp = text[:60]
            if fp in self._evidence_seen:
                continue
            self._evidence_seen.add(fp)
            self._evidence_id += 1
            kind = "source" if self._EVIDENCE_SOURCE_PAT.search(text) else "response"
            evs.append({
                "id": self._evidence_id,
                "kind": kind,
                "content": _smart_trim(text, 500),
                # text 供 verify_evidence 回读；raw_ref 指向未截断原文，
                # 引用该证据的候选可从原文逐字核对（避免 500 字符预览误杀）
                "text": _smart_trim(text, 500),
                "raw_ref": str(r.get("raw_ref") or ""),
                "round": round_no,
            })
        return evs

    def _extract_source_intel(self, results: List[Dict[str, Any]], round_no: int) -> List[Dict[str, Any]]:
        """从本轮结果中自动解析源码结构情报（类/魔术方法/属性/危险调用）。\n\n        返回结构化资产条目列表（kind=source-code-analysis）；实例级指纹去重。\n        提取失败静默返回空列表，不影响主流程。\n        """
        intel: List[Dict[str, Any]] = []
        for r in results or []:
            out = r.get("output") or r.get("stdout") or r.get("result") or ""
            if isinstance(out, dict):
                out = json.dumps(out, ensure_ascii=False)
            text = str(out)
            if len(text) < 40 or len(text) > 30000:
                continue

            classes = sorted(set(self._SRC_CLASS_PAT.findall(text)))
            if len(classes) < 1:
                continue
            magics = sorted(set("__" + m.lower() for m in self._SRC_MAGIC_PAT.findall(text)))
            props = sorted(set(self._SRC_PROP_PAT.findall(text)))
            dangers = sorted(set(d.lower() for d in self._SRC_DANGER_PAT.findall(text)))

            # 仅有 1 个类且无魔术方法/危险调用 → 面太窄（可能是翻到 class 字样），不产情报
            if len(classes) == 1 and not magics and not dangers:
                continue

            fp = ",".join(classes)
            if fp in self._source_intel_seen:
                continue
            self._source_intel_seen.add(fp)

            desc_parts = [f"源码已解析, 类: {', '.join(classes[:6])}"]
            if props:
                desc_parts.append(f"属性: ${', $'.join(props[:8])}")
            if magics:
                desc_parts.append(f"魔术方法: {', '.join(magics[:6])}")
            if dangers:
                desc_parts.append(f"危险调用: {', '.join(dangers[:6])}")
            desc = "；".join(desc_parts) + " → 构造利用 payload 必须基于这些类定义，禁止盲猜类名/属性名"

            # evidence：截取首个类定义附近文本 + 魔术方法附近片段（原文锚定）
            ev_parts = []
            m0 = self._SRC_CLASS_PAT.search(text)
            if m0:
                ev_parts.append(text[m0.start():m0.start() + 300])
            for mm in list(self._SRC_MAGIC_PAT.finditer(text))[:2]:
                ev_parts.append(text[max(0, mm.start() - 80):mm.start() + 160])
            evidence = "\n".join(ev_parts)[:300]

            intel.append({
                "kind": "source-code-analysis",
                "desc": desc[:180],
                "evidence": evidence,
                "round": round_no,
                "classes": classes[:6],
                "magic_methods": magics[:6],
                "properties": props[:8],
                "dangers": dangers[:6],
                # PHP 特征（$属性/魔术方法）→ web 域；否则交由 Reflector 按当前方向补域标签
                "domain": "web" if (props or magics) else "",
            })
            logger.info("source_intel_extracted", classes=classes[:6], magics=magics[:3])
        return intel

    def _save_vuln_to_knowledge(self, vuln: Dict[str, Any]) -> None:
        """将已确认漏洞自动写入知识库，供未来类似目标参考。\n        存储目标特征（域名/路径/技术栈），便于后续智能检索匹配。\n        """
        if not self.knowledge_router:
            return
        try:
            content = (
                f"漏洞类型: {vuln.get('vuln_type', '')}\n"
                f"证据: {vuln.get('proof_detail', vuln.get('proof_brief', ''))}\n"
                f"Payload: {vuln.get('payload', '')}\n"
                f"轮次: {vuln.get('round', '')}"
            )
            # 提取目标特征作为元数据，便于后续按特征检索
            target_features = self._extract_target_features(
                vuln.get("target", ""), vuln.get("url", "")
            )
            doc_id = self.knowledge_router.save(
                content=content,
                title=f"已确认: {vuln.get('vuln_type', '')} - {vuln.get('proof_brief', '')[:60]}",
                category="general",
                tags=["confirmed_vuln", vuln.get("vuln_type", "")] + target_features[:3],
                extra_meta={
                    "vuln_type": vuln.get("vuln_type", ""),
                    "payload": vuln.get("payload", ""),
                    "features": " ".join(target_features),
                },
            )
            if doc_id:
                logger.info("vuln_saved_to_knowledge", doc_id=doc_id, vuln_type=vuln.get("vuln_type"))
        except Exception as e:
            logger.warning("vuln_save_to_knowledge_failed", error=str(e))

    def _extract_target_features(self, goal: str, url: str = "") -> list:
        """从目标描述和 URL 中提取多维度搜索特征，用于知识库智能检索。"""
        queries = []

        # 1. URL 特征：域名、路径关键词
        if url:
            domain = url.split("/")[2] if "://" in url else url.split("/")[0]
            # 去掉协议和端口
            domain = domain.split(":")[0]
            path = "/".join(url.split("/")[3:])
            queries.append(domain)
            if path:
                # 从路径提取关键词（如 login, admin, api, upload）
                path_keywords = [p for p in path.lower().split("/") if len(p) > 2]
                if path_keywords:
                    queries.append(" ".join(path_keywords))

        # 2. 目标描述中的技术栈关键词
        tech_patterns = [
            r'(\w+(?:CMS|Java|PHP|Node\.js|Spring|Django|Flask|WordPress|React|Vue|Nginx|Apache|MySQL|PostgreSQL|Redis|MongoDB|Docker|K8s))',
            r'(JSP|ASP|ASPX|PHP|Python|Java|Node)',
        ]
        import re
        for pat in tech_patterns:
            matches = re.findall(pat, goal, re.IGNORECASE)
            queries.extend(matches)

        # 3. 业务场景关键词（登录/注册/支付/上传/管理后台等）
        biz_keywords = [kw for kw in re.findall(r'(登录|注册|支付|上传|下载|管理后台|admin|login|api|接口|用户|表单|搜索|导出)', goal)]
        if biz_keywords:
            queries.append(" ".join(biz_keywords))

        # 4. 兜底：完整 goal
        queries.append(goal[:150])

        # 去重 + 限制
        seen = set()
        unique = []
        for q in queries:
            q = q.strip()
            if q and q not in seen:
                seen.add(q)
                unique.append(q)
        return unique[:6]  # 最多 6 个特征 query

    async def _load_session_context(self, state: DeepAgentState, target_url: str = "") -> None:
        """从知识库加载历史经验和漏洞记录，注入到 planner context。\n        根据目标特征（技术栈/框架/路径/目标描述）智能检索相关经验，而非直接搜索 URL。\n        """
        if not self.knowledge_router:
            return
        try:
            router = self.knowledge_router
            exp_count = router.get_experience_count()
            vuln_count = router.get_vuln_count()
            if exp_count == 0 and vuln_count == 0:
                return

            # ── 提取目标特征，构建智能搜索 query ──────────────────
            search_queries = self._extract_target_features(state.current_goal, target_url)

            # 加载历史 STE 经验（按特征多轮搜索，取最相关的 5 条）
            all_exp = []
            for query in search_queries:
                experiences = router.load_experience_for_target(query, limit=3)
                all_exp.extend(experiences)
            # 去重 + 截断
            seen_ids = set()
            unique_exp = []
            for exp in all_exp:
                eid = exp.get("id")
                if eid and eid not in seen_ids:
                    seen_ids.add(eid)
                    unique_exp.append(exp)

            if unique_exp:
                for exp in unique_exp[:5]:
                    content = exp.get("content", "")
                    meta = exp.get("metadata", {})
                    strategy = meta.get("strategy", "") or content[:80]
                    tags = meta.get("tags", "")
                    entry = f"历史经验: {strategy}"
                    if tags:
                        entry += f" [标签: {tags}]"
                    state.planner.long_term_goals.append(entry)
                if len(state.planner.long_term_goals) > 10:
                    state.planner.long_term_goals = state.planner.long_term_goals[-10:]

            # 加载历史确认漏洞（按特征搜索）
            all_vulns = []
            for query in search_queries:
                vulns = router.load_vulns_for_target(query, limit=3)
                all_vulns.extend(vulns)
            seen_vulns = set()
            unique_vulns = []
            for v in all_vulns:
                vid = v.get("id")
                if vid and vid not in seen_vulns:
                    seen_vulns.add(vid)
                    unique_vulns.append(v)

            if unique_vulns:
                logger.info("cross_session_loaded", experiences=len(unique_exp),
                           vulns=len(unique_vulns), queries=search_queries)
        except Exception as e:
            logger.warning("load_session_context_failed", error=str(e))

    async def _compressor_node(self, state: DeepAgentState) -> DeepAgentState:
        """压缩节点 - 压缩历史消息，保留关键上下文"""
        state = _normalize_state(state)
        logger.info("compressor_start")

        messages = self._state_to_messages(state)
        context = {
            "reflector": {
                "persistent_insights": [
                    i.model_dump() for i in state.reflector.persistent_insights[-3:]
                ]
            }
        }

        compressed = await self.compressor.compress(messages, context)
        state.messages = self._messages_to_dicts(compressed)
        state.compression_needed = False

        return state

    async def _summarizer_node(self, state: DeepAgentState) -> DeepAgentState:
        """收尾节点 - 报告生成委托给独立 ReporterAgent（形态 D 多 Agent：报告权\n        独立于主流程），LLM 失败时 ReporterAgent 内部回退纯文本兜底报告，\n        结果存入 state.final_report。"""
        state = _normalize_state(state)
        # 报告依赖的事实层兜底：即使前面某一轮 planner 没刷新，也把预扫种子转成 surface。
        if not state.planner.surface:
            state.planner.surface = _surface_merge_results(
                {}, state.planner.scan_seeds or [], state.current_results or [],
                _goal_target_url(state.current_goal))
        if not state.planner.chains:
            state.planner.chains = chain_lib.fallback_chains(
                state.planner.surface, state.planner.confirmed_vulns or [],
                product=str((state.planner.target_brief or {}).get("product") or ""),
                max_chains=2)
        if not state.planner.stop_reason:
            state.planner.stop_reason = (
                _STOP_ROUNDS
                if state.execution_round >= min(state.planner.total_rounds or self.max_iterations,
                                                self.max_iterations)
                else _STOP_GOAL)
        logger.info("summarizer_start", round=state.execution_round,
                    confirmed=len(state.planner.confirmed_vulns),
                    stop_reason=state.planner.stop_reason,
                    routes=len((state.planner.surface or {}).get("routes") or []),
                    scenarios=len(state.planner.scenarios or []),
                    chains=len(state.planner.chains or []))

        # 收尾分流：还在等用户 / 没有结论时，不再生成八节报告——
        # 用户的原话是"不需要每次都给出报告，按正常 agent 总结即可"。
        # 真的跑完（拿到目标物 / 确认漏洞 / 覆盖结束 / 轮数用尽且有结论）才出完整报告。
        _brief_mod = None
        try:
            from .. import brief as _bm
            _brief_mod = _bm
            _use_brief = (not _report_requested(state)) or _bm.should_brief(state.planner)
        except Exception as _eb0:  # noqa: BLE001
            _use_brief = False
            logger.warning("summarizer_brief_probe_failed", error=str(_eb0)[:120])
        if _use_brief and _brief_mod is not None:
            try:
                state.final_report = _brief_mod.compose(state)
                state.report_kind = "brief"
                logger.info("summarizer_brief",
                            stop_reason=str(state.planner.stop_reason or ""),
                            chars=len(state.final_report or ""))
                return state
            except Exception as _eb:  # noqa: BLE001
                logger.warning("summarizer_brief_failed", error=str(_eb)[:160])
        state.report_kind = "full"
        state.final_report = await self.orchestrator.reporter.generate_report(
            state, on_delta=getattr(self, "on_delta", None))
        return state
