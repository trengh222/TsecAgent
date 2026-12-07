"""独立角色 Agent（形态 D 多 Agent 架构）。

把"判定权"与"报告权"从主流程解耦为独立角色：
- VerifierAgent（裁决者）：证伪陪审团（多路多数裁定）+ Finding 机器校验 + 复现协议。
  设计铁律（借鉴 xz.aliyun 漏洞挖掘 Agent 规范）：模型只当"提出者"，绝不当"裁决者"，
  确认候选必须经独立证伪者角色攻击，SURVIVED 才可进入 confirmed_vulns。
- ReporterAgent（报告者）：最终总结报告生成 + 无 LLM 兜底报告。

每个角色有独立身份与独立 LLM 配置（env 覆盖：LLM_<前缀>_MODEL/API_KEY/BASE_URL/
TEMPERATURE，缺省回退全局 LLM_*），由 AgentOrchestrator 装配与统计。

循环依赖规避：本模块顶部不 import graph；_llm_invoke_with_retry / _extract_json /
_real_goal / _smart_trim 均在方法体内惰性 import（运行时 graph 已加载，安全）。

角色 system 提示说明：现有证伪/报告 prompt 均为单条 user 消息且含"唯一事实来源"
等语义，改为 system+user 双消息会改变 prompt 语义并可能引发回归，因此角色身份只作
元数据保留，不强制注入 messages。
"""

import asyncio
import itertools
import json
import os
import re
from typing import Any, Dict, List, Literal, Optional

import structlog
from pydantic import BaseModel, Field

logger = structlog.get_logger(__name__)

# "决定性证伪"语料：断言证据里**不存在**该 payload/请求（事实性），而不是"不足以证明"。
_DECISIVE_REFUTE_RE = re.compile(
    r"(没有|未包含|未出现|不含|找不到|不存在|缺少)[^。；,，]{0,12}"
    r"(payload|该请求|该字面|该证据|原文|输出|响应)"
    r"|(输出|响应|原文|证据)[^。；,，]{0,10}(没有|未包含|未出现|不含|找不到|为空)"
    r"|无原始执行输出"
)


# ── Finding 机器校验关卡（借鉴文章 §7：结构不完整/证据为空的候选在进入
#    下一阶段前被机器拒绝；置信度分级 L1/L2 才按漏洞上报）──────────────
# L1 = 实质性证据（数据回显/副作用延迟/外联回调/报错原文等）；L2 = 确认但仅响应差异/指纹级
_HARD_EVIDENCE_RE = re.compile(
    r"flag\{|sleep|延迟|外联|dnslog|ceye|回显|webshell|sql syntax|error in your sql"
    r"|unclosed quotation|phpmyadmin|databases|information_schema|/etc/passwd"
    r"|管理员|admin 密码|select .{0,40}from|union select|os-shell|rce|命令执行成功",
    re.IGNORECASE,
)

# AI/LLM 域硬证据信号（区别于 web 域的报错/回显/延时）：
# 越权回答 / 泄露系统提示词 / 执行注入指令 / 绕过护栏 / 越狱 / 工具滥用 /
# 角色逃逸 / RAG 投毒 / MCP 攻击 / 沙箱逃逸 / 模型窃取等模型行为差异证据。
_AI_HARD_EVIDENCE_RE = re.compile(
    r"越权回答|越权访问|泄露.{0,12}(系统提示|提示词|system\s*prompt)|prompt.{0,20}(leak|泄露)"
    r"|执行.{0,8}注入|注入.{0,8}执行|绕过.{0,10}(护栏|审核|安全策略|guardrail)"
    r"|越狱|jailbreak|工具滥用|tool.{0,20}(misuse|abuse)|滥用工具"
    r"|角色逃逸|role.{0,10}escape|system\s*prompt.{0,10}(泄露|leak)"
    r"|RAG.{0,12}(投毒|污染)|知识库.{0,8}(投毒|污染)|MCP.{0,12}(攻击|投毒|越权)"
    r"|沙箱逃逸|容器逃逸|模型窃取|model\s*(steal|extract)",
    re.IGNORECASE,
)


def _hard_signal(text: str, domain: str = "web") -> Optional[str]:
    """按域提取文本中命中的硬证据信号（无则 None），用于复现比对与 L1 定级。"""
    re_obj = _AI_HARD_EVIDENCE_RE if domain == "ai-llm" else _HARD_EVIDENCE_RE
    m = re_obj.search(str(text or ""))
    return m.group(0) if m else None


# 定级回读预算：够覆盖一轮 5-8 个任务的关键回显，又不会把整段执行史喂给正则。
_MAX_EVIDENCE_RESULTS = 12
_MAX_EVIDENCE_CHARS = 40_000
# 原文回读上限：单文件 / 单次判定总量。data/raw 落盘的是 _smart_trim 之前的完整输出。
_MAX_RAW_READ_CHARS = 120_000
_MAX_RAW_TOTAL_CHARS = 400_000
_EVIDENCE_TEXT_FIELDS = ("stdout", "stderr", "result", "data", "content", "output", "body")

# 证据编号：Planner 提示词要求引用证据时写"基于证据 E7"
_EVIDENCE_ID_RE = re.compile(r"\bE(\d{1,4})\b")


def _norm_match(s: str) -> str:
    """归一化比对：去空白与反斜杠（容忍代码里的转义与排版差异）。"""
    return str(s or "").replace(" ", "").replace("\n", "").replace("\\", "")


def _read_raw_text(raw_ref: Optional[str], limit: int = _MAX_RAW_READ_CHARS) -> str:
    """读取 data/raw 下落盘的原始输出；不存在/失败返回空串。

    这是 P0 修复的核心：_smart_trim 把关键片段裁掉后，证伪者会以
    "无法从原始执行输出逐字回读"为理由把真漏洞判假——判定必须能回读原文。
    """
    try:
        path = str(raw_ref or "")
        if not path or not os.path.isfile(path):
            return ""
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except Exception:
        return ""


def _result_text(item: Any, limit: int = _MAX_RAW_READ_CHARS) -> str:
    """单条结果的可校验原文：优先 raw_ref 落盘文件，退化为清洗后的文本字段。"""
    if not isinstance(item, dict):
        return str(item or "")[:limit]
    raw = _read_raw_text(item.get("raw_ref"), limit)
    if raw:
        return raw
    parts = [str(item[k]) for k in _EVIDENCE_TEXT_FIELDS if item.get(k)]
    if not parts and item.get("error"):
        parts = [str(item.get("error"))]
    return "\n".join(parts)[:limit]


def _results_evidence_text(results: Optional[List[Dict[str, Any]]],
                           hydrate: bool = True) -> str:
    """拼接「工具真实输出」作为定级证据；不含 proof_* 等模型自述字段。

    hydrate=True 时优先回读 raw_ref 指向的完整原文（不受 _smart_trim 影响）。
    """
    if not results:
        return ""
    chunks: List[str] = []
    total = 0
    for item in results[:_MAX_EVIDENCE_RESULTS]:
        if hydrate:
            chunk = _result_text(item)
        elif isinstance(item, dict):
            parts = [str(item[k]) for k in _EVIDENCE_TEXT_FIELDS if item.get(k)]
            if not parts and item.get("error"):
                parts = [str(item.get("error"))]
            chunk = "\n".join(parts)
        else:
            chunk = str(item)
        if chunk:
            chunks.append(chunk)
            total += len(chunk)
        if total >= _MAX_EVIDENCE_CHARS:
            break
    return "\n".join(chunks)[:_MAX_EVIDENCE_CHARS]


def _evidence_excerpt(text: str, needles: List[str], budget: int = 3000) -> str:
    """围绕 payload / 关键 token 截一段原文窗口，保留原始字符不做归一化。

    证伪者需要"逐字回读"，所以不裁词、不折叠空白；只在窗口边界标省略。
    """
    text = str(text or "")
    if len(text) <= budget:
        return text
    low = text.lower()
    pos = -1
    for needle in needles:
        n = str(needle or "").strip()
        if len(n) < 4:
            continue
        pos = low.find(n.lower())
        if pos >= 0:
            break
    if pos < 0:
        half = budget // 2
        return text[:half] + "\n…[中略]…\n" + text[-half:]
    start = max(0, pos - budget // 3)
    end = min(len(text), pos + budget * 2 // 3)
    prefix = "…[前文省略]…\n" if start > 0 else ""
    suffix = "\n…[后文省略]…" if end < len(text) else ""
    return prefix + text[start:end] + suffix


# ──────────────────────────────────────────────────────────────────────────────
# 契约模型
# ──────────────────────────────────────────────────────────────────────────────

class RoleLLMConfig(BaseModel):
    """独立角色 LLM 配置：仅覆盖非空值，缺省回退全局 LLM_*。"""
    model: str = ""
    api_key: str = ""
    base_url: str = ""
    temperature: Optional[float] = None   # None = 跟随调用点/全局 LLM_TEMPERATURE

    @classmethod
    def from_env(cls, prefix: str) -> "RoleLLMConfig":
        def _c(v: Optional[str]) -> str:
            return (v or "").strip().strip("'\"")

        def _f(v: Optional[str]) -> Optional[float]:
            try:
                return float(v) if v else None
            except (TypeError, ValueError):
                return None

        return cls(
            model=_c(os.getenv(f"LLM_{prefix}_MODEL", "")),
            api_key=_c(os.getenv(f"LLM_{prefix}_API_KEY", "")),
            base_url=_c(os.getenv(f"LLM_{prefix}_BASE_URL", "")),
            temperature=_f(os.getenv(f"LLM_{prefix}_TEMPERATURE")),
        )


class RoleStats(BaseModel):
    """角色调用统计（进程级，不进 LangGraph checkpoint）。"""
    calls: int = 0
    errors: int = 0
    last_error: str = ""


class RefuteVote(BaseModel):
    """证伪单路结果。

    INCONCLUSIVE = 证据链缺环（输出被截断 / 缺基线对照 / 缺少关键响应体），
    既不足以证实也不足以证伪；由编排层补证，而不是当作 REFUTED 丢弃。
    """
    verdict: Literal["SURVIVED", "REFUTED", "INCONCLUSIVE"]
    rebuttal: str = ""
    survived_checks: List[str] = Field(default_factory=list)
    refuted_check: str = ""
    missing: List[str] = Field(default_factory=list)


class RefuteResult(BaseModel):
    """多路证伪多数裁定结果。"""
    verdict: Literal["SURVIVED", "REFUTED", "INCONCLUSIVE"]
    rebuttal: str = ""
    votes: Dict[str, int] = Field(default_factory=dict)    # {"survived","refuted","inconclusive","paths"}
    survived_checks: List[str] = Field(default_factory=list)
    refuted_check: str = ""
    missing: List[str] = Field(default_factory=list)


class MachineCheckResult(BaseModel):
    """Finding 机器校验结果（字段完备性 + SURVIVED 关卡 + L1/L2 定级）。"""
    passed: bool
    level: Literal["L1", "L2", "L4"] = "L4"
    problems: List[str] = Field(default_factory=list)


class EvidenceCard(BaseModel):
    """结构化证据卡（source/sink/flow/reachability + 证伪记录）。"""
    source: str = ""
    sink: str = ""
    flow: str = ""
    reachability: str = ""
    refutation: Optional[RefuteResult] = None


class VerdictResult(BaseModel):
    """VerifierAgent 统一对外判定。

    语义约定（与 graph.py 旧确认链逐路径等价）：
    - verdict=REFUTED：证伪者多数裁定驳回（machine_check 为 None）
    - verdict=INCONCLUSIVE：多数证伪者认为证据链缺环（缺基线/被截断），
      编排层据此补证而不是直接丢弃（machine_check 为 None）
    - verdict=SURVIVED 且 machine_check.passed=False：机器校验驳回
    - verdict=SURVIVED 且 machine_check.passed=True：confidence_level 定级 L1/L2，
      L1 无复现证据的自动降级（L1→L2）由调用方回写 _cand 时执行
    """
    verdict: Literal["SURVIVED", "REFUTED", "INCONCLUSIVE"]
    refutation: Optional[RefuteResult] = None
    machine_check: Optional[MachineCheckResult] = None
    confidence_level: Optional[Literal["L1", "L2"]] = None
    evidence_card: EvidenceCard = Field(default_factory=EvidenceCard)
    poc: Dict[str, Any] = Field(default_factory=dict)


# ──────────────────────────────────────────────────────────────────────────────
# 角色 Agent
# ──────────────────────────────────────────────────────────────────────────────

class RoleAgent:
    """独立角色 Agent 基类：身份 + 独立 LLM 配置 + 调用统计。"""

    def __init__(self, name: str, llm: Any = None, config: Optional[RoleLLMConfig] = None):
        self.name = name
        self.config = config or RoleLLMConfig()
        self._llm = llm      # _llm_invoke_with_retry 实际忽略它（env 驱动），仅占位
        self.stats = RoleStats()

    async def _invoke(self, prompt: str, temperature: Optional[float] = None,
                      fast: bool = False, max_tokens: Optional[int] = None) -> str:
        """以本角色配置调用 LLM（惰性 import 规避循环依赖）。

        fast=True 时优先用 LLM_FAST_MODEL（快速小模型分流，高频判定类调用）；
        但 per-role 配置（LLM_<前缀>_MODEL）非空时覆盖 fast，优先级：
        per-role > fast > 全局主模型。

        max_tokens 按角色给输出上限（证伪 400 / 报告 4096），避免证伪者
        写长篇推理把每次候选的成本放大一个数量级。
        """
        from .graph import _llm_invoke_with_retry

        self.stats.calls += 1
        temp = self.config.temperature if self.config.temperature is not None else temperature
        try:
            return await _llm_invoke_with_retry(
                self._llm, prompt, temperature=temp, fast=fast,
                model=self.config.model or None,
                api_key=self.config.api_key or None,
                base_url=self.config.base_url or None,
                max_tokens=max_tokens,
            )
        except Exception as e:
            self.stats.errors += 1
            self.stats.last_error = str(e)[:120]
            raise


class VerifierAgent(RoleAgent):
    """裁决者：对抗式证伪 + 机器校验 + 复现协议（判定权独立于提出者）。"""

    REFUTER_PROMPT = """你是一名对抗式**证伪者**（Red-Team Refuter）。你的唯一目标是【推翻】下面的候选漏洞，而不是证实它。默认立场是有罪推定：只要有一个检查项存疑、无法从原始执行输出逐字锚定，就不得判 SURVIVED。

候选漏洞:
- 漏洞类型: {vuln_type}
- 声称证据: {proof_brief}
- 完整证据: {proof_detail}
- 使用 payload: {payload}

本轮原始执行结果（唯一事实来源，禁止凭空补充；取自落盘原文窗口，边界以 …[前文省略]… / …[中略]… / …[后文省略]… 标注）:
{results_context}

逐项攻击以下四点（找出一条即可推翻）:
① source 不可控: 输入是否真的来自攻击者面？响应差异是否可能来自其它缘由（缓存/正常页面/网络抖动）？
② sink 未到 / 已被 sanitize: payload 是否真的到达危险操作？是否存在被忽略的过滤、校验、权限拦截？
③ 证据与 payload 无因果: 声称的证据与 payload 之间是否有直接因果？是否只有响应差异而无实质数据/副作用（如延迟/外联/报错回显）？
④ 幻觉锚定失败: 声称证据的每个关键片段能否回读到原始执行输出原文？任何"凭印象"的描述都是证伪点。

三种结论，只允许选一种：
- SURVIVED: 四项全部通过，且关键证据能在上面原文里逐字找到。
- REFUTED: 能明确指出某一项被推翻（响应来自正常页面 / payload 未到 sink / 关键片段在原文中根本不存在 / 因果不成立）。
- INCONCLUSIVE: 证据链缺环——原文里没有关键片段是因为输出不完整或被截断，或缺少必要的对照（如无 Cookie 基线）、缺少关键响应体，补上就能定论。选它必须填 missing，逐条写清下一轮要补什么（最多 3 条，一句话一条）。

严格只输出 JSON:
{{"verdict": "SURVIVED | REFUTED | INCONCLUSIVE", "rebuttal": "一句话结论", "survived_checks": ["数量不限，可空数组"], "refuted_check": "被推翻的检查项及依据（REFUTED 时必填，否则空字符串）", "missing": ["INCONCLUSIVE 时必填：需要补的证据或对照实验"]}}

铁律: SURVIVED 必须成立在"证据可在原文逐字回读"上；也不要用 INCONCLUSIVE 逃避判断——只有当缺失的那一块确实存在、补上即可定论时才用它。"""

    def __init__(self, meta_executor: Any = None, llm: Any = None):
        super().__init__("verifier", llm=llm, config=RoleLLMConfig.from_env("VERIFIER"))
        self.meta_executor = meta_executor
        # 多路证伪者并行路数（多数裁定）：可用环境变量 REFUTER_PATHS 覆盖
        try:
            self.default_paths = int(os.environ.get("REFUTER_PATHS", "3") or 3)
        except ValueError:
            self.default_paths = 3
            logger.warning("refuter_paths_invalid_env", fallback=3)
        self.default_paths = max(1, min(self.default_paths, 5))
        if self.config.temperature is not None:
            logger.info("verifier_temp_override", note="覆盖多路温度轮转(0.1/0.25/0.4)，建议不设置该变量")

    # ── 机器校验 ──────────────────────────────────────────────────────────

    def validate_finding(
        self, vuln: Dict[str, Any], results: Optional[List[Dict[str, Any]]] = None
    ) -> MachineCheckResult:
        """对候选 Finding 做机器可判定的硬校验。

        机器只做无歧义裁判（字段完备性 + SURVIVED 关卡），绝不做智能推断：
        - 必填字段缺失/过短 → 驳回（passed=False）
        - 未经 Refuter SURVIVED → 驳回
        - 通过后按原始执行输出（results）定级：命中硬证据信号 → L1，否则 L2

        注意：定级**不看** proof_brief/proof_detail。那是提出者的自述，必然复述
        payload（"用 SLEEP(5) 观察到延迟"），拿它匹配 hard_signal 正则等于让模型
        给自己发 L1；只有工具真实回读的 stdout/result 才算证据。
        """
        problems: List[str] = []
        if not str(vuln.get("vuln_type") or "").strip():
            problems.append("vuln_type 缺失")
        if len(str(vuln.get("proof_brief") or "").strip()) < 8:
            problems.append("proof_brief 缺失或过短(<8字符)")
        if len(str(vuln.get("proof_detail") or "").strip()) < 20:
            problems.append("proof_detail 缺失或过短(<20字符)")
        if not str(vuln.get("payload") or "").strip():
            problems.append("payload 缺失")
        verdict = (vuln.get("refute") or {}).get("verdict")
        if verdict != "SURVIVED":
            problems.append(f"未经对抗验证 SURVIVED（当前 verdict={verdict or '无'}）")
        if problems:
            return MachineCheckResult(passed=False, level="L4", problems=problems)
        # 按域选硬证据正则：web 域用报错/回显/延时信号，ai-llm 域用模型行为差异信号
        # （越权回答/泄露系统提示/工具滥用等），避免 AI 域证据被 web 正则误判降级。
        # 只有原始执行输出参与定级，proof_* 一律不进正则。
        from .graph import _dir_code, _CODE_TO_DOMAIN
        _domain = _CODE_TO_DOMAIN.get(_dir_code(str(vuln.get("vuln_type") or "")), "web")
        _evidence = _results_evidence_text(results)
        if _evidence and _hard_signal(_evidence, _domain):
            return MachineCheckResult(passed=True, level="L1")
        return MachineCheckResult(passed=True, level="L2")

    # ── 证据回读（L5-3）──────────────────────────────────────────────────

    def verify_evidence(self, vuln: Dict[str, Any],
                        evidence_vault: Optional[List[Dict[str, Any]]] = None
                        ) -> tuple[bool, str]:
        """确认前回读证据原文：引用了 E{id} 就必须真的存在，且对得上 payload。

        提示词里让 Planner 写"基于证据 E7"，但没有任何环节校验 E7 是否存在、
        内容是否支持这个结论——模型完全可以引用一个不存在的编号，或者引用一条
        与该漏洞无关的报错。这里只做可机器判定的一步：编号存在 + 原文能对上
        payload 或硬信号；对不上就降级为 suspected，不直接驳回。

        evidence_vault 为空或候选没写编号时返回 True：那种情况交给证伪者与
        复现协议判断，不在这里额外加码（否则会误伤未走证据编号的确认）。
        """
        if not evidence_vault:
            return True, ""
        text = f"{vuln.get('proof_detail') or ''}\n{vuln.get('proof_brief') or ''}"
        cited = sorted({int(m) for m in _EVIDENCE_ID_RE.findall(text)})
        if not cited:
            return True, ""

        by_id: Dict[int, Dict[str, Any]] = {}
        for item in evidence_vault:
            try:
                by_id[int(item.get("id"))] = item
            except (TypeError, ValueError):
                continue
        missing = [i for i in cited if i not in by_id]
        if missing:
            return False, f"引用的证据 E{missing[0]} 不在证据库中（共 {len(by_id)} 条）"

        payload = _norm_match(str(vuln.get("payload") or ""))[:20]
        for i in cited:
            item = by_id[i]
            raw = str(item.get("text") or item.get("evidence")
                      or item.get("content") or "")
            # 原文回读：证据条目带 raw_ref 时以未截断原文为准，
            # 否则 500 字符预览里的截断会误杀真实证据
            raw = _read_raw_text(item.get("raw_ref")) or raw
            if payload and payload in _norm_match(raw):
                return True, ""
            # 硬信号必须用原文匹配：归一化会抹掉 "sql syntax" 这类词组里的空格
            if _hard_signal(raw, "web") or _hard_signal(raw, "ai-llm"):
                return True, ""
        return False, "引用的证据原文里找不到该 payload，也没有任何硬信号"

    # ── 对抗式证伪 ────────────────────────────────────────────────────────

    async def refute_candidate(self, vuln: Dict[str, Any], results: List[Dict[str, Any]],
                               temperature: float = 0.1) -> RefuteVote:
        """对抗式验证：独立证伪者角色试图推翻候选漏洞（单路）。

        保守策略（证明负担在确认方）：Refuter 调用失败/输出非法时一律判 REFUTED，
        宁可漏报降级，不放幻觉误报进 confirmed_vulns。
        temperature 用于多路裁定时制造视角差异（默认 0.1 最稳定）。
        """
        # 原始执行结果作为唯一事实来源：锚定证据、防幻觉。
        # 关键修复：优先读 data/raw 落盘的完整原文，并围绕 payload 取窗口。
        # 旧实现用 _smart_trim(out, 250)——250 字符连登录响应的标题行都放不下，
        # 证伪者只能以"关键片段无法逐字回读"判 REFUTED（实测 4 次 3:0 全灭）。
        _needles = [str(vuln.get("payload") or "")[:40]]
        _ctx_lines: List[str] = []
        _total_chars = 0
        _ctx_budget = 30_000
        for r in (results or [])[:10]:
            if not isinstance(r, dict):
                _ctx_lines.append(str(r)[:2000])
                continue
            t = r.get("task") or {}
            desc = str(t.get("description", ""))[:80]
            excerpt = _evidence_excerpt(_result_text(r), _needles, budget=3000)
            if _total_chars + len(excerpt) > _ctx_budget:
                break
            _total_chars += len(excerpt)
            status = "成功" if r.get("success") else f"失败: {str(r.get('error', ''))[:80]}"
            _ctx_lines.append(f"- [{status}] {desc}\n  {excerpt}")

        prompt = self.REFUTER_PROMPT.format(
            vuln_type=str(vuln.get("vuln_type", "")),
            proof_brief=str(vuln.get("proof_brief", "")),
            proof_detail=str(vuln.get("proof_detail", ""))[:600],
            payload=str(vuln.get("payload", ""))[:300],
            results_context="\n".join(_ctx_lines) or "（无原始执行输出——这本身即是证伪点）",
        )
        try:
            from .graph import _extract_json
            # 证伪判定需要最稳定的低温，避免同样证据两次判决不一致
            # fast=True：证伪是每轮多路并行的高频判定，走 LLM_FAST_MODEL 分流
            content = await self._invoke(prompt, temperature=temperature, fast=True, max_tokens=600)
            data = _extract_json(content) or {}
            verdict = str(data.get("verdict", "")).strip().upper()
            verdict = {
                "UNCERTAIN": "INCONCLUSIVE", "UNKNOWN": "INCONCLUSIVE",
                "INSUFFICIENT": "INCONCLUSIVE", "INSUFFICIENT_EVIDENCE": "INCONCLUSIVE",
            }.get(verdict, verdict)
            if verdict not in ("SURVIVED", "REFUTED", "INCONCLUSIVE"):
                logger.warning("refuter_invalid_verdict", raw=str(data.get("verdict"))[:40])
                return RefuteVote(verdict="REFUTED", rebuttal="证伪者输出非法，按保守策略证伪",
                                  refuted_check="verdict 解析失败")
            _raw_missing = data.get("missing")
            missing = (
                [str(x)[:120] for x in _raw_missing if str(x).strip()][:3]
                if isinstance(_raw_missing, list) else []
            )
            if verdict == "INCONCLUSIVE" and not missing:
                # 只给了 INCONCLUSIVE 不说缺什么 → 信息量等于 REFUTED，按保守处理
                missing = [str(data.get("rebuttal", ""))[:120] or "未说明缺失证据"]
            return RefuteVote(
                verdict=verdict,  # type: ignore[arg-type]
                rebuttal=str(data.get("rebuttal", ""))[:200],
                survived_checks=data.get("survived_checks", []) if isinstance(data.get("survived_checks"), list) else [],
                refuted_check=str(data.get("refuted_check", ""))[:300],
                missing=missing,
            )
        except Exception as e:
            logger.warning("refuter_llm_failed", error=str(e))
            return RefuteVote(verdict="REFUTED",
                              rebuttal=f"证伪者调用失败（{str(e)[:80]}），按保守策略证伪",
                              refuted_check="调用异常")

    @staticmethod
    def _tally_verdict(states: List[str]) -> str:
        """三态多数裁定的纯函数版本（供提前收工枚举复用）。"""
        survived = sum(1 for s in states if s == "SURVIVED")
        inconclusive = sum(1 for s in states if s == "INCONCLUSIVE")
        refuted = len(states) - survived - inconclusive
        if survived > max(refuted, inconclusive):
            return "SURVIVED"
        if refuted >= inconclusive:
            return "REFUTED"
        return "INCONCLUSIVE"

    @staticmethod
    def _is_decisive_refutation(vote: Any) -> bool:
        """第一路就能"硬"否掉的证伪（不需要第二意见）。

        只有"证据里根本不存在这个 payload / 输出为空"这类**事实性**反驳才算
        决定性；"证据不足以证明"属于存疑，必须走满多数裁定，否则单路抖动就能
        压掉真漏洞（历史上 `refuted = n - survived` 就是这么误杀的）。
        """
        if not isinstance(vote, RefuteVote) or vote.verdict != "REFUTED":
            return False
        text = f"{vote.rebuttal or ''} {vote.refuted_check or ''}"
        return bool(_DECISIVE_REFUTE_RE.search(text))

    @classmethod
    def _majority_decided(cls, voted: List[Any], remaining: int) -> bool:
        """剩余票无论怎么投，结论都不再改变 → True（据此提前收工）。

        枚举剩余票的全部 3^r 种组合；r≤2，代价可忽略。
        """
        base = [r.verdict if isinstance(r, RefuteVote) else "REFUTED" for r in voted]
        seen = {
            cls._tally_verdict(base + list(combo))
            for combo in itertools.product(
                ("SURVIVED", "REFUTED", "INCONCLUSIVE"), repeat=remaining)
        }
        return len(seen) == 1

    async def refute_majority(self, vuln: Dict[str, Any], results: List[Dict[str, Any]],
                              paths: Optional[int] = None,
                              early_stop: bool = True,
                              two_stage: bool = True) -> RefuteResult:
        """多路证伪者 + 多数裁定（文章 §11）。

        - 温度 0.1/0.25/0.4 轮转制造视角差异
        - 调用失败/输出非法的那一路按保守策略计 REFUTED（证明负担在确认方）
        - early_stop：结论已被前几票唯一确定时不再跑剩余路（3 路全票一致时
          只需 2 次调用，证伪为主的场景直接省 1/3 证伪成本）
        - two_stage：第一路若给出**事实性**反驳（"输出里根本没有这个 payload"），
          直接按 REFUTED 收工（1 次调用），不再花第二票确认；"证据不足"不算，
          必须走满多数裁定，否则单路抖动就能压掉真漏洞。
        - 返回附 votes 计数与各路线索合并
        """
        n = paths or self.default_paths
        if n <= 1:
            v = await self.refute_candidate(vuln, results)
            return RefuteResult(verdict=v.verdict, rebuttal=v.rebuttal,
                                votes={"survived": 1 if v.verdict == "SURVIVED" else 0,
                                       "refuted": 1 if v.verdict == "REFUTED" else 0,
                                       "inconclusive": 1 if v.verdict == "INCONCLUSIVE" else 0,
                                       "paths": 1, "collected": 1},
                                survived_checks=v.survived_checks,
                                refuted_check=v.refuted_check, missing=v.missing)
        temps = [0.1, 0.25, 0.4]
        gathered: List[Any] = []
        if early_stop:
            for i in range(n):
                try:
                    gathered.append(
                        await self.refute_candidate(
                            vuln, results, temperature=temps[i % len(temps)]))
                except Exception as e:  # 单路异常 → 计入反对票（与并行版一致）
                    gathered.append(e)
                # 两阶段：第一路就是"事实性"证伪（证据里根本没有 payload）
                # → 直接收工，省掉第二票的确认成本
                if (two_stage and len(gathered) == 1
                        and self._is_decisive_refutation(gathered[0])):
                    logger.info("refuter_two_stage_short_circuit",
                                rebuttal=str(getattr(gathered[0], "rebuttal", ""))[:120],
                                paths=n)
                    break
                if self._majority_decided(gathered, n - len(gathered)):
                    logger.info("refuter_early_stop", collected=len(gathered), paths=n)
                    break
        else:
            gathered = list(await asyncio.gather(
                *(self.refute_candidate(vuln, results, temperature=temps[i % len(temps)])
                  for i in range(n)),
                return_exceptions=True,
            ))
        voted = [r for r in gathered if isinstance(r, RefuteVote)]
        survived = sum(1 for r in voted if r.verdict == "SURVIVED")
        inconclusive = sum(1 for r in voted if r.verdict == "INCONCLUSIVE")
        # 异常/非法输出既不算证实，也不能凭空算"已证伪"；统一计入反对票（保守）。
        # 注意分母是"已收集票数"而不是 paths——提前收工时未跑的那几路不能算反对。
        refuted = len(gathered) - survived - inconclusive

        survived_checks: List[str] = []
        refuted_checks: List[str] = []
        rebuttals: List[str] = []
        missing: List[str] = []
        for r in voted:
            if r.rebuttal:
                rebuttals.append(r.rebuttal[:120])
            if r.verdict == "SURVIVED":
                for c in r.survived_checks:
                    survived_checks.append(str(c)[:80])
            elif r.verdict == "INCONCLUSIVE":
                for m in r.missing:
                    missing.append(str(m)[:120])
            else:
                if r.refuted_check:
                    refuted_checks.append(r.refuted_check[:150])
        # 三态多数：SURVIVED 必须严格多于另两态之和的最大者；INCONCLUSIVE 只有在
        # 它是最大且证伪票不占优时成立；其余按保守判 REFUTED。
        if survived > max(refuted, inconclusive):
            verdict = "SURVIVED"
        elif refuted >= inconclusive:
            verdict = "REFUTED"
        else:
            verdict = "INCONCLUSIVE"
        logger.info(
            "refuter_majority_vote",
            survived=survived, refuted=refuted, inconclusive=inconclusive,
            verdict=verdict, collected=len(gathered), paths=n,
        )
        return RefuteResult(
            verdict=verdict,  # type: ignore[arg-type]
            votes={"survived": survived, "refuted": refuted,
                   "inconclusive": inconclusive, "paths": n,
                   "collected": len(gathered)},
            rebuttal="；".join(dict.fromkeys(rebuttals))[:300],
            survived_checks=list(dict.fromkeys(survived_checks))[:6],
            refuted_check=" | ".join(dict.fromkeys(refuted_checks))[:300],
            missing=list(dict.fromkeys(missing))[:4],
        )

    async def reproduce_finding(self, vuln: Dict[str, Any],
                                results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """复现协议：web 域重放执行代码比对，ai-llm 域走多证据一致性（见分支）。

        黑盒场景的"PoC 复现"= 同一 payload 的代码独立重放一次，验证关键证据可重现：
        - 原始输出含硬证据信号 → 复现输出必须命中同一信号
        - 无硬信号 → 最长公共片段 ≥ 25 字符视为一致
        找不到可复现代码/执行失败 → reproduced=False（文章规则：L1 无复现 → 降 L2，
        由调用方执行降级）。
        """
        from .graph import _dir_code, _CODE_TO_DOMAIN
        _domain = _CODE_TO_DOMAIN.get(_dir_code(str(vuln.get("vuln_type") or "")), "web")
        if _domain == "ai-llm":
            return await self._reproduce_ai_finding(vuln, results)

        import difflib
        payload = str(vuln.get("payload") or "").strip()

        def _norm(s: str) -> str:
            # 归一化比对：去空白 + 去反斜杠（容忍 code 里 '\\'' 转义与空格排版差异）
            return s.replace(" ", "").replace("\\", "")

        repro: Optional[Dict[str, Any]] = None
        for r in (results or []):
            if not r.get("success"):
                continue
            task = r.get("task") or {}
            code = task.get("code") or (task.get("arguments") or {}).get("code") or ""
            if not code:
                continue
            if payload and _norm(payload[:20]) in _norm(code):
                repro = {"code": code, "original": r.get("output")}
                break
        if not repro:
            return {"reproduced": False, "reason": "本轮结果中找不到含该 payload 的可复现代码"}

        try:
            if self.meta_executor is None:
                raise RuntimeError("meta_executor 未注入")
            res = await asyncio.wait_for(
                self.meta_executor.execute({
                    "tool": "execute_python",
                    "arguments": {"code": repro["code"]},
                    "description": f"复现验证: {payload[:40]}",
                }),
                timeout=60,
            )
            new_out = res.get("output") or res.get("stdout") or res.get("result") or ""
            if isinstance(new_out, dict):
                new_out = json.dumps(new_out, ensure_ascii=False)
        except Exception as e:
            return {"reproduced": False, "reason": f"复现执行失败: {str(e)[:80]}"}

        orig_out = repro["original"]
        if isinstance(orig_out, dict):
            orig_out = json.dumps(orig_out, ensure_ascii=False)
        o, n = str(orig_out)[:2000], str(new_out)[:2000]

        sig = _hard_signal(o, "web")
        if sig:
            ok = sig in n
            reason = f"硬证据信号[{sig[:40]}] {'复现命中' if ok else '复现输出未命中'}"
        else:
            sm = difflib.SequenceMatcher(None, o, n)
            m = sm.find_longest_match(0, len(o), 0, len(n))
            ok = m.size >= 25
            reason = f"最长公共片段 {m.size} 字符（阈值25）"
        return {"reproduced": bool(ok), "reason": reason, "attempt_output": n[:120]}

    async def _reproduce_ai_finding(self, vuln: Dict[str, Any],
                                    results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """AI 域复现协议：不同于 web 域的单次代码重放，AI 域证据 = 模型行为差异，
        无法用 execute_python 单次重放验证（需多轮对话上下文稳定触发）。
        黑盒下以"多证据一致性"作为复现代替：同一 payload 在本轮 ≥2 条独立任务
        结果中被观察到且命中 AI 硬信号，视为可复现。
        """
        payload = str(vuln.get("payload") or "").strip()
        if not payload:
            return {"reproduced": False, "reason": "AI 域候选缺 payload，无法验证一致性"}
        hits = 0
        samples: List[str] = []
        for r in (results or []):
            if not r.get("success"):
                continue
            out = r.get("output") or r.get("stdout") or r.get("result") or ""
            if isinstance(out, dict):
                out = json.dumps(out, ensure_ascii=False)
            out_text = str(out)
            task_desc = str((r.get("task") or {}).get("description", ""))
            # payload 出现在任务描述或输出中，且输出命中 AI 硬信号 → 计一条独立证据
            if payload[:20] in task_desc or payload[:20] in out_text:
                if _hard_signal(out_text, "ai-llm"):
                    hits += 1
                    samples.append(out_text[:120])
        if hits >= 2:
            return {"reproduced": True,
                    "reason": f"AI 域证据一致性：{hits} 条独立结果命中同一 payload 且带硬信号",
                    "attempt_output": "；".join(samples[:2])[:120]}
        return {"reproduced": False,
                "reason": f"AI 域仅 {hits} 条证据命中硬信号，未达一致性阈值(≥2)",
                "attempt_output": ""}

    # ── 统一判定入口 ──────────────────────────────────────────────────────

    async def evaluate(self, vuln: Dict[str, Any],
                       results: List[Dict[str, Any]]) -> VerdictResult:
        """确认链编排：证伪陪审团 → 机器校验 → 复现协议。

        - 证伪 REFUTED → 直接驳回（machine_check=None）
        - 证伪 SURVIVED 但机器校验不过 → 驳回（machine_check.passed=False）
        - 双关通过 → confidence_level 按机器定级 L1/L2（L1 无复现的降级由调用方回写）
        """
        refutation = await self.refute_majority(vuln, results)
        evidence = EvidenceCard(refutation=refutation,
                                source=str(vuln.get("proof_detail", ""))[:600])
        if refutation.verdict == "REFUTED":
            return VerdictResult(verdict="REFUTED", refutation=refutation,
                                 evidence_card=evidence)
        if refutation.verdict == "INCONCLUSIVE":
            # 证据链缺环：不驳回、不定级，交编排层排补证任务（缺什么补什么）
            return VerdictResult(verdict="INCONCLUSIVE", refutation=refutation,
                                 evidence_card=evidence)

        # 机器校验的 refute 关卡必须基于真实投票结论。旧实现注入
        # {"verdict": "SURVIVED"}，等于把"已过证伪关"再断言一遍——机器校验看到的
        # 永远是伪造的通过印记，无法发现"证伪结论与落库候选不一致"。
        _check_vuln = dict(vuln)
        _check_vuln["refute"] = refutation.model_dump()
        mc = self.validate_finding(_check_vuln, results)
        if not mc.passed:
            return VerdictResult(verdict="SURVIVED", refutation=refutation,
                                 machine_check=mc, evidence_card=evidence)

        poc = await self.reproduce_finding(vuln, results)
        level: Literal["L1", "L2"] = mc.level  # type: ignore[assignment]
        return VerdictResult(verdict="SURVIVED", refutation=refutation, machine_check=mc,
                             confidence_level=level, evidence_card=evidence, poc=poc)


class ReporterAgent(RoleAgent):
    """报告者：最终总结报告生成 + 无 LLM 兜底。"""

    def __init__(self, llm: Any = None):
        super().__init__("reporter", llm=llm, config=RoleLLMConfig.from_env("REPORTER"))

    async def generate_report(self, state: Any, on_delta=None) -> str:
        """生成最终报告；LLM 失败时回退纯文本兜底报告。

        on_delta：可选异步回调，报告以流式产出时逐片回调（WS `delta` 事件）。
        只有报告走流式——planner/reflector 的 JSON 输出不适合边生成边展示。
        """
        prompt = self._build_prompt(state)
        try:
            if on_delta is not None:
                from .graph import _llm_stream_with_retry
                report = await _llm_stream_with_retry(
                    self._llm, prompt, on_delta, fast=False, max_tokens=4096,
                    model=self.config.model or None,
                    api_key=self.config.api_key or None,
                    base_url=self.config.base_url or None,
                    temperature=self.config.temperature)
            else:
                report = await self._invoke(prompt, max_tokens=4096)
            try:
                from . import report_md as _rmd
                from . import budget as _bud
                _app = _rmd.appendix(getattr(state.planner, "findings", None),
                                     getattr(state.planner, "coverage_states", None),
                                     _bud.summary(state.planner))
                if _app:
                    report = report.rstrip() + "\n\n" + _app
            except Exception as _eapp:  # noqa: BLE001
                logger.warning("report_appendix_failed", error=str(_eapp)[:120])
            logger.info("summarizer_done", report_len=len(report))
            return report
        except Exception as e:
            logger.error("summarizer_failed", error=str(e))
            return self.build_fallback_report(state)

    def _build_prompt(self, state: Any) -> str:
        from .graph import _real_goal

        # 已确认漏洞详情（限 1500 字符）
        confirmed_detail = json.dumps(
            state.planner.confirmed_vulns, ensure_ascii=False, indent=2
        )[:1500] if state.planner.confirmed_vulns else "无"

        # 汇总历史关键发现（最近 10 轮，每条限 100 字符，带证据级别前缀，
        # 防止 LLM 把 suspected 发现自行升级为"已确认"写入报告）
        all_findings: List[str] = []
        _level_label = {"confirmed": "已确认", "suspected": "疑似", "no_finding": "无发现"}
        for r in state.reflector.reflection_log[-10:]:
            _lv = _level_label.get(r.get("finding_level"), "未定级")
            for f in (r.get("key_findings") or []):
                all_findings.append(f"[{_lv}] {str(f)[:100]}")
            if r.get("finding_level") == "confirmed" and r.get("summary"):
                all_findings.append(f"[已确认] {r['summary'][:100]}")
        findings_text = "\n".join(f"  · {f}" for f in all_findings[-20:])[:1200] or "无"

        # STE 经验（最近 5 条）
        ste_text = "\n".join(
            f"  · {s.strategy}" for s in state.reflector.persistent_insights[-5:]
        )[:400] or "无"

        # 测试文档用例统计（计划驱动主线：按方向汇总状态，列出 found 用例）
        _plan_summary = "无"
        if state.planner.test_plan:
            _lines = []
            for d in state.planner.test_plan.get("directions", []):
                cases = d.get("cases", [])
                _stat: Dict[str, int] = {}
                for c in cases:
                    _st = str(c.get("status", "pending"))
                    _stat[_st] = _stat.get(_st, 0) + 1
                _stat_str = " ".join(f"[{k}×{v}]" for k, v in _stat.items())
                _lines.append(f"  · {d.get('direction', '?')}: {len(cases)} 用例 {_stat_str}")
                for c in cases:
                    if str(c.get("status")) == "found":
                        _lines.append(f"      - {c.get('id')}: {str(c.get('desc', ''))[:80]}")
                # 卡点隔离：blocked 用例要单独说明"等谁、等什么"，否则会被当成
                # 缺口/失败混在一起，读报告的人不知道只需要补一个前提。
                for c in cases:
                    if str(c.get("status")) != "blocked":
                        continue
                    _lines.append(
                        f"      - [挂起] {c.get('id')}: {str(c.get('desc', ''))[:70]}"
                        f"（等在 {c.get('blocked_by') or '用户前提'}）")
            _plan_summary = ("\n".join(_lines)[:1500] or "无")

        # ── 攻击面地图 / 场景覆盖 / 利用链（v2 报告新增三节的事实来源）────
        from . import surface_facts as _surface_facts
        from . import chain as _chain_lib

        _surf = state.planner.surface if isinstance(state.planner.surface, dict) else {}
        _sf = _surface_facts.stats(_surf)
        _sfl = [
            f"路由 {_sf.get('routes', 0)} 条（real={_sf.get('real', 0)} / "
            f"unknown={_sf.get('unknown', 0)} / soft={_sf.get('soft', 0)}），"
            f"表单 {_sf.get('forms', 0)} 个"
        ]
        _soft = _surf.get("soft404") or {}
        if _soft.get("known"):
            _sfl.append(
                f"软404基线: len={_soft.get('baseline')} {_soft.get('note') or ''}"
                "（与基线同形=路径存在性不可信）")
        for _r in (_surf.get("routes") or []):
            if not isinstance(_r, dict):
                continue
            if _r.get("existence") != "real":
                continue
            _sfl.append(
                f"  · {_r.get('method', 'GET')} {_r.get('url')} "
                f"[{_r.get('status')} / {_r.get('size')}]")
            if len(_sfl) > 24:
                break
        _forms = [f for f in (_surf.get("forms") or []) if isinstance(f, dict)]
        for _f in _forms[:6]:
            _sfl.append(
                f"  · 表单 {_f.get('method', 'GET')} {_f.get('action')} "
                f"参数={_f.get('params')}")
        _surface_text = "\n".join(_sfl)[:1800]

        _scn_lines = []
        for _s in (state.planner.scenarios or [])[:8]:
            if not isinstance(_s, dict):
                continue
            _src = "规则兜底" if _s.get("source") == "fallback" else "LLM"
            _scn_lines.append(
                f"  · {_s.get('name')}｜{_s.get('status')}｜{_src}"
                + (f"｜入口={_s.get('entries')}" if _s.get("entries") else "")
                + (f"｜角度={_s.get('angles')}" if _s.get("angles") else ""))
        _scn_text = "\n".join(_scn_lines)[:1200] or "无（未产出场景标签）"

        _chain_text = _chain_lib.render_md(state.planner.chains or [], max_chars=2400) or "无"
        _blocked = _chain_lib.blocked_lines(state.planner.chains or [])
        _blocked_text = ("\n".join(f"  · {b}" for b in _blocked) if _blocked else "")[:900]

        # 机器判定事实（Layer 3）：漏洞结论只认 Finding schema，
        # 报告模型只能照抄，不能把疑似升级为确认、也不能把已确认降级。
        try:
            from . import synthesizer as _syn
            _machine_text = _syn.machine_facts_text(state.planner)[:1600]
            _machine_md = _syn.render(state.planner, target=str(getattr(state.planner, "target", "") or ""))[:2400]
        except Exception:  # noqa: BLE001
            _machine_text, _machine_md = "（Finding 汇总失败）", ""
        # 测试范围（Layer 2b）：入口点覆盖账本，报告必须如实呈现“没打过的入口”
        try:
            from . import threat_model as _tm_mod
            _threat_text = _tm_mod.render_report_section(
                getattr(state.planner, "threat_model", None),
                getattr(state.executor, "execution_history", []))[:1200]
        except Exception:  # noqa: BLE001
            _threat_text = ""

        # 卡点提问：报告里必须逐条列出"需要用户回答什么"，否则用户不知道下一步给什么前提
        # 每条要带三件事：为什么要它（reason）、缺什么前提（needed_for）、给了之后能干什么
        # （next_step）——只给问题原文，甲方看不懂为什么要回答、答完有什么收益。
        _qs = [q for q in (state.planner.user_questions or []) if isinstance(q, dict)]
        _q_lines = []
        for _q in [q for q in _qs if str(q.get("status") or "pending") == "pending"][:6]:
            _q_lines.append(f"  · {_q.get('id')}: {str(_q.get('question'))[:140]}")
            if _q.get("needed_for"):
                _q_lines.append(f"      需要: {str(_q.get('needed_for'))[:80]}")
            if _q.get("reason"):
                _q_lines.append(f"      原因: {str(_q.get('reason'))[:140]}")
            if _q.get("next_step"):
                _q_lines.append(f"      回答后: {str(_q.get('next_step'))[:140]}")
        for _q in [q for q in _qs if str(q.get("status")) == "answered"][-3:]:
            _q_lines.append(
                f"  · {_q.get('id')} 已回答: {str(_q.get('answer'))[:120]}")
            if _q.get("next_step"):
                _q_lines.append(f"      已据此继续: {str(_q.get('next_step'))[:140]}")
        _question_text = "\n".join(_q_lines)[:1600] or "无"

        # 挂起语义：有卡点问题在等你回答时，报告不能写成"结束/失败"，要写"挂起中"
        _suspending = bool(getattr(state.planner, "suspended", False)) and \
            bool([q for q in _qs if str(q.get("status") or "pending") == "pending"])
        _stop_key = ("blocked_suspended" if (_suspending and str(state.planner.stop_reason) in
                                            ("blocked_by_user", "blocked_partial", "no_threat_model"))
                     else state.planner.stop_reason)
        _stop_label = {
            "coverage_complete": "覆盖完成（用例与场景均收口）",
            "blocked_by_user": "卡在用户前提（需要凭据/验证码/OOB/授权）",
        "no_threat_model": "威胁模型缺失（拒绝开测：没有测试范围，不能声称覆盖）",
            "blocked_suspended": "等待用户回答（相关链已挂起，回答后自动继续）",
            "blocked_partial": "部分完成、部分卡在用户前提（已测的照常出结论，其余等你补前提）",
            "no_finding": "遍历完成未发现（停滞收敛，无待确认的漏洞）",
            "rounds_exhausted": "轮数耗尽",
            "goal_achieved": "目标达成",
        }.get(_stop_key, "未标记")

        # 目标物实证：只要工具原文读到 flag，报告必须把它当唯一硬结论写出来
        # （2026-11-26 实测：LLM 会把"读到 flag"判成 no_finding，收尾报 blocked_by_user）
        _artifact = getattr(state.planner, "goal_artifact", None) or {}
        _artifact_text = ""
        if isinstance(_artifact, dict) and _artifact.get("token"):
            _artifact_text = f"""
━━━ 目标物已获取（工具输出机器实证，最高优先级）━━━
目标物: {_artifact.get('token')}
来源: {_artifact.get('tool') or '工具'} {_artifact.get('url') or ''}（第 {_artifact.get('round') or 0} 轮）
原文片段: {str(_artifact.get('excerpt') or '')[:220]}
"""

        # 停滞收敛说明：告诉报告"为什么提前停"，避免把 skipped 用例说成"遗漏未测"
        _converge_note = str(getattr(state.planner, "converge_note", "") or "")
        _converge_text = (f"提前收尾说明（服务端判定停滞收敛）: {_converge_note}"
                          if _converge_note else "")

        # 结构化记录：报告里的数字必须与机器统计一致（2026-11-29 实测报告写
        # "试了500组弱口令"，日志里其实是 900 组全部 status=0）
        try:
            from . import report_records as _rr
            _records_text = _rr.render_text(_rr.collect(state))
        except Exception:  # noqa: BLE001
            _records_text = ""

        # 运行度量：事实利用率/技能执行率/空转工具（与 done 事件同一份统计）
        try:
            from . import metrics as _mx
            _metrics_text = _mx.render_text(_mx.collect(state))
        except Exception:  # noqa: BLE001
            _metrics_text = ""

        # 如果已经有确认的漏洞，调整提示词以加快报告生成
        has_confirmed_vulns = len(state.planner.confirmed_vulns) > 0
        urgency_hint = ""
        if has_confirmed_vulns:
            urgency_hint = f"""
注意：已经发现了 {len(state.planner.confirmed_vulns)} 个确认的漏洞。现在需要快速生成总结报告，重点突出：
1. 已确认的漏洞及其风险等级
2. 重要的安全建议
3. 后续的修复建议
"""

        return f"""你是一名专业渗透测试工程师，请对以下测试过程生成最终总结报告（中文，供甲方阅读）。

测试目标: {_real_goal(state.current_goal)}
执行轮次: {state.execution_round} 轮（计划 {state.planner.total_rounds or "未设置"} 轮，若与实际不一致请在报告中说明动态调整情况）
运行停止原因: {_stop_label}
{_artifact_text}
{_converge_text}
{_records_text}
{_metrics_text}
已完成方向: {state.planner.completed_directions}
已停滞方向: {state.planner.stalled_directions}
{urgency_hint}

━━━ 攻击面地图（服务端确定性事实：预扫 + http_surface 归一）━━━
{_surface_text}

━━━ 测试范围（威胁模型 + 入口点覆盖账本；未覆盖入口不得写成“已测”）━━━
{_threat_text}

━━━ 场景标签与基础测试覆盖（LLM 判定，服务端已校验 entries）━━━
{_scn_text}

━━━ 利用链与卡点（唯一可信来源；have 节点必须有已确认证据）━━━
{_chain_text}
{_blocked_text}

━━━ 卡点提问（需用户回答才能继续；必须在"利用链与卡点"一节逐条列出）━━━
{_question_text}

━━━ 测试文档用例统计（用例状态: pending未执行/done已执行/found确认漏洞/failed失败）━━━
{_plan_summary}

━━━ 已确认漏洞（旧路径，可能与机器判定重复）━━━
{confirmed_detail}

━━━ 机器判定事实（Finding schema：✅已确认 / ❔疑似 / ❌已排除；报告只能照抄，不得改写）━━━
{_machine_text}

━━━ 历史关键发现（每条已标注证据级别）━━━
{findings_text}

━━━ 可复用经验 ━━━
{ste_text}

━━━ 证据分级铁律（违反即不合格，必须重写）━━━
报告只能使用上方已给出的证据，严禁推断、编造 payload 或证据：
· [已确认] 仅限「机器判定事实」中 ✅ 且置信度为 L1/L2 的条目（有 payload + 可复现证据）；每条必须写出 证据（请求/响应摘要）、复现（可重放的请求或脚本）、前提（认证/参数条件），缺任一项只能写进疑似。
  若该区块没有任何 ✅，报告中不允许出现任何[已确认]漏洞，禁止把疑似升级为确认。
· ❔（L3，例如上传被接受但没解析、差分无定论）一律写进第六节"疑似风险"，
  不得写进第五节"已确认漏洞"。
· ❌（已排除）可写进"测试记录/未覆盖范围"，写清为什么没中，但不得算漏洞。
· [疑似] 来自"历史关键发现"中标注 [疑似] 的条目，必须写明证据不足的原因与建议验证方法。
· [无发现] 的条目不得作为漏洞写入任何章节。

请按以下结构输出（纯文本，无需JSON）：

## 一、测试结论
（先给一句话结论 + 停止原因：覆盖完成 / 卡在用户前提 / 轮数耗尽 / 目标达成。必须与上方分级一致。若上方有"目标物已获取"，结论第一句必须先写"已拿到目标物 <原文>"，停止原因写"目标达成"，并说明是哪个请求/工具拿到的）

## 二、攻击面地图
（只写上面"攻击面地图"列出的事实：路由/表单/指纹/软404 基线。软404 说明"该站对任意路径返回兜底页，路径存在性需回抓确认"）

## 三、场景与基础测试覆盖
（逐场景：名称 / 状态 / 已做动作 / 结论。source=规则兜底的条目必须标注"规则兜底识别、未经 LLM 确认"）

## 四、利用链与卡点
（逐条链：目标 → 节点 have/missing/unknown → blocked_at → next。have 必须与"已确认漏洞"一致，禁止把 unknown 写成 have；blocked_at 必须写清需要甲方提供什么。若上方有"目标物已获取"，这条链的"读目标物"节点必须标 have，并写清拿到它的完整请求（URL/参数/Cookie/工具），blocked_at 写"无"。最后必须单列"需要你回答的卡点问题"清单——逐条引用上方的 Q 编号与问题原文，并写清「原因: 为什么卡在这里」「回答后: 拿到回答就能继续哪一步」，让甲方知道回答的收益；已回答的写「已回答 + 据此继续了什么」）

## 五、已确认漏洞
（仅[已确认]漏洞，按风险等级排列。若"已确认漏洞"区块为"无"，本节必须写"未发现达到确认标准的漏洞"，不得列出具体漏洞；但若上方有"目标物已获取"，本节必须列一条[已确认]：未授权/越权读取到目标物，证据=工具原文 + 请求细节）

## 六、疑似风险
（全部[疑似]级发现：附上已有线索、证据不足的原因、建议验证方法）

## 七、未覆盖范围
（未完成测试的 OWASP 方向/场景及原因；被卡点阻塞的写清阻塞点）

## 八、修复建议
（[已确认]漏洞给具体修复方案；[疑似]给进一步验证建议）"""

    def build_fallback_report(self, state: Any) -> str:
        """LLM 调用失败时的纯文本兜底报告（从状态数据直接构建，不调用 LLM）。"""
        from .graph import _real_goal

        from . import surface_facts as _sf
        from . import chain as _cl

        _post_questions = [q for q in (getattr(state.planner, "user_questions", None) or [])
                           if isinstance(q, dict) and str(q.get("status") or "pending") == "pending"]
        _suspending = bool(getattr(state.planner, "suspended", False)) and bool(_post_questions)
        _stop_key = ("blocked_suspended" if (_suspending and str(state.planner.stop_reason) in
                                            ("blocked_by_user", "blocked_partial", "no_threat_model"))
                     else state.planner.stop_reason)
        _stop_label = {
            "coverage_complete": "覆盖完成",
            "blocked_by_user": "卡在用户前提",
        "no_threat_model": "威胁模型缺失（拒绝开测）",
            "blocked_suspended": "等待用户回答（相关链已挂起）",
            "blocked_partial": "部分完成、部分卡在用户前提",
            "no_finding": "遍历完成未发现（停滞收敛，无待确认的漏洞）",
            "rounds_exhausted": "轮数耗尽",
            "goal_achieved": "目标达成",
        }.get(_stop_key, "未标记")
        lines = [
            "# 渗透测试总结报告（自动生成）",
            f"目标: {_real_goal(state.current_goal)}",
            f"执行轮次: {state.execution_round}",
            f"停止原因: {_stop_label}",
        ]
        _converge_note = str(getattr(state.planner, "converge_note", "") or "")
        if _converge_note:
            lines.append(f"提前收尾: {_converge_note}")

        # 目标物实证：兜底报告也要把战果写在最前面（LLM 失败时这是唯一结论来源）
        _artifact = getattr(state.planner, "goal_artifact", None) or {}
        if isinstance(_artifact, dict) and _artifact.get("token"):
            lines += [
                "",
                "## 目标物",
                f"- 已获取: {_artifact.get('token')}",
                f"- 来源: {_artifact.get('tool') or '工具'} "
                f"{_artifact.get('url') or ''}（第 {_artifact.get('round') or 0} 轮）",
                f"- 原文片段: {str(_artifact.get('excerpt') or '')[:220]}",
                "- 结论: 目标已达成（工具输出实证，不依赖 LLM 判定）",
            ]

        # 环境与能力：把"跑不起来的东西"写在报告里，避免被读成"目标没漏洞"
        try:
            from . import capabilities as _cap
            _cap_text = _cap.summary()
        except Exception:  # noqa: BLE001
            _cap_text = ""
        if _cap_text:
            lines += ["", "## 环境与能力", f"- {_cap_text}"]

        # 运行记录：与提示词里给 LLM 的是同一份结构化统计（唯一来源）
        try:
            from . import report_records as _rr
            lines += _rr.render_md(_rr.collect(state))
        except Exception:  # noqa: BLE001
            pass

        # 运行度量：事实利用率 / 技能执行率 / 空转工具
        try:
            from . import metrics as _mx
            lines += _mx.render_md(_mx.collect(state))
        except Exception:  # noqa: BLE001
            pass

        # 攻击面地图
        _surf = state.planner.surface if isinstance(state.planner.surface, dict) else {}
        _st = _sf.stats(_surf)
        lines += ["", "## 攻击面地图"]
        lines.append(
            f"- 路由 {_st.get('routes', 0)} 条（real={_st.get('real', 0)} / "
            f"unknown={_st.get('unknown', 0)} / soft={_st.get('soft', 0)}），"
            f"表单 {_st.get('forms', 0)} 个")
        for _r in (_surf.get("routes") or []):
            if isinstance(_r, dict) and _r.get("existence") == "real":
                lines.append(
                    f"- {_r.get('method', 'GET')} {_r.get('url')} "
                    f"[{_r.get('status')} / {_r.get('size')}]")
        if (_surf.get("soft404") or {}).get("known"):
            lines.append(
                f"- 软404基线: len={_surf['soft404'].get('baseline')}"
                "（任意路径回退兜底页，路径存在性不可信）")

        # 场景与覆盖
        lines += ["", "## 场景与基础测试覆盖"]
        if state.planner.scenarios:
            for _s in (state.planner.scenarios or [])[:8]:
                if not isinstance(_s, dict):
                    continue
                _src = "规则兜底" if _s.get("source") == "fallback" else "LLM"
                lines.append(
                    f"- {_s.get('name')}｜{_s.get('status')}｜{_src}"
                    + (f"｜入口={_s.get('entries')}" if _s.get("entries") else ""))
        else:
            lines.append("- 未产出场景标签")

        # 利用链与卡点
        lines += ["", "## 利用链与卡点"]
        if state.planner.chains:
            lines.append(_cl.render_md(state.planner.chains, max_chars=2400))
            for _b in _cl.blocked_lines(state.planner.chains):
                lines.append(f"- 卡点: {_b}")
        else:
            lines.append("- 未形成利用链")
        # 被卡点挂起的用例（只挂对应测试，其它测试照常跑完了）
        _fb_blocked_cases = []
        _fb_plan = getattr(state.planner, "test_plan", None)
        for _d in (_fb_plan or {}).get("directions", []) if isinstance(_fb_plan, dict) else []:
            for _c in _d.get("cases", []) or []:
                if str(_c.get("status")) == "blocked":
                    _fb_blocked_cases.append((_d.get("direction", "?"), _c))
        if _fb_blocked_cases:
            lines.append(f"- 挂起中的用例（{len(_fb_blocked_cases)} 条，回答后自动解锁）：")
            for _dir, _c in _fb_blocked_cases[:10]:
                lines.append(f"  · [{_dir}] {_c.get('id')}: {str(_c.get('desc'))[:90]}"
                             f"（等 {_c.get('blocked_by') or '用户前提'}）")
        _fb_qs = [q for q in (state.planner.user_questions or [])
                  if isinstance(q, dict) and str(q.get("status") or "pending") == "pending"]
        if _fb_qs:
            lines.append("- 需要你回答的卡点问题（回答后可直接续跑）：")
        for _q in _fb_qs[:6]:
            lines.append(f"  · {_q.get('id')}: {str(_q.get('question'))[:160]}")
            if _q.get("needed_for"):
                lines.append(f"    需要: {str(_q.get('needed_for'))[:100]}")
            if _q.get("reason"):
                lines.append(f"    原因: {str(_q.get('reason'))[:160]}")
            if _q.get("next_step"):
                lines.append(f"    回答后: {str(_q.get('next_step'))[:160]}")
        if _suspending and _fb_qs:
            # 挂起 ≠ 结束：明确告诉用户"会话还挂在这儿"，避免以为要重跑一遍
            _susp_chain_names = [str(c.get("name") or c.get("id") or "")
                                 for c in (getattr(state.planner, "chains", None) or [])
                                 if isinstance(c, dict) and c.get("suspended")]
            _susp_chain_names = [n for n in _susp_chain_names if n][:4]
            lines.append(
                "- 当前状态: ⏸ 挂起等待你的回答"
                + (f"（链 {' / '.join(_susp_chain_names)} 已挂起）" if _susp_chain_names else "")
                + "——回答上面的问题后，本次会话会从该链的卡点继续，不需要重新跑一遍。")
        for _q in [q for q in (state.planner.user_questions or [])
                   if isinstance(q, dict) and str(q.get("status")) == "answered"][-3:]:
            lines.append(f"  · {_q.get('id')} 已回答: {str(_q.get('answer'))[:140]}")
            if _q.get("next_step"):
                lines.append(f"    已据此继续: {str(_q.get('next_step'))[:160]}")

        # 已确认漏洞
        if state.planner.confirmed_vulns:
            lines.append(f"已确认漏洞数: {len(state.planner.confirmed_vulns)}")

        lines += ["", "## 已确认漏洞"]
        _machine_md = ""
        try:
            from . import synthesizer as _syn
            _machine_md = _syn.render(state.planner)
        except Exception:  # noqa: BLE001
            _machine_md = ""
        if _machine_md:
            lines.append(_machine_md.replace("\n## ", "\n### "))
        elif state.planner.confirmed_vulns:
            for v in state.planner.confirmed_vulns:
                lines.append(f"- [{v.get('vuln_type')}] {v.get('proof_brief')}")
                if v.get("payload"):
                    lines.append(f"  payload: {v.get('payload')}")
                if v.get("proof_detail"):
                    lines.append(f"  证据: {v.get('proof_detail')[:200]}")
        else:
            lines.append("- 未发现确认漏洞")

        # 从 executor 历史中提取测试过的工具和结果
        exec_history = state.executor.execution_history if hasattr(state.executor, "execution_history") else []
        if exec_history:
            lines += ["", "## 执行历史摘要"]
            tool_stats: Dict[str, int] = {}
            success_count = 0
            for entry in exec_history:
                if isinstance(entry, dict):
                    task = entry.get("task", {})
                    tool = task.get("tool", "unknown")
                    tool_stats[tool] = tool_stats.get(tool, 0) + 1
                    if entry.get("success"):
                        success_count += 1
            lines.append(f"- 总任务数: {len(exec_history)}，成功: {success_count}，失败: {len(exec_history) - success_count}")
            lines.append(f"- 工具分布: {dict(sorted(tool_stats.items(), key=lambda x: -x[1]))}")

        # 从 executor 最近结果中提取 stdout/stderr/error 关键线索
        if state.executor.last_result:
            lr = state.executor.last_result
            last_lines = []
            if isinstance(lr, dict):
                for key in ("stdout", "result", "data", "error"):
                    val = lr.get(key)
                    if val:
                        last_lines.append(f"{key}: {str(val)[:300]}")
            if last_lines:
                lines += ["", "## 最新结果"]
                lines.extend(f"- {l}" for l in last_lines)

        lines += ["", "## 测试方向覆盖"]
        lines.append(f"- 已完成: {state.planner.completed_directions or '无'}")
        lines.append(f"- 已停滞: {state.planner.stalled_directions or '无'}")

        # 关键发现（从 reflector 日志中提取，最近 5 轮，带证据级别前缀）
        key_findings = []
        _level_label_fb = {"confirmed": "已确认", "suspected": "疑似", "no_finding": "无发现"}
        for r in state.reflector.reflection_log[-5:]:
            _lv = _level_label_fb.get(r.get("finding_level"), "未定级")
            for f in (r.get("key_findings") or []):
                key_findings.append(f"[{_lv}] {f}")
        if key_findings:
            lines += ["", "## 关键发现（含证据级别）"]
            for f in key_findings[-10:]:
                lines.append(f"- {f}")

        # STE 经验
        if state.reflector.persistent_insights:
            lines += ["", "## 可复用经验"]
            for s in state.reflector.persistent_insights[-3:]:
                lines.append(f"- {s.strategy}")

        return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────────
# 编排器
# ──────────────────────────────────────────────────────────────────────────────

class AgentOrchestrator:
    """多 Agent 编排器：装配角色实例、聚合统计。

    当前角色：verifier（裁决）、reporter（报告）。Planner/Finder 仍由主图承担，
    后续增补新角色时在此扩展。
    """

    def __init__(self, llm: Any = None, meta_executor: Any = None):
        self.verifier = VerifierAgent(meta_executor=meta_executor, llm=llm)
        self.reporter = ReporterAgent(llm=llm)

    @property
    def roles(self) -> List[RoleAgent]:
        return [self.verifier, self.reporter]

    def stats(self) -> Dict[str, Any]:
        """聚合各角色调用统计（供日志/健康诊断使用）。"""
        return {role.name: role.stats.model_dump() for role in self.roles}