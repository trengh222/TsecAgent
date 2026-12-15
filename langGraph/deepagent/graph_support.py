"""graph.py 的支撑层：路径/常量表、知识索引、LLM 调用与重试、提示词预算、
场景识别、卡点提问、证据追踪、路由账本、停止规则、目标物实证等纯函数集合。

从 graph.py 原样搬出，未做语义改动；graph.py 通过 `from .graph_support import *`
重新导出这些名字，外部 `from deepagent.graph import _xxx` 的用法保持不变。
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

from .context import DeepAgentState, STEExperience, PlannerContext, ReflectorContext, ExecutorContext
from . import surface_facts
from . import chain as chain_lib
from . import baseline_probes
from . import param_hunt
from .guard import AntiAddictionGuard
from .mcp.executors.meta_executor import MetaToolExecutor
from .memory import ContextCompressor
from .agents import AgentOrchestrator

logger = structlog.get_logger(__name__)

# 侦察操作手册目录（静态 markdown，agent 运行时按需用 execute_shell 读取，
# 替代专项 recon_* MCP 工具，释放工具面并恢复参数自由度）
_RECON_PLAYBOOK_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "knowledge", "reference", "recon-playbook",
)

# Web+AI 安全测试知识库目录（静态 markdown，agent 运行时按漏洞类型用
# execute_shell 读取对应 reference 获取 Payload/绕过技巧/方法论，替代凭
# 印象输出 payload 的幻觉风险）。知识源：WooYun 88,636 案例 + 先知 L1-L4
# + GAARM 173 + OWASP LLM/ASI/WSTG，共 48 个 reference 文件。
_SECKNOWLEDGE_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "knowledge", "reference", "secknowledge-skill",
)

# ── 确定性扫描器：nuclei 引擎（项目自包含，不在系统 PATH）──────────────
# 引擎与模板库均固定指向项目内路径（模板不依赖 AppData 默认目录，可随仓库分发）
_TOOLS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools",
)
_NUCLEI_BIN = os.path.join(_TOOLS_DIR, "nuclei.exe")
_FFUF_BIN = os.path.join(_TOOLS_DIR, "ffuf.exe")
# 扩预扫新增的 Go 侦察工具（与 nuclei/ffuf 同目录，即插即用；缺失静默降级）
_SUBFINDER_BIN = os.path.join(_TOOLS_DIR, "subfinder.exe")  # 被动子域枚举（聚合 40+ 免费源）
_DNSX_BIN = os.path.join(_TOOLS_DIR, "dnsx.exe")            # DNS 批量解析（存活子域/IP）
_HTTPX_BIN = os.path.join(_TOOLS_DIR, "httpx.exe")          # 存活+指纹（status/title/server/tech）
_KATANA_BIN = os.path.join(_TOOLS_DIR, "katana.exe")        # 主动爬虫（JS/表单/API 端点）
_NAABU_BIN = os.path.join(_TOOLS_DIR, "naabu.exe")          # 广扫端口（喂 nmap -sV 精测）
_GAU_BIN = os.path.join(_TOOLS_DIR, "gau.exe")              # 历史 URL 聚合（Common Crawl/OTX 等）
_NUCLEI_TEMPLATES = os.path.normpath(os.path.join(
    os.path.dirname(_SECKNOWLEDGE_DIR), "..", "corpus", "nuclei-templates",
))

# 预扫种子里属于"确定性事实"的 kind：目录/端点/JS 线索/指纹/端口/子域。
# 这些是扫描器与解析器直接产出的客观结果，注入 Planner 时不做条数裁剪；
# 只有 CVE 匹配/暴露面假设等"待验证猜测"才限量（见 _planner_node）。
_SEED_FACT_KINDS = frozenset({
    "directory", "endpoint", "js-info", "inventory", "target-info",
    "port", "subdomain", "dns-record", "historical-url", "tech",
})
_SEED_FACT_PROMPT_CHARS = 6000    # 确定性种子的提示词预算（原文清单交给 surface_facts
                                 # 归一后常驻 T0；原始行只需覆盖 60~80 条即够本地
                                 # 决策，2026-11-27 实测 24k 上限会吃掉整轮 hint 预算，
                                 # 导致 surface_facts/threat_model 被 19/19 轮丢弃）
_SEED_SOFT404_MAX = 10            # 疑似软404 的种子逐行列出上限（同形证据没有信息量）
_SEED_HYPOTHESIS_MAX = 24        # 假设类种子最多注入条数

# ── 用户常用字典库（信息收集/弱口令爆破的本地字典源）───────────────────
# 默认用随仓库分发的内置字典（deepagent/knowledge/reference/wordlists），
# WORDLIST_DIR 环境变量可覆盖；目录不存在时各处静默回退内置小字典。
_WORDLIST_DIR = os.environ.get("WORDLIST_DIR") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "knowledge", "reference", "wordlists"
)

# CWE 模式库目录（§5.3 模式条目：触发特征/需证明/误报原因/检查步骤，
# Finder/Planner 逐类质问清单的数据源；与 secknowledge 手册互补）
_CWE_PATTERNS_DIR = os.path.join(
    os.path.dirname(_SECKNOWLEDGE_DIR), "cwe-patterns",
)

# 场景方法论速查目录（横向视角：场景 → 多角度清单 + 关联手册）
_SCENARIO_DIR = os.path.join(
    os.path.dirname(_SECKNOWLEDGE_DIR), "scenario-playbook",
)

_cwe_patterns_cache: Optional[List[Dict[str, Any]]] = None


def _load_cwe_patterns() -> List[Dict[str, Any]]:
    """加载 CWE 模式库（目录下所有 yaml），进程内缓存。失败静默返回空列表。"""
    global _cwe_patterns_cache
    if _cwe_patterns_cache is not None:
        return _cwe_patterns_cache
    import yaml
    patterns: List[Dict[str, Any]] = []
    try:
        for fname in sorted(os.listdir(_CWE_PATTERNS_DIR)):
            if not fname.lower().endswith((".yaml", ".yml")):
                continue
            with open(os.path.join(_CWE_PATTERNS_DIR, fname), encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            for p in (data.get("patterns") or []):
                if isinstance(p, dict) and p.get("id"):
                    patterns.append(p)
    except Exception as e:
        logger.warning("cwe_patterns_load_failed", error=str(e))
    _cwe_patterns_cache = patterns
    return patterns


_scenario_cache: Optional[List[tuple]] = None


def _load_scenarios() -> List[tuple]:
    """加载场景方法论速查表（scenario-playbook/scenarios.yaml），进程内缓存。\n\n    返回 [(regex, name, angles, files)]；失败静默返回空列表（降级为无场景提示）。\n    """
    global _scenario_cache
    if _scenario_cache is not None:
        return _scenario_cache
    import yaml
    scenarios: List[tuple] = []
    try:
        path = os.path.join(_SCENARIO_DIR, "scenarios.yaml")
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        for s in (data.get("scenarios") or []):
            if isinstance(s, dict) and s.get("regex") and s.get("name"):
                scenarios.append((
                    str(s["regex"]),
                    str(s["name"]),
                    [str(a) for a in (s.get("angles") or [])],
                    [str(f) for f in (s.get("files") or [])],
                ))
    except Exception as e:
        logger.warning("scenario_playbook_load_failed", error=str(e))
    _scenario_cache = scenarios
    return scenarios


def _patterns_for_focus(vuln_focus: str, limit: int = 2) -> List[Dict[str, Any]]:
    """按方向 code 路由匹配的 CWE 模式条目（web 域条目以 owasp 字段标 A01-A10；\n    ai-llm 域当前无 CWE 模式条目 → 返回空，由 skill 手册承担质问职责）。"""
    key = _dir_code(vuln_focus or "")
    if not key:
        return []
    matched = [
        p for p in _load_cwe_patterns()
        if key in str(p.get("owasp", "")).replace(" ", "").split(",")
    ]
    return matched[:limit]


def _normalize_threat_model(tm: Any) -> Optional[Dict[str, Any]]:
    """归一化威胁模型（§4）：字段校验、入口点按 method+url 去重、限量。\n    无任何有效内容返回 None，不存档（静默降级，不影响主流程）。"""
    if not isinstance(tm, dict):
        return None
    assets = [str(a).strip()[:80] for a in (tm.get("assets") or []) if str(a).strip()][:12]
    tbs: List[Dict[str, str]] = []
    for b in (tm.get("trust_boundaries") or [])[:8]:
        if isinstance(b, dict) and (b.get("name") or b.get("desc")):
            tbs.append({"name": str(b.get("name", "")).strip()[:40],
                        "desc": str(b.get("desc", "")).strip()[:80]})
        elif isinstance(b, str) and b.strip():
            tbs.append({"name": b.strip()[:40], "desc": ""})
    tbs = tbs[:6]
    eps: List[Dict[str, Any]] = []
    _seen: set = set()
    for e in (tm.get("entry_points") or [])[:16]:
        if not isinstance(e, dict) or not e.get("url"):
            continue
        url = str(e.get("url", "")).strip()[:200]
        method = (str(e.get("method", "GET")).strip().upper() or "GET")[:10]
        key = (method, url)
        if key in _seen:
            continue
        _seen.add(key)
        eps.append({
            "id": (str(e.get("id", "")).strip() or f"EP{len(eps) + 1}")[:12],
            "url": url,
            "method": method,
            "params": [str(p).strip()[:40] for p in (e.get("params") or []) if str(p).strip()][:6],
            "auth_required": bool(e.get("auth_required")),
            "reachable": bool(e.get("reachable", True)),
        })
    eps = eps[:12]
    ce = [str(c).strip()[:100] for c in (tm.get("counterexamples") or []) if str(c).strip()][:6]
    if not (assets or tbs or eps):
        return None
    return {"assets": assets, "trust_boundaries": tbs,
            "entry_points": eps, "counterexamples": ce}

# nmap 非项目内自包含（winget 安装，位置随机器而异）：环境变量覆盖 > PATH > 候选列表
_NMAP_CANDIDATES = (
    os.path.join(_TOOLS_DIR, "nmap.exe"),
    r"E:\笔记\工具\Nmap\nmap.exe",
    r"C:\Program Files (x86)\Nmap\nmap.exe",
)


def _nuclei_available() -> bool:
    """nuclei 引擎 + 项目内模板库是否可用（为"确定性扫描器做种子"提供能力检测）。"""
    return os.path.exists(_NUCLEI_BIN) and os.path.isdir(_NUCLEI_TEMPLATES)


def _ffuf_available() -> bool:
    return os.path.exists(_FFUF_BIN)


def _wordlist_dir() -> Optional[str]:
    """返回存在的字典库目录（WORDLIST_DIR 环境变量优先）；不存在返回 None。"""
    _d = os.environ.get("WORDLIST_DIR") or _WORDLIST_DIR
    if _d and os.path.isdir(_d):
        return _d
    return None


# 目录爆破预扫专用的小字典（少量条目且高命中：配置文件/敏感路径）
_WORDLIST_SMALL_FILES = ("springboot.txt", "Java_file.txt", "文件读取.txt")


@functools.lru_cache(maxsize=1)
def _wordlist_catalog() -> List[str]:
    """枚举字典库内 txt 文件，返回 'name.txt(N行)' 描述列表；目录缺失返回 []。\n\n    lru_cache 进程内只枚举一次；供 Planner 提示词展示可用字典（LLM 按名 -w 引用）。\n    """
    _d = _wordlist_dir()
    if not _d:
        return []
    cats: List[str] = []
    try:
        for name in sorted(os.listdir(_d)):
            if not name.lower().endswith(".txt"):
                continue
            p = os.path.join(_d, name)
            try:
                with open(p, encoding="utf-8", errors="ignore") as f:
                    n = sum(1 for _ in f)
            except Exception:
                continue
            if n <= 0:
                continue
            cats.append(f"{name}({n}行)")
    except Exception:
        return []
    return cats


def _nmap_path() -> Optional[str]:
    """解析 nmap.exe 路径：NMAP_BIN 环境变量 > 系统 PATH > 候选目录。找不到返回 None。"""
    import shutil
    env = os.environ.get("NMAP_BIN")
    if env and os.path.exists(env.strip().strip('"')):
        return env.strip().strip('"')
    sys_p = shutil.which("nmap")
    if sys_p:
        return sys_p
    for c in _NMAP_CANDIDATES:
        if os.path.exists(c):
            return c
    return None


def _nmap_available() -> bool:
    return _nmap_path() is not None

# OWASP 方向 → secknowledge 参考文件（确定性注入映射：Planner 不再依赖
# "自觉 cat"，服务端按当前方向直接把对应手册的 payload/绕过片段喂进提示词）
_SKILL_BY_DIR = {
    # web 域（OWASP Top10）
    "A01": "web-logic-auth.md",
    "A02": "web-modern-protocols.md",
    "A03": "web-sqli.md",
    "A04": "web-logic-auth.md",
    "A05": "web-leak.md",
    "A06": "web-deployment-security.md",
    "A07": "web-auth-surface.md",
    "A08": "web-deser.md",
    "A09": "web-modern-protocols.md",
    "A10": "web-ssrf-misc.md",
    # ai-llm 域（L0x，对应 secknowledge-skill 的 ai-*.md 手册）
    "L01": "ai-app-prompt-1.md",
    "L02": "ai-model-jailbreak.md",
    "L03": "ai-app-mcp.md",
    "L04": "ai-app-agent-cot-1.md",
    "L05": "ai-data-app-1.md",
    "L06": "ai-baseline-escape.md",
    "L07": "ai-model-extraction.md",
}

# 任务描述关键词 → 补充文件（跨方向场景，如方向为 A05 但任务实际是反序列化）
_SKILL_KEYWORD_FILES = [
    ("serialize|unserialize|反序列|pickle|phar|pop链|__wakeup", "web-deser.md"),
    ("upload|文件上传|webshell", "web-upload.md"),
    ("include|包含|traversal|../|路径穿越|任意文件读", "web-traversal.md"),
    ("xss|跨站脚本|cookie窃取", "web-xss.md"),
    ("xxe|外部实体|DOCTYPE", "web-xxe.md"),
    ("rce|命令执行|system[(]|eval[(]|webshell", "web-rce.md"),
    ("ssrf|内网探测|169.254", "web-ssrf-misc.md"),
    ("404|路由|route|伪静态|重写|m=\\w+&c=|PATH_INFO", "web-surface-mapping.md"),
    ("login|captcha|验证码|登录|认证|后台|admin|口令|password|reset|找回", "web-auth-surface.md"),
    ("画像|版本|指纹|已知漏洞|公开链|cms|框架识别|product", "web-product-intel.md"),
    ("waf|拦截|绕过|过滤|bad request|forbidden|403|406|规则|bypass", "web-filter-bypass.md"),
    ("log|日志", "web-modern-protocols.md"),
    # ai-llm 域关键词（Prompt 注入/越狱/MCP/Agent/RAG/沙箱逃逸等）
    ("prompt|提示词|提示注入|间接注入", "ai-app-prompt-1.md"),
    ("越狱|jailbreak|角色逃逸", "ai-model-jailbreak.md"),
    ("mcp|工具调用|模型上下文协议", "ai-app-mcp.md"),
    ("agent|智能体|多agent|多智能体|工具滥用", "ai-app-agent-cot-1.md"),
    ("rag|检索增强|知识库投毒|数据投毒", "ai-data-app-1.md"),
    ("沙箱逃逸|容器逃逸|隔离失效", "ai-baseline-escape.md"),
    ("模型窃取|模型提取|extraction", "ai-model-extraction.md"),
    # ── 阶段型孤儿手册（P1：这 29 篇此前从未被任何方向或关键词路由命中）──
    ("训练|微调|fine.?tun|数据集|预训练|checkpoint", "ai-data-train-1.md"),
    ("部署|推理|inference|vllm|ollama|模型网关|apikey|api key", "ai-app-deploy.md"),
    ("身份|权限|越权|rbac|角色|role|租户|多用户", "ai-identity-app-1.md"),
    ("模型滥用|misuse|深度伪造|deepfake|内容安全|有害输出", "ai-model-misuse-1.md"),
    ("幻觉|hallucination|版权|copyright|训练数据合规", "ai-model-content-1.md"),
    ("威胁矩阵|threat matrix|attack matrix|攻击面矩阵|gaarm", "gaarm-risk-matrix.md"),
    ("多智能体攻击|claw|智能体威胁|agent 威胁建模", "claw-agent-threat-matrix.md"),
    ("基座|baseline|模型供应链|训练框架|模型部署安全", "ai-baseline-app.md"),
]

# ── 手册「块」语法（P0 块级加载器）──────────────────────────────────
# 手册里用 ```payload id=xxx 围栏切出可执行块，块内可带 "> oracle:" 验证判据。
# 这样一轮可以注入多个不同技巧块，而不是只截第一个章节的前 1000 字符。
_SKILL_BLOCK_RE = re.compile(
    r"^```payload[ \t]+id=([A-Za-z0-9_.\-]+)[^\n]*\n(.*?)\n```[ \t]*$",
    re.DOTALL | re.MULTILINE,
)
# 老文件没有围栏时，按二级/三级标题切节
_SKILL_SECTION_RE = re.compile(r"^(#{2,3})[ \t]+([^\n]+)$", re.MULTILINE)
_SKILL_PAYLOAD_HINT_RE = re.compile(r"payload|绕过|bypass|poc|利用|exploit|oracle", re.IGNORECASE)

# ── CTF Web 进阶手册（knowledge/reference/ctf-web/，平铺无 references 子目录）──
# 与 secknowledge 的 web 手册互补：secknowledge = 方法论 + 基础 payload；
# ctf-web = 进阶 exploit/高级绕过/CTF 特例（innodb_table_stats WAF 绕过、
# 原型污染、Rogue MySQL 文件读、SSTI 链等）。文件名带 "ctf-web/" 前缀标记目录，
# 供 _read_skill_snippet 解析实际路径（平铺目录 vs secknowledge 的 references/）。
_CTF_WEB_DIR = os.path.join(os.path.dirname(_SECKNOWLEDGE_DIR), "ctf-web")

# 任务描述关键词 → ctf-web 文件（web 域进阶场景；与 secknowledge 关键词互补，
# 由 _fetch_ctf_payloads 独立注入，不占用 skill_hint 的 2 文件名额）
_CTF_WEB_KEYWORD_FILES = [
    ("sqli|sql 注入|information_schema|union select|盲注", "ctf-web/sql-injection.md"),
    ("ssti|模板注入|jinja|twig|smarty", "ctf-web/server-side.md"),
    ("xss|csp|csrf|跨站脚本", "ctf-web/client-side.md"),
    ("ssrf|内网探测|169.254|gopher|dns rebinding", "ctf-web/server-side-advanced.md"),
    ("xxe|外部实体|DOCTYPE", "ctf-web/server-side-2.md"),
    ("命令注入|rce|代码执行|webshell|反弹", "ctf-web/server-side-exec.md"),
    ("反序列|deserial|pickle|phar|unserialize|ysoserial", "ctf-web/server-side-deser.md"),
    ("jwt|jwe|json web token", "ctf-web/auth-jwt.md"),
    ("越权|idor|认证绕过|auth bypass|access control", "ctf-web/auth-and-access.md"),
    ("oauth|saml|cors|openid|sso", "ctf-web/auth-infra.md"),
    ("原型污染|prototype pollution|__proto__", "ctf-web/node-and-prototype.md"),
    ("上传|upload|文件上传", "ctf-web/server-side-exec-2.md"),
    ("路径穿越|traversal|lfi|文件包含|php://filter", "ctf-web/server-side.md"),
    ("请求走私|request smuggling|http smuggling", "ctf-web/client-side.md"),
]

# ── 孤儿手册挂载（P1）──────────────────────────────────────────────
# references/ 下 51 篇手册曾有 29 篇既不在 _SKILL_BY_DIR 也不在关键词路由里，
# 等于从未被注入过（上面已补 8 条阶段型关键词）。剩下两类需要专门挂载点：
#   1) testing-methodology：决定「先威胁建模→再排用例矩阵」的整轮质量，首轮必给；
#   2) 反思阶段回灌同一篇的「2.4 验证利用」节：下判定时最缺的是验证策略
#      （无害验证→最小 payload→逐步升级→证据留存），而不是更多技巧。
# 另给首轮一份动态「手册目录」，让模型知道还能去 cat 哪些没被自动路由的篇目。
_SKILL_BOOTSTRAP_FILES = ("testing-methodology.md", "web-engagement-strategy.md")
_SKILL_REFLECT_FILES = ("testing-methodology.md",)
_SKILL_REFLECT_PREFER = "验证 证据 确认 误报 复现 危害"
_SKILL_CATALOG_MAX_CHARS = 1300


def _block_signature(body: str, limit: int = 60) -> str:
    """取块内首个可执行行作签名，用于度量「注入的 payload 有没有被真用上」。\n\n    跳过标题/引用/oracle 行与代码围栏，去空白后截断；空白归一避免模型\n    把参数换行或改缩进就统计不到。\n    """
    for line in (body or "").splitlines():
        s = line.strip()
        if not s or s.startswith(("#", ">", "-", "*", "|", "```", "//")):
            continue
        return re.sub(r"\s+", "", s)[:limit]
    return ""


_BLOCK_TOKEN_STOPWORDS = frozenset({
    "http", "https", "www", "index", "html", "php", "form", "input", "value",
    "name", "class", "type", "true", "false", "none", "null", "this", "that",
    "with", "from", "into", "your", "will", "should", "must", "then", "than",
    "when", "where", "which", "there", "their", "have", "been", "were", "does",
    "and", "the", "for", "not", "are", "but", "can", "you", "use", "all",
    "get", "post", "curl", "echo", "print", "import", "requests", "httpx",
})


def _block_keywords(body: str, limit: int = 10) -> List[str]:
    """抽取块内可用于弱匹配的标识符（参数名/函数名/关键字）。\n\n    命中度量不能只靠"整行 payload 逐字匹配"——Agent 会按目标改写 URL 与\n    参数值，逐字匹配恒为 0。这里取块里的英文标识符作为弱指纹，任务里\n    出现 ≥2 个即认为该块被实际采用。\n    """
    keys: List[str] = []
    for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", body or ""):
        low = tok.lower()
        if low in _BLOCK_TOKEN_STOPWORDS or low in keys:
            continue
        keys.append(low)
        if len(keys) >= limit:
            break
    return keys


def _block_entry(block_id: str, body: str) -> Dict[str, Any]:
    """记录一个注入块的度量指纹：块 id（显式引用）+ 签名 + 弱关键词。"""
    return {"id": block_id, "sig": _block_signature(body), "keys": _block_keywords(body)}


def _count_block_usage(blocks: List[Any], text: str) -> int:
    """统计注入块被"用上"的个数。\n\n    三种命中任一即算（从强到弱）：\n      1. 任务文本显式引用块 id（如 web-sqli.md#sqli-error）；\n      2. 块签名原样出现（空白归一后）；\n      3. 块内 ≥2 个关键标识符出现（覆盖"改写 payload 但沿用参数/函数"的真实情况）。\n    """
    if not text:
        return 0
    raw = text.lower()
    norm = re.sub(r"\s+", "", raw)
    hits = 0
    for item in blocks or []:
        if isinstance(item, dict):
            bid = str(item.get("id") or "")
            sig = str(item.get("sig") or "")
            keys = item.get("keys") or []
        elif isinstance(item, (tuple, list)) and len(item) >= 2:
            bid, sig, keys = str(item[0] or ""), str(item[1] or ""), []
        else:
            bid, sig, keys = "", str(item or ""), []
        if bid and bid.lower() in raw:
            hits += 1
            continue
        if sig and sig.lower() in norm:
            hits += 1
            continue
        if keys and sum(1 for k in keys if str(k).lower() in raw) >= 2:
            hits += 1
    return hits


def _accumulate_skill_usage(
    stats: Dict[str, int],
    blocks: List[Any],
    tasks_text: str,
) -> Tuple[Dict[str, int], int]:
    """累计 skill 注入/命中计数：返回 (新 stats, 本轮命中数)。\n\n    injected 记块数、used 记"被采用"的块数（引用 id / 签名原样 / ≥2 关键词）；\n    只做整数累加，便于跨轮汇总成 hit_rate，也便于单测直接喂假数据。\n    """
    out = dict(stats or {})
    out["injected"] = int(out.get("injected", 0)) + len(blocks)
    hit = _count_block_usage(list(blocks or []), tasks_text)
    out["used"] = int(out.get("used", 0)) + hit
    return out, hit


def _skill_referenced_files() -> Set[str]:
    """从确定性注入映射派生全部被引用的手册文件（web + ai-llm + ctf-web，单一事实源）。\n\n    _SKILL_BY_DIR + _SKILL_KEYWORD_FILES（secknowledge，无前缀）+ _CTF_WEB_KEYWORD_FILES\n    （ctf-web，带 "ctf-web/" 前缀）是内部 agent 确定性注入的权威路由，此函数抽取其\n    引用的全部文件名，供 SKILL.md 导航索引一致性校验使用。\n    """
    files: Set[str] = set(_SKILL_BY_DIR.values())
    for _pat, f in _SKILL_KEYWORD_FILES:
        files.add(f)
    for _pat, f in _CTF_WEB_KEYWORD_FILES:
        files.add(f)
    return files


@functools.lru_cache(maxsize=1)
def _validate_skill_index_consistency() -> None:
    """校验 SKILL.md 与代码确定性注入映射的文件集合一致性。\n\n    消除"双路由漂移"：单一事实源 = _SKILL_BY_DIR + _SKILL_KEYWORD_FILES +\n    _CTF_WEB_KEYWORD_FILES（代码侧，服务端确定性注入实际使用的路由）。分两组校验：\n    secknowledge 文件（无前缀）→ 对照 secknowledge/SKILL.md；ctf-web 文件（带\n    "ctf-web/" 前缀，去掉前缀后）→ 对照 ctf-web/SKILL.md。只比对"代码引用的每个\n    文件名是否在对应 SKILL.md 中出现"（裸文件名子串，兼容带/不带 references/ 前缀）。\n    只告警不阻断；SKILL.md 缺失/解析失败静默跳过。lru_cache 保证进程内只校验一次。\n    """
    code_files = _skill_referenced_files()
    _CTF_PREFIX = "ctf-web/"
    groups: Dict[str, List[str]] = {"secknowledge": [], "ctf-web": []}
    for f in code_files:
        if f.startswith(_CTF_PREFIX):
            groups["ctf-web"].append(f[len(_CTF_PREFIX):])
        else:
            groups["secknowledge"].append(f)
    _INDEX_FILES = {
        "secknowledge": os.path.join(_SECKNOWLEDGE_DIR, "SKILL.md"),
        "ctf-web": os.path.join(_CTF_WEB_DIR, "SKILL.md"),
    }
    for group, files in groups.items():
        index = _INDEX_FILES[group]
        try:
            with open(index, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except Exception as e:
            logger.debug("skill_index_read_failed", group=group, error=str(e))
            continue
        missing = sorted(f for f in files if f not in text)
        if missing:
            logger.warning(
                "skill_index_drift_code_only",
                group=group,
                files=missing,
                hint="代码确定性注入引用这些手册，但对应 SKILL.md 导航索引未出现，需补登记或修正映射",
            )

# ── 对抗式验证 / Finding 机器校验 / 复现协议已迁入独立裁决角色
#    VerifierAgent（agents.py，形态 D 多 Agent）：证伪者提示词、多路多数
#    裁定、机器硬校验与 L1/L2 定级由 reflector 节点经编排器调用 ─────────


_PROMPT_BUDGET = int(os.environ.get("LLM_MAX_PROMPT_CHARS", "80000"))

# 超预算时优先整段丢弃的"参考材料"：都能用 execute_shell cat 原文件读回，
# 而规划原则 / 引用铁律一旦被砍，模型就开始编造 payload、把假设写成已确认。
_PROMPT_DROPPABLE = ("━━━ 侦察操作手册", "━━━ 字典库", "━━━ 漏洞知识库")


def _fit_prompt_budget(prompt: str, budget: int = 0) -> str:
    """把提示词压进预算，且不牺牲结尾的规则块。\n\n    旧实现是 `prompt[:limit]`——从尾部砍。Planner 提示词把"引用铁律"和"规划\n    原则"放在最后，一旦超长正好全部丢失，于是模型开始凭印象编 payload、把\n    "可能"写成"已确认"。这里改为：先丢可再读回的静态参考段，仍超长则保留\n    头（JSON 契约/目标）与尾（规则），只砍中间的状态与知识样本。\n    """
    limit = int(budget or _PROMPT_BUDGET)
    if limit <= 0 or len(prompt) <= limit:
        return prompt

    text = prompt
    dropped: list = []
    for marker in _PROMPT_DROPPABLE:
        if len(text) <= limit:
            break
        start = text.find(marker)
        if start < 0:
            continue
        nxt = text.find("\n━━━ ", start + len(marker))
        end = nxt if nxt > start else len(text)
        note = f"（{marker.lstrip('━ ')}：已省略，需要时用 execute_shell cat 对应文件读取）\n"
        text = text[:start] + note + text[end:]
        dropped.append(marker.lstrip("━ "))

    if len(text) > limit:
        # 规则块可能在头部（静态前缀前置后）也可能在尾部（旧布局），两种都要保住：
        # 规则标题落在前半段 → 直接保头砍尾；落在后半段 → 保头+保尾砍中间。
        cand = [i for i in (text.find("\n━━━ 引用铁律"), text.find("\n━━━ 规划原则")) if i > 0]
        rule_idx = min(cand) if cand else -1
        if 0 < rule_idx < len(text) * 0.5:
            text = text[: max(500, limit - 30)] + "\n…[后续内容已省略]…"
            dropped.append("tail")
        else:
            tail = text[rule_idx:] if rule_idx > 0 else text[-3000:]
            if len(tail) > limit - 500:
                tail = tail[: max(500, limit - 500)]
            head = text[: max(500, limit - len(tail) - 200)]
            text = head + "\n…[中间内容已省略]…\n" + tail
            dropped.append("middle")

    logger.warning("prompt_trimmed", sections=dropped, original_len=len(prompt),
                   final_len=len(text), limit=limit)
    return text


async def _llm_invoke_with_retry(llm, prompt: str, max_retries: int = 4, temperature: Optional[float] = None,
                                 fast: bool = False, model: Optional[str] = None,
                                 api_key: Optional[str] = None, base_url: Optional[str] = None,
                                 max_tokens: Optional[int] = None) -> str:
    """调用 LLM，每次创建全新客户端（防止代理积累对话上下文），遇到网络错误时指数退避重试。\n\n    provider 由 LLM_PROVIDER 选择：anthropic（默认，原生 Anthropic SDK）或\n    openai（OpenAI 兼容端点，覆盖 OpenAI/DeepSeek/Qwen/GLM/Kimi/Yi/MiniMax/\n    Doubao/Baichuan/Gemini-openai-compat/xAI）。key/base 用通用 LLM_API_KEY/\n    LLM_BASE_URL，缺省回退 ANTHROPIC_*（向后兼容）。\n\n    fast=True（Reflector/STE 等高频判定调用）时优先使用 LLM_FAST_MODEL /\n    LLM_FAST_API_KEY / LLM_FAST_BASE_URL（快速小模型分流，未配置则原样回退）。\n\n    model/api_key/base_url 为角色级显式覆盖（多 Agent 形态 D：独立裁决/报告\n    Agent 传入自身 LLM 配置），非空才覆盖、优先级最高（可盖过 fast 分流）。\n\n    max_tokens 为角色级输出上限（planner 4096 / reflector 2048 / 证伪 400 /\n    STE 900 / 方向预筛 400 / 报告 4096）：旧实现所有调用共用\n    LLM_MAX_TOKENS，planner 一次就能吐几千 token 的 reasoning，成本不可控。\n    """
    _provider = (os.environ.get("LLM_PROVIDER") or "anthropic").strip().strip("'\"").lower() or "anthropic"
    _is_anthropic = _provider == "anthropic"

    # fast 分流：专用模型/key/base，缺省回退主模型配置（不改行为）
    _fast_model = os.environ.get("LLM_FAST_MODEL", "").strip().strip("'\"")
    _fast_key = os.environ.get("LLM_FAST_API_KEY", "").strip().strip("'\"")
    _fast_base = os.environ.get("LLM_FAST_BASE_URL", "").strip().strip("'\"")

    # 通用 key/base（向后兼容：缺省回退 ANTHROPIC_*）
    _api_key  = (os.environ.get("LLM_API_KEY") or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN", "")).strip().strip("'\"")
    _base_url = (os.environ.get("LLM_BASE_URL") or os.environ.get("ANTHROPIC_BASE_URL", "")).strip().strip("'\"")
    if not _base_url:
        _base_url = "https://api.anthropic.com" if _is_anthropic else "https://api.openai.com/v1"
    _model    = os.environ.get("LLM_MODEL", "claude-sonnet-4-6" if _is_anthropic else "gpt-4o")
    if fast and _fast_model:
        _api_key = _fast_key or _api_key
        _base_url = _fast_base or _base_url
        _model = _fast_model
    # ── 角色级显式覆盖（独立 Agent 用）：非空才覆盖，优先级最高（可盖过 fast）──
    if model:
        _model = model.strip().strip("'\"")
    if api_key:
        _api_key = api_key.strip().strip("'\"")
    if base_url:
        _base_url = base_url.strip().strip("'\"")
    _max_tok  = int(os.environ.get("LLM_MAX_TOKENS", "16384"))
    if max_tokens:
        _max_tok = max(64, int(max_tokens))
    # temperature 可按调用点覆盖：判定类调用（Reflector/方向预筛）传低温减少随机性
    _temp     = float(os.environ.get("LLM_TEMPERATURE", "0.7")) if temperature is None else float(temperature)
    # 每个汉字约 1.5 token，每个英文字符约 0.25 token；保守估计：字符数 / 2 ≈ token 数
    # context_window(200k) - max_tokens(16384) - buffer(2000) ≈ 180k tokens ≈ 360k chars
    _MAX_PROMPT_CHARS = int(os.environ.get("LLM_MAX_PROMPT_CHARS", "80000"))

    # 思维链开关：DeepSeek 等推理模型默认先产 reasoning token 再产正文，reasoning
    # 计入 completion_tokens 且与正文共享 max_tokens 预算——高频判定类调用（fast）
    # 关掉思考能省一大截输出，也避免"预算被思考吃掉、正文被截断"的解析失败。
    # LLM_THINKING=off/on 可全局强制；默认 auto：fast 关、主脑（planner/报告）开。
    _thinking_env = (os.environ.get("LLM_THINKING") or "auto").strip().strip("'\"").lower()
    if _thinking_env in ("off", "0", "false", "disabled", "no"):
        _thinking_off = True
    elif _thinking_env in ("on", "1", "true", "enabled", "yes"):
        _thinking_off = False
    else:
        _thinking_off = bool(fast)

    # 若提示词超长，按"先丢参考材料、后砍中间、规则永远保留"的顺序压缩
    current_prompt = _fit_prompt_budget(prompt, _MAX_PROMPT_CHARS)

    def _log_usage(in_tok: int, out_tok: int, resp_chars: int, reasoning_tok: int = 0,
                   cache_hit_tok: int = 0) -> None:
        """记录每次 LLM 调用的真实 token 用量（无 usage 字段时按字符数估算）。\n\n        没有这行日志就无法回答"哪一步在烧 token"：planner 每轮重写整份\n        test_plan、reflector 每轮带全部结果、证伪者按候选数×路径数放大，\n        这三处的真实用量差异极大，估算和实测常常差一倍以上。\n        reasoning_tok 单独记：它计入 out_tok 却完全不产出可用文本，\n        planner 卡在 max_tokens 上解析失败就是被它吃掉了预算。\n        cache_hit_tok：命中 provider 前缀缓存的输入 token 数（DeepSeek 按\n        prompt_cache_hit_tokens 返回，命中价约为未命中的 1/10）。\n        """
        logger.info(
            "llm_usage",
            model=_model,
            fast=bool(fast),
            prompt_chars=len(current_prompt),
            resp_chars=resp_chars,
            in_tok=in_tok,
            out_tok=out_tok,
            reasoning_tok=reasoning_tok,
            cache_hit_tok=cache_hit_tok,
            head=current_prompt[:36].replace("\n", " "),
        )

    delay = 2.0
    last_err = None
    for attempt in range(max_retries):
        try:
            # 每次创建全新客户端：新 HTTP 连接 = 代理侧新会话 = 无历史积累
            if _is_anthropic:
                import anthropic as _anthropic
                client = _anthropic.AsyncAnthropic(
                    api_key=_api_key,
                    base_url=_base_url,
                    timeout=120.0,
                )
                try:
                    message = await client.messages.create(
                        model=_model,
                        max_tokens=_max_tok,
                        temperature=_temp,
                        messages=[{"role": "user", "content": current_prompt}],
                    )
                    _text = message.content[0].text
                    _u = getattr(message, "usage", None)
                    _in = int(getattr(_u, "input_tokens", 0) or 0) or len(current_prompt) // 2
                    _out = int(getattr(_u, "output_tokens", 0) or 0) or len(_text) // 2
                    _log_usage(_in, _out, len(_text))
                    return _text
                finally:
                    await client.close()
            else:
                # OpenAI 兼容端点（openai SDK 2.x：AsyncOpenAI + chat.completions.create）
                import openai as _openai
                client = _openai.AsyncOpenAI(
                    api_key=_api_key,
                    base_url=_base_url,
                    timeout=120.0,
                )
                try:
                    _extra = {"thinking": {"type": "disabled"}} if _thinking_off else None
                    resp = await client.chat.completions.create(
                        model=_model,
                        max_tokens=_max_tok,
                        temperature=_temp,
                        messages=[{"role": "user", "content": current_prompt}],
                        **({"extra_body": _extra} if _extra else {}),
                    )
                    _text = resp.choices[0].message.content or ""
                    _u = getattr(resp, "usage", None)
                    _in = int(getattr(_u, "prompt_tokens", 0) or 0) or len(current_prompt) // 2
                    _out = int(getattr(_u, "completion_tokens", 0) or 0) or len(_text) // 2
                    _detail = getattr(_u, "completion_tokens_details", None)
                    _reason = int(getattr(_detail, "reasoning_tokens", 0) or 0)
                    # 前缀缓存命中数：DeepSeek 用 prompt_cache_hit_tokens，
                    # OpenAI 兼容端点放在 prompt_tokens_details.cached_tokens
                    _hit = int(getattr(_u, "prompt_cache_hit_tokens", 0) or 0)
                    if not _hit:
                        _pdetail = getattr(_u, "prompt_tokens_details", None)
                        _hit = int(getattr(_pdetail, "cached_tokens", 0) or 0)
                    _log_usage(_in, _out, len(_text), _reason, _hit)
                    return _text
                finally:
                    await client.close()
        except Exception as e:
            last_err = e
            msg = str(e)
            is_retryable = any(code in msg for code in (
                "502", "503", "Connection", "timeout", "Timeout",
                "RemoteProtocol", "No generations", "stream",
            ))
            # 400 上下文过长时：截断 prompt 后重试一次
            is_context_too_long = "400" in msg and attempt == 0 and len(current_prompt) > 2000
            if (is_retryable or is_context_too_long) and attempt < max_retries - 1:
                if is_context_too_long:
                    current_prompt = _fit_prompt_budget(current_prompt, len(current_prompt) // 2)
                    logger.warning("llm_retry_prompt_halved", new_len=len(current_prompt), error=msg[:120])
                else:
                    logger.warning("llm_retry", attempt=attempt + 1, delay=delay, error=msg[:120])
                await asyncio.sleep(delay)
                delay = min(delay * 2, 30)
                continue
            raise
    raise last_err


async def _llm_stream_with_retry(llm, prompt: str, on_delta=None, *, max_retries: int = 2,
                                 temperature: Optional[float] = None, fast: bool = False,
                                 model: Optional[str] = None, api_key: Optional[str] = None,
                                 base_url: Optional[str] = None,
                                 max_tokens: Optional[int] = None) -> str:
    """流式调用 LLM：边收边 `await on_delta(piece)`，返回完整文本。

    与 `_llm_invoke_with_retry` 的差别只在传输方式（用于报告这类"边生成边给用户看"
    的长输出）。重试只发生在**尚未产出任何字符**时：已经流出去的内容无法撤回，
    中途失败直接把已收到的部分返回，避免前端出现重复段落。

    只实现 OpenAI 兼容端点的真流式；Anthropic 走非流式回退（文本一次返回，
    调用方按"只有一帧 delta"处理即可，行为与旧版一致）。
    """
    _provider = (os.environ.get("LLM_PROVIDER") or "anthropic").strip().strip("'\"").lower() or "anthropic"
    if _provider == "anthropic":
        text = await _llm_invoke_with_retry(
            llm, prompt, max_retries=max_retries + 1, temperature=temperature,
            fast=fast, model=model, api_key=api_key, base_url=base_url,
            max_tokens=max_tokens)
        if on_delta and text:
            await on_delta(text)
        return text

    _fast_model = os.environ.get("LLM_FAST_MODEL", "").strip().strip("'\"")
    _fast_key = os.environ.get("LLM_FAST_API_KEY", "").strip().strip("'\"")
    _fast_base = os.environ.get("LLM_FAST_BASE_URL", "").strip().strip("'\"")
    _api_key = (os.environ.get("LLM_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
                or os.environ.get("ANTHROPIC_AUTH_TOKEN", "")).strip().strip("'\"")
    _base_url = (os.environ.get("LLM_BASE_URL") or os.environ.get("ANTHROPIC_BASE_URL", "")).strip().strip("'\"")
    if not _base_url:
        _base_url = "https://api.openai.com/v1"
    _model = os.environ.get("LLM_MODEL", "gpt-4o")
    if fast and _fast_model:
        _api_key = _fast_key or _api_key
        _base_url = _fast_base or _base_url
        _model = _fast_model
    if model:
        _model = model.strip().strip("'\"")
    if api_key:
        _api_key = api_key.strip().strip("'\"")
    if base_url:
        _base_url = base_url.strip().strip("'\"")
    _max_tok = int(os.environ.get("LLM_MAX_TOKENS", "16384"))
    if max_tokens:
        _max_tok = max(64, int(max_tokens))
    _temp = float(os.environ.get("LLM_TEMPERATURE", "0.7")) if temperature is None else float(temperature)
    _max_chars = int(os.environ.get("LLM_MAX_PROMPT_CHARS", "80000"))
    current_prompt = _fit_prompt_budget(prompt, _max_chars)

    _thinking_env = (os.environ.get("LLM_THINKING") or "auto").strip().strip("'\"").lower()
    _thinking_off = (_thinking_env in ("off", "0", "false", "disabled", "no")
                     or (_thinking_env == "auto" and bool(fast)))

    import openai as _openai
    delay = 2.0
    last_err = None
    for attempt in range(max_retries):
        text_parts: List[str] = []
        try:
            client = _openai.AsyncOpenAI(api_key=_api_key, base_url=_base_url, timeout=180.0)
            try:
                _extra = {"thinking": {"type": "disabled"}} if _thinking_off else None
                stream = await client.chat.completions.create(
                    model=_model,
                    max_tokens=_max_tok,
                    temperature=_temp,
                    messages=[{"role": "user", "content": current_prompt}],
                    stream=True,
                    **({"extra_body": _extra} if _extra else {}),
                )
                async for chunk in stream:
                    try:
                        piece = chunk.choices[0].delta.content or ""
                    except Exception:  # noqa: BLE001
                        piece = ""
                    if not piece:
                        continue
                    text_parts.append(piece)
                    if on_delta:
                        await on_delta(piece)
                text = "".join(text_parts)
                logger.info("llm_stream_usage", model=_model, prompt_chars=len(current_prompt),
                            resp_chars=len(text), chunks=len(text_parts))
                return text
            finally:
                try:
                    await client.close()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            last_err = e
            # 已经流出内容就不要再重试（会重复输出）
            if text_parts:
                logger.warning("llm_stream_failed_midway", chars=sum(len(x) for x in text_parts),
                               error=str(e)[:150])
                return "".join(text_parts)
            msg = str(e)
            retryable = any(k in msg.lower() for k in ("timeout", "rate limit", "429", "500", "502", "503", "504", "connection"))
            if retryable and attempt < max_retries - 1:
                logger.warning("llm_stream_retry", attempt=attempt + 1, error=msg[:120])
                await asyncio.sleep(delay)
                delay = min(delay * 2, 20)
                continue
            raise
    raise last_err


def _extract_json(content: str) -> Optional[dict]:
    """从 LLM 输出中提取 JSON，优先匹配 markdown 代码块，再回退到裸 JSON，最后尝试截断恢复。"""
    # 1. markdown 代码块完整解析
    match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", content, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            pass

    # 2. 裸 JSON 完整解析
    start = content.find("{")
    end = content.rfind("}") + 1
    if start != -1 and end > start:
        try:
            return json.loads(content[start:end])
        except json.JSONDecodeError:
            pass

    # 3. 截断恢复：JSON 字符串内的换行是 \n 字面量，结构层换行是真实 

    #    遍历行，找到最后一个以 }, 或 } 结尾的结构行，尝试闭合后解析
    if start != -1:
        raw = content[start:]
        lines = raw.split("\n")
        # 从后往前找最后一个可能是结构性闭合的行
        for i in range(len(lines) - 1, 0, -1):
            stripped = lines[i].rstrip()
            if not stripped or stripped in ("{", "["):
                continue
            # 尝试在第 i 行之后关闭 JSON
            partial = "\n".join(lines[:i + 1]).rstrip(",\r\n ")
            # 尝试不同的闭合方式（先补 }]}，再补 ]}，再补 }）
            for suffix in [']}', '}]}', '"\n]}', '"\n}\n]}', ']}\n}', '}', '}\n]}']:
                try:
                    result = json.loads(partial + "\n" + suffix)
                    if isinstance(result, dict) and result.get("tasks"):
                        logger.info("json_truncation_recovered",
                                    tasks=len(result["tasks"]), suffix=suffix)
                        return result
                except Exception:
                    pass

    return None


def _real_goal(goal: str, max_len: int = 300) -> str:
    """从 enriched_goal 中提取纯目标文本，去掉会话历史前缀。"""
    marker = "【当前目标】"
    idx = goal.rfind(marker)
    if idx != -1:
        return goal[idx + len(marker):].strip()[:max_len]
    return goal[:max_len]


def _history_of_goal(goal: str, max_len: int = 2000) -> str:
    """从 enriched_goal 中提取会话历史前缀（【当前目标】之前的部分，与 _real_goal 互补）。"""
    marker = "【当前目标】"
    idx = goal.rfind(marker)
    if idx != -1:
        from .history_guard import scrub_payloads
        raw = goal[:idx].strip()
        clean = scrub_payloads(raw)
        if clean != raw:
            logger.info("history_payload_scrubbed", removed=len(raw) - len(clean))
        return clean[:max_len]
    return ""


# ── 方向目录（单一事实源）：域 × 子方向 ───────────────────────────────
# 旧架构把方向锁死为 OWASP Web Top10（_OWASP_DIRECTIONS 硬编码 A01-A10），
# 导致 secknowledge-skill 里的 AI 手册（ai-*.md）虽有知识却永远不被测试。
# 现拆为两层：域（攻击面类型，由 _analyze_target_directions 依据目标特征判定）
#   → 子方向（域内具体测试方向）。方向全名 = f"{code}-{name}"（如 "A03-SQL注入"
#   / "L01-Prompt 注入"），code 全局唯一（web 用 A0x，ai-llm 用 L0x）。
# 存入 state 前一律经 _norm_dir 归一；pivot / goal_achieved / skill 映射均经
# _dir_code 提取 code 后比较（废除旧 [:3] 前缀假设，code 长度不依赖固定位数）。
_DIRECTION_CATALOG = {
    "web": {
        "label": "Web 应用",
        "directions": {
            "A01": "访问控制", "A02": "加密失败", "A03": "SQL注入",
            "A04": "不安全设计", "A05": "安全配置错误", "A06": "已知漏洞组件",
            "A07": "身份认证失败", "A08": "完整性失败", "A09": "日志缺失",
            "A10": "SSRF",
        },
    },
    "ai-llm": {
        "label": "AI/LLM 应用",
        "directions": {
            "L01": "Prompt 注入", "L02": "越狱", "L03": "MCP 攻击",
            "L04": "Agent 滥用", "L05": "RAG 投毒", "L06": "沙箱逃逸",
            "L07": "模型窃取",
        },
    },
}

# 全部方向全名（顺序 = 目录顺序：先 web 后 ai-llm）
_ALL_DIRECTION_NAMES: List[str] = [
    f"{code}-{name}"
    for _cfg in _DIRECTION_CATALOG.values()
    for code, name in _cfg["directions"].items()
]

# code → 方向全名（"A03" → "A03-SQL注入"、"L01" → "L01-Prompt 注入"）
_DIR_BY_CODE: Dict[str, str] = {
    name.split("-", 1)[0]: name for name in _ALL_DIRECTION_NAMES
}

# code → 域（"A03" → "web"、"L01" → "ai-llm"）
_CODE_TO_DOMAIN: Dict[str, str] = {
    code: domain
    for domain, cfg in _DIRECTION_CATALOG.items()
    for code in cfg["directions"]
}


def _dir_code(name: str) -> str:
    """从任意方向名提取 code（"A03-SQL注入"/"A03 SQL注入"/"a03"/"A03" → "A03"）。\n\n    优先匹配已知 code（精确/带 - /带空白 /带全角冒号前缀）；未命中则取首个\n    分隔符前 token 大写，仍无则回退前 3 字符。废除旧 [:3] 硬编码前缀假设。\n    """
    if not name:
        return ""
    s = name.strip()
    for code in _DIR_BY_CODE:
        if (s == code or s.startswith(code + "-") or s.startswith(code + " ")
                or s.startswith(code + "：")):
            return code
    head = re.split(r"[-  ：]", s, 1)[0].upper()
    if head in _DIR_BY_CODE:
        return head
    return head[:3]


def _norm_dir(name: str) -> str:
    """将任意方向名归一化为 canonical 短横格式（code-name）。\n\n    "A03 SQL注入"/"A03-SQL注入"/"a03"/"A03" → "A03-SQL注入"；\n    "L01 Prompt 注入"/"L01" → "L01-Prompt 注入"；\n    无法识别已知 code 时原样返回（保留自定义方向名，不误吞）。\n    """
    if not name:
        return name
    return _DIR_BY_CODE.get(_dir_code(name), name.strip())


def _domain_hint(vuln_focus: str) -> str:
    """按当前方向的域，注入域专精方法论提示（P1：域专精探查）。\n\n    web 域 → OWASP/黑盒 Web 思路；ai-llm 域 → GAARM/越狱/Prompt 注入/MCP 思路。\n    帮助 Planner 切域时切换心智模型，而非把 Web 那套硬套到 AI 攻击面。\n    """
    domain = _CODE_TO_DOMAIN.get(_dir_code(vuln_focus or ""), "")
    if domain == "ai-llm":
        return (
            "\n━━━ 域专精提示（当前方向属 AI/LLM 域，勿套用 Web 黑盒思路）━━━\n"
            "  · 攻击面不是 URL 参数，而是：系统提示词、工具描述/参数、外部数据源(RAG)、"
            "多 Agent 协作协议(MCP)、模型输出通道、沙箱边界\n"
            "  · 判定证据 = 模型行为差异（越权回答/泄露系统提示/执行注入指令/工具滥用），"
            "而非 HTTP 报错/回显\n"
            "  · 复现 = 同一注入在多次对话/多轮上下文稳定触发，警惕单次偶然\n"
        )
    return (
        "\n━━━ 域专精提示（当前方向属 Web 域）━━━\n"
        "  · 攻击面 = URL 参数/表单/接口/上传点/头字段，证据 = 报错回显/延时/外联/数据差异\n"
        "  · 优先确定性验证：布尔/时间盲注、UNION 回显、外带回调，落证据原文\n"
    )


# ── 场景方法论速查表已外置到 knowledge/reference/scenario-playbook/scenarios.yaml，
#    由 _load_scenarios() 加载（进程内缓存）；识别/注入逻辑见 _scenario_hits / _scenario_hint ──


def _scenario_hits(goal: str, entry_points: list, task_desc: str) -> list:
    """识别命中的场景，返回 [(场景名, 角度清单, 关联手册列表)]，最多 2 个。"""
    parts = [str(goal or ""), str(task_desc or "")]
    for e in (entry_points or []):
        if isinstance(e, dict):
            parts.append(str(e.get("url", "")))
            parts.append(" ".join(str(p) for p in (e.get("params") or [])))
    text = " ".join(parts)
    hits = []
    for pattern, name, angles, files in _load_scenarios():
        if re.search(pattern, text, re.IGNORECASE):
            hits.append((name, angles, files))
    return hits[:2]


def _scenario_hint(goal: str, entry_points: list, task_desc: str) -> str:
    """注入命中场景的多角度清单（不含 payload 片段，payload 由 _planner_node 读取）。"""
    hits = _scenario_hits(goal, entry_points, task_desc)
    if not hits:
        return ""
    blocks = []
    for name, angles, _files in hits:
        blocks.append(
            f"◆ 场景【{name}】应测角度（不止当前方向的单一漏洞）:\n"
            + "\n".join(f"  · {a}" for a in angles)
        )
    return (
        "\n━━━ 场景方法论速查（识别到目标含以下场景，本轮任务必须铺开多角度，"
        "禁止只测当前方向的单一漏洞）━━━\n"
        + "\n".join(blocks) + "\n"
    )


_SCENARIO_STATUSES = frozenset({"observed", "testing", "tested", "blocked", "out_of_scope"})
_SCENARIO_RANK = {"observed": 0, "testing": 1, "tested": 2, "blocked": 2, "out_of_scope": 2}
_SCENARIO_STATUS_LABEL = {
    "observed": "已识别未测",
    "testing": "测试中",
    "tested": "已测完",
    "blocked": "卡住",
    "out_of_scope": "不适用",
}


def _render_scenarios_view(scenarios: List[Dict[str, Any]]) -> str:
    """把 LLM 维护的场景标签渲染成 Planner 每轮可见的收口清单。"""
    if not scenarios:
        return ""
    lines: List[str] = []
    open_n = 0
    for s in scenarios[:8]:
        if not isinstance(s, dict):
            continue
        name = str(s.get("name") or "")[:40]
        if not name:
            continue
        st = str(s.get("status") or "observed")
        label = _SCENARIO_STATUS_LABEL.get(st, st)
        if st not in _SCENARIO_TERMINAL:
            open_n += 1
        entries = [str(e)[:60] for e in (s.get("entries") or [])[:3] if str(e).strip()]
        angles = [str(a)[:70] for a in (s.get("angles") or [])[:4] if str(a).strip()]
        line = f"◆ 【{name}｜{label}】"
        if entries:
            line += " 入口: " + ", ".join(entries)
        if angles:
            line += "\n    应测动作: " + "；".join(angles)
        if s.get("source") == "fallback":
            line += "（规则兜底识别，请复核并补 angles）"
        lines.append(line)
    return (
        "\n━━━ 场景收口清单（你上一轮打出的标签，服务端已校验；未收口场景本轮 tasks 必须覆盖）━━━\n"
        + "\n".join(lines)
        + f"\n未收口 {open_n} 个：status 变成 tested/blocked/out_of_scope 才算收口。\n"
    )


def _scenario_entry_resolvable(entry: str, surface: Dict[str, Any],
                               threat_model: Any) -> str:
    """把一个场景入口解析为可追溯的路径/EP；解析不了返回空串（服务端降级依据）。"""
    e = str(entry or "").strip()
    if not e:
        return ""
    m = re.search(r"(?:EP|ep)[-_#\s]?(\d+)", e)
    if m and isinstance(threat_model, dict):
        eps = threat_model.get("entry_points") or []
        idx = int(m.group(1)) - 1
        if 0 <= idx < len(eps) and isinstance(eps[idx], dict):
            url = str(eps[idx].get("url") or "")
            if url:
                return url[:200]
    route = surface_facts.find_route(surface, e)
    if route:
        return str(route.get("url") or e)[:200]
    # LLM 常把入口写成 "EP8 后台（/index.php?m=admin&f=index）" 这种复合串：
    # 抽出其中的 URL/路径再试一次；只能命中 surface 里真实存在的路由，仍可追溯。
    for full in re.findall(r"https?://[^\s，,；;、()（）<>]+", e):
        route = surface_facts.find_route(surface, full)
        if route:
            return str(route.get("url") or full)[:200]
    for cand in re.findall(r"/[^\s，,；;、()（）<>]+", e):
        route = surface_facts.find_route(surface, cand)
        if route:
            return str(route.get("url") or cand)[:200]
        _base = cand.split("?", 1)[0]
        for r in (surface.get("routes") or []):
            if not isinstance(r, dict):
                continue
            url = str(r.get("url") or "")
            if url and url.split("?", 1)[0] == _base:
                return url[:200]
    return ""


def _merge_playbook_angles(name: str, angles: List[str]) -> List[str]:
    """同场景名的 playbook angles 只补不覆盖（规则只补事实，不定性）。"""
    out = [a for a in angles if a]
    low = str(name or "").strip().lower()
    if not low:
        return out[:8]
    for _rx, sname, _angles, _files in _load_scenarios():
        sname = str(sname or "")
        if not sname:
            continue
        if low not in sname.lower() and sname.lower() not in low:
            continue
        for a in (_angles or []):
            a = str(a)[:80]
            if a and a not in out:
                out.append(a)
        break
    return out[:8]


def _fallback_scenarios(planner: Any, goal: str = "") -> List[Dict[str, Any]]:
    """LLM 没给出可用场景时，用 regex 命中兜底（source=fallback，报告里会标注）。"""
    out: List[Dict[str, Any]] = []
    tm = planner.threat_model if isinstance(planner.threat_model, dict) else {}
    eps = tm.get("entry_points") or []
    hits = _scenario_hits(goal or "", eps, "")
    real_routes = [
        str(r.get("url") or "")
        for r in ((planner.surface or {}).get("routes") or [])
        if isinstance(r, dict) and r.get("existence") == "real"
    ][:3]
    for name, angles, _files in hits[:4]:
        out.append({
            "name": str(name)[:60],
            "status": "observed",
            "entries": [x[:120] for x in real_routes if x],
            "angles": [str(a)[:80] for a in (angles or [])[:6]],
            "evidence": [],
            "confidence": "low",
            "source": "fallback",
        })
    return out


def _apply_llm_scenarios(state: Any, raw: Any) -> Dict[str, int]:
    """校验并落库 LLM 场景标签（附录 C.3）。

    - entries 必须能追溯到 surface 路由或威胁模型 EP 编号，悬空条目丢弃并计数；
    - 同一场景旧状态只升不降（防止 LLM 把 tested 写回 observed）；
    - LLM 一条都产不出时才走 regex 兜底。
    """
    planner = state.planner
    surface = planner.surface if isinstance(planner.surface, dict) else {}
    tm = planner.threat_model
    stats = {"llm": 0, "fallback": 0, "downgraded": 0}

    applied: List[Dict[str, Any]] = []
    for item in (raw if isinstance(raw, list) else [])[:8]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()[:60]
        if not name:
            continue
        raw_entries = [str(x).strip() for x in (item.get("entries") or [])
                       if str(x).strip()][:8]
        entries: List[str] = []
        for e in raw_entries:
            r = _scenario_entry_resolvable(e, surface, tm)
            if r and r not in entries:
                entries.append(r)
        if raw_entries and not entries:
            stats["downgraded"] += 1
        st = str(item.get("status") or "observed").strip().lower()
        if st not in _SCENARIO_STATUSES:
            st = "observed"
        conf = str(item.get("confidence") or "low").strip().lower()
        if conf not in {"low", "medium", "high"}:
            conf = "low"
        applied.append({
            "name": name,
            "status": st,
            "entries": entries,
            "angles": _merge_playbook_angles(
                name, [str(a)[:80] for a in (item.get("angles") or []) if str(a).strip()]),
            "evidence": [str(x)[:120] for x in (item.get("evidence") or [])][:6],
            "confidence": conf,
            "source": "llm",
        })
        stats["llm"] += 1

    by_name = {
        str(s.get("name") or "").strip().lower(): s
        for s in (getattr(planner, "scenarios", None) or [])
        if isinstance(s, dict) and str(s.get("name") or "").strip()
    }
    merged: List[Dict[str, Any]] = []
    seen = set()
    for s in applied:
        key = s["name"].lower()
        seen.add(key)
        old = by_name.get(key)
        if isinstance(old, dict):
            if _SCENARIO_RANK.get(s["status"], 0) < _SCENARIO_RANK.get(
                    str(old.get("status") or ""), 0):
                s["status"] = str(old.get("status") or s["status"])
            _oe = [str(x) for x in (old.get("entries") or [])]
            s["entries"] = _oe + [x for x in s["entries"] if x not in _oe]
            _oa = [str(x) for x in (old.get("angles") or [])]
            s["angles"] = _oa + [x for x in s["angles"] if x not in _oa]
            if old.get("source") == "fallback" and s.get("source") != "llm":
                s["source"] = "llm"
        merged.append(s)
    for key, old in by_name.items():
        if key not in seen:
            merged.append(old)

    if not merged:
        merged = _fallback_scenarios(planner, str(getattr(state, "current_goal", "") or ""))
        stats["fallback"] = len(merged)
    planner.scenarios = merged[:8]
    planner.scenario_stats = stats
    return stats


# ── 卡点提问（ask_user）：LLM 出题，服务端去重/限额，回答经 steering 回注 ──
_QUESTION_MAX_PER_ROUND = 3
_QUESTION_MAX_TOTAL = 10
_QUESTION_MAX_TEXT = 300


def _question_key(q: Any) -> str:
    text = str(q.get("question") if isinstance(q, dict) else (q or ""))
    return re.sub(r"\s+", "", text)[:80].lower()


def _pending_questions(planner: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for q in (getattr(planner, "user_questions", None) or []):
        if isinstance(q, dict) and str(q.get("status") or "pending") == "pending":
            out.append(q)
    return out


def _render_questions_view(planner: Any) -> str:
    qs = [q for q in (getattr(planner, "user_questions", None) or []) if isinstance(q, dict)]
    ans = [a for a in (getattr(planner, "user_answers", None) or []) if isinstance(a, dict)]
    if not qs and not ans:
        return ""
    lines: List[str] = ["", "━━━ 卡点提问（等用户回答；已回答的问题不要再问）━━━"]
    for q in qs[-6:]:
        st = str(q.get("status") or "pending")
        head = "◇ 待回答" if st == "pending" else "✔ 已回答"
        line = f"{head} {q.get('id')}: {str(q.get('question'))[:160]}"
        if q.get("options"):
            line += "｜选项: " + " / ".join(str(o)[:30] for o in q["options"][:4])
        if q.get("needed_for"):
            line += f"｜卡点: {str(q['needed_for'])[:60]}"
        if q.get("reason"):
            line += f"｜原因: {str(q['reason'])[:120]}"
        if q.get("next_step"):
            line += f"｜下一步: {str(q['next_step'])[:120]}"
        lines.append(line)
    for a in ans[-3:]:
        lines.append(f"✔ {a.get('id')} 用户答: {str(a.get('answer'))[:160]}")
    lines.append("规则: 每个 ask_user 必须带 reason（引用证据说明为什么卡住）和 next_step（拿到回答后的具体动作）；"
                 "只有必须用户提供前提（白名单/OOB/授权破坏性测试/验证码）才提问；"
                 "账号/口令/Cookie 不问（服务端 cred_spray 自行爆破并自动建会话，命中后永远不问）；"
                 "能自己做的先做；提问同时把对应场景 status 置 blocked 并写入链的 blocked_at。")
    return "\n".join(lines) + "\n"


def _apply_llm_questions(state: Any, raw: Any) -> Dict[str, int]:
    """校验并落库 LLM 的 ask_user（每轮≤2、全程≤6、去重、短问题丢弃）。

    2026-11-29「命中后不问」：凭据已经由 cred_spray 拿到（或本轮正在跑确定性
    爆破）时，凭据类提问一律丢弃——服务端手里已有账号/会话，再问用户就是噪音。
    """
    planner = state.planner
    existing = [q for q in (getattr(planner, "user_questions", None) or [])
                if isinstance(q, dict)]
    pending_n = len(_pending_questions(planner))
    answers = [a for a in (getattr(planner, "user_answers", None) or [])
               if isinstance(a, dict)]
    answered_keys = {_question_key(a) for a in answers if a.get("answer")}
    seen = {_question_key(q) for q in existing}
    _hit = _cred_hit(planner)
    _queued = _cred_probe_queued(state)
    _defer_cred = bool(_hit) or _queued
    if _hit:
        # 命中后只丢"凭据类"提问；非凭据卡点（入口/参数/写文件）继续保留，
        # 否则一旦拿到弱口令就再也不问，链卡住时用户收不到任何求助（2026-12-09 26231）。
        _items = [i for i in (raw if isinstance(raw, list) else []) if isinstance(i, dict)]
        _keep, _drop = [], []
        for _it in _items:
            _txt = str(_it.get("question") or "") + " " + str(_it.get("kind") or "")
            (_drop if (str(_it.get("kind") or "") == "credential" or _is_credential_ask(_txt)) else _keep).append(_it)
        if _drop:
            _closed = _autoclose_credential_questions(state, _hit)
            logger.info("llm_credential_questions_dropped",
                        dropped=len(_drop), kept=len(_keep), closed=_closed,
                        round=int(getattr(state, "execution_round", 0) or 0) + 1)
        raw = _keep
        if not raw:
            return {"added": 0, "pending": len(_pending_questions(planner)),
                    "dup": 0, "capped": 0, "suppressed": len(_drop)}
    added = dup = capped = 0
    suppressed = len(_drop) if _hit else 0
    for item in (raw if isinstance(raw, list) else []):
        if added >= _QUESTION_MAX_PER_ROUND:
            capped += 1
            break
        if not isinstance(item, dict):
            continue
        text = str(item.get("question") or "").strip()
        if len(text) < 6:
            continue
        # 命中后不问 / 本轮正在爆破时先不问：凭据类问题直接丢弃并留日志，
        # 让服务端结果（命中或失败）决定下一步，而不是先问用户要账密。
        if _defer_cred and _is_credential_ask(
                text + " " + str(item.get("needed_for") or "")):
            suppressed += 1
            logger.info("credential_question_suppressed",
                        round=int(getattr(state, "execution_round", 0) or 0) + 1,
                        have_creds=bool(_hit), cred_probe_queued=_queued,
                        question=text[:80])
            continue
        key = _question_key({"question": text})
        if key in seen or key in answered_keys:
            dup += 1
            continue
        if pending_n + added >= _QUESTION_MAX_TOTAL:
            capped += 1
            break
        opts = [str(o)[:60] for o in (item.get("options") or []) if str(o).strip()][:4]
        # 模型偶尔只给问题不给理由/下一步：补齐而不是原样透出空字段，
        # 否则前端卡片与报告里的「原因/回答后」两行是空的，用户无从判断要不要答。
        _nf = str(item.get("needed_for") or "").strip()
        _rs = str(item.get("reason") or "").strip()
        _ns = str(item.get("next_step") or "").strip()
        # 卡点作用域（P0 隔离）：问题只挂住对应用例/场景，其它用例照常跑
        _case = str(item.get("case_id") or "").strip()[:32]
        _dirn = str(item.get("direction") or "").strip()[:80]
        _scn = str(item.get("scenario") or "").strip()[:40]
        if not _rs:
            _rs = (f"缺少「{_nf or '继续当前链所需的前提'}」，本轮服务端无法自行验证，"
                   "不补齐该链只能停在此处")
        if not _ns:
            _ns = f"拿到回答后按「{_nf or '该前提'}」重放卡点节点请求，把响应差异记入证据再推进下一节点"
        _qid_new = f"Q{len(existing) + 1}"
        existing.append({
            "id": _qid_new,
            "question": text[:_QUESTION_MAX_TEXT],
            "options": opts,
            "chain_id": str(item.get("chain_id") or "")[:40],
            "needed_for": str(item.get("needed_for") or "")[:120],
            "reason": _rs[:200],
            "next_step": _ns[:200],
            "case_id": _case,
            "scenario": _scn,
            "round": int(getattr(state, "execution_round", 0)) + 1,
            "status": "pending",
            "answer": "",
        })
        if _case or _dirn or _scn:
            try:
                _register_blocker(planner, _qid_new, case_id=_case, direction=_dirn,
                                  scenario=_scn, desc=_nf or text,
                                  round_no=int(getattr(state, "execution_round", 0)) + 1)
                _mark_case_blocked(planner, case_id=_case, direction=_dirn, scenario=_scn,
                                   qid=_qid_new, desc=_nf or text)
            except Exception as _eb:  # noqa: BLE001
                logger.warning("blocker_register_failed", error=str(_eb)[:120])
        seen.add(key)
        added += 1
    planner.user_questions = existing[:12]
    return {"added": added, "pending": pending_n + added, "dup": dup,
            "capped": capped, "suppressed": suppressed}


def _autoclose_credential_questions(state: Any,
                                    hit: Optional[Dict[str, Any]] = None) -> int:
    """凭据到手后，把还挂着的待回答问题确定性收口（命中后不问）。

    「命中后不问」的配套：命中之后问题前提已经消失，不能让它继续 pending 把
    整轮拖成 blocked_by_user（2026-11-29 实测：问题挂着、凭据已在手、运行却
    报"等用户回答"）。由 executor 命中当场调用，不再等下一轮 planner。

    收口答案按问题类型分开写：凭据类 → 直接用命中结果回答；其它（参数/白名单/
    OOB）→ 明说是「作废」（凭据命中让前提消失），不冒充用户给过答案。
    """
    planner = getattr(state, "planner", None)
    if planner is None:
        return 0
    _hit = hit if isinstance(hit, dict) and hit else _cred_hit(planner)
    if not _hit or not _hit.get("user"):
        return 0
    closed = 0
    _base = (f"弱口令工具已自动命中 {_hit.get('user')}/{_hit.get('pass')}"
             f"（session={_hit.get('session') or 'auth'}，URL={_hit.get('url') or ''}）")
    for q in (getattr(planner, "user_questions", None) or []):
        if not isinstance(q, dict):
            continue
        if str(q.get("status") or "") != "pending":
            continue
        _is_cred = (str(q.get("kind") or "") == "credential"
                    or _is_credential_ask(str(q.get("question") or "")))
        if not _is_cred:
            continue  # 非凭据类卡点仍然有效，凭据命中不能把它作废
        if _is_cred:
            _answer = f"{_base}——服务端已自行解决这条卡点的前提，无需你回答"
        else:
            _answer = (f"该问题作废——{_base}，前提已消失，你不必再回答；"
                       "按已有凭据与会话自行推进")
        try:
            _resolve_blockers(state, f"【用户已回答 {q.get('id')}】回答：{_answer}。请据此推进")
        except Exception as _er:  # noqa: BLE001
            logger.warning("credential_question_autoclose_failed", error=str(_er)[:120])
            continue
        logger.info("credential_question_autoclosed",
                    qid=q.get("id"), credential_ask=bool(_is_cred))
        closed += 1
    return closed


# ── 卡点提问的具体化模板（P0）──────────────────────────────────────────
# 2026-11-29 复盘：兜底问题全是「需要你提供这一前提（凭据/白名单/授权），是否可以提供？」，
# 用户不知道要交什么、给什么格式、答完能推进到哪，只能选「可以，随后提供」。
# 现在按卡点类型给具体问法 + 可执行选项 + 明确的 reason/next_step。
# 顺序即优先级：先判"缺什么参数/字段"（最具体），再判"缺凭据/会话"，
# 最后才是"授权范围"——否则「后台会话」这类卡点会被"范围"关键词抢走，
# 生成一段问授权的模板（2026-12-04 实测：Q2 问的其实是后台会话）。
_QUESTION_KINDS = (
    ("param", ("参数", "字段", "表单", "payload", "构造")),
    ("credential", ("凭据", "口令", "账号", "账密", "admin", "密码", "登录", "后台",
                    "cookie", "session", "会话", "认证")),
    ("scope", ("授权", "白名单", "scope")),
)


def _question_kind(text: str) -> str:
    low = str(text or "").lower()
    for kind, keys in _QUESTION_KINDS:
        if any(k in low for k in keys):
            return kind
    return "generic"


# 「命中后不问」的判定信号（2026-11-29 用户要求）：只有问题本身在要账号/口令/
# Cookie/已登录会话时才算凭据类。不能用 _question_kind 的宽匹配——「后台模板编辑
# 接口缺参数名」里带"后台"会被误判成凭据类，命中凭据后连参数问题一起吞掉。
_CREDENTIAL_ASK_HINTS = (
    "账号", "口令", "密码", "凭据", "账密", "弱口令", "cookie", "session",
    "登录", "会话", "认证", "credential", "password", "admin/",
)


def _is_credential_ask(text: str) -> bool:
    low = str(text or "").lower()
    return any(k in low for k in _CREDENTIAL_ASK_HINTS)


def _cred_hit(planner: Any) -> Dict[str, Any]:
    """最近一次弱口令命中（planner.credentials 的最后一条）；没有则空 dict。"""
    creds = [c for c in (getattr(planner, "credentials", None) or []) if isinstance(c, dict)]
    return creds[-1] if creds else {}


def _cred_probe_queued(state: Any) -> bool:
    """本轮是否已排入确定性弱口令任务（cred_spray）。

    模型常在同一轮里 cred_spray 还没跑的时候先问用户"给个账号"：这一轮服务端
    自己就会跑最多 900 组，问题纯属噪音。等这一轮结果出来再说（命中则永不问）。
    """
    for t in (getattr(state, "current_tasks", None) or []):
        if isinstance(t, dict) and str(t.get("tool") or "") == "cred_spray":
            return True
    return False


def _goal_url_of(state: Any) -> str:
    try:
        m = re.search(r"https?://[^\s\u4e00-\u9fff]+", str(getattr(state, "current_goal", "") or ""))
        return m.group(0).rstrip("，。；;）)") if m else ""
    except Exception:  # noqa: BLE001
        return ""




# 这些动作服务端自己能做（读源码/测绘/重放/构造 payload），不该向用户要前提。
_SELF_SERVICE_HINTS = (
    "确认版本", "路由语法", "测绘", "枚举", "探测", "解压", "下载", "审计",
    "查看源码", "读取源码", "源码获取", "读源码", "尝试 rc e", "尝试rce",
    "尝试 rce", "invokefunction", "多语言", "触发 debug", "构造", "重放",
    "登录尝试", "验证会话", "读取文件", "查看配置", "查版本",
)


_SELF_SERVICE_PATTERNS = (
    r"版本(识别|确认|检测|判定|获取)?",
    r"语法族",
    r"参数形态",
    r"接口.{0,8}参数",
    r"payload",
    r"rce",
    r"webshell",
    r"命令(执行|注入)",
    r"读\s*[A-Za-z0-9_./\\-]+\.(php|py|js|java|conf|env)\b",
    r"源码|代码审计|静态审计|审计\s*\S*\.php",
    r"定位\s*(flag|配置|入口|参数)",
    r"测绘|指纹识别|路由(枚举|爆破|遍历)",
)


def _blocker_self_serviceable(txt: str) -> bool:
    """卡点是否属于“服务端自己就能推进”的动作（源码/测绘/构造/重放/版本识别）。"""
    low = str(txt or "").lower()
    if not low:
        return False
    if any(k in low for k in _SELF_SERVICE_HINTS):
        return True
    for pat in _SELF_SERVICE_PATTERNS:
        try:
            if re.search(pat, low):
                return True
        except re.error:
            continue
    return False

def _fallback_blocker_facts(planner: Any) -> list:
    """把 facts 里的 URL 抽出来（源码包/接口是否已由服务端自己拿到）。"""
    urls = []
    for f in (getattr(planner, "facts", None) or []):
        v = getattr(f, "value", None)
        if v is None and isinstance(f, dict):
            v = f.get("value")
        if not isinstance(v, dict):
            continue
        u = str(v.get("url") or "").strip()
        if u:
            urls.append(u)
    return urls


def _fact_satisfies_blocker(planner: Any, ch: dict) -> bool:
    """卡点是否已被事实满足：按卡点本身判断，不看 next 里顺带提到的词。

    - 源码获取/下载/解压：有 zip 事实即满足；
    - 源码审计/分析/读源码/方法体：必须已有审计结果（sinks/actions/gadgets），
      仅有 zip 不算（2026-12-09 实测：zip 已下载仍被跳过，链停在"源码审计"）。
    """
    _blocked = str(ch.get("blocked_at") or "").lower()
    urls = _fallback_blocker_facts(planner)
    _has_zip = any(".zip" in u.lower() for u in urls)
    if not _has_zip:
        for h in (getattr(planner, "planning_history", None) or []):
            blob = str(h).lower()
            if re.search(r"\.(zip|tar\.gz|tgz|rar|7z)\b", blob) or "源码已下载" in blob:
                _has_zip = True
                break
    if any(k in _blocked for k in ("审计", "代码审计", "分析源码", "读源码", "方法体", "sink", "gadget")):
        _sa = getattr(planner, "source_audit", None) or {}
        return bool(_sa.get("sinks") or _sa.get("actions") or _sa.get("gadgets"))
    if any(k in _blocked for k in ("源码", "源码包", ".zip", "解压", "下载", "源码获取")):
        return _has_zip
    if any(k in _blocked for k in ("账号", "口令", "cookie", "登录", "登 录", "会话", "后台")):
        return bool(getattr(planner, "credentials", None))
    return False


def _fallback_question_plan(kind: str, blocked_at: str, nxt: str,
                            target: str, goal_txt: str) -> Dict[str, Any]:
    """按卡点类型返回 (question, options, reason, next_step)。

    每种类型都必须回答三件事：要什么（具体到字段）、怎么给（格式示例）、
    给了以后我做什么（next_step 要能直接执行）。
    """
    _tgt = target or "当前目标"
    if kind == "scope":
        return {
            "question": (f"目标 {_tgt} 的请求被目标范围策略挡住了（{blocked_at[:60]}）。"
                         "它是本次授权目标吗？回复「继续」我就按它继续；"
                         "如果不是，回复「换目标 + 正确地址」。"),
            "options": ["继续，这是授权目标", "换目标（我发地址）", "跳过这条链"],
            "reason": ("被范围策略拦住时请求根本不会发出去，服务端不会自己解除，"
                       "不确认目标这条链一步也走不了；确认后其它用例照常跑"),
            "next_step": ("收到「继续」后直接重放被拦请求（先取一次首页确认可达），"
                          "把状态码/长度写进证据，再按链路下一步推进"),
        }
    if kind == "credential":
        return {
            "question": (f"{_tgt} 的后台还差一个能登录的账号。给我任一种即可："
                         "①账号/口令（如 admin/12345）；②已有会话 Cookie（NAME=value）；"
                         "③回复「用字典继续」，我用内置大字典再跑一轮（最多 900 组，遇锁定/验证码停）。"),
            "options": ["我提供账号/口令", "我提供会话 Cookie", "用字典继续", "跳过这条链"],
            "reason": ("后台功能都要先登录；没有账号或会话就只能停在这个节点，"
                       "只挂住依赖它的用例，不需要登录的用例仍会继续跑"),
            "next_step": ("拿到账号/口令或 Cookie 后用它建立会话，重放卡点节点请求"
                          f"（{(nxt or '后台入口')[:60]}），把响应差异记为证据再推进下一节点"),
        }
    if kind == "param":
        return {
            "question": (f"接口「{blocked_at[:60]}」缺正确的参数名/格式。给我任一种即可："
                         "①完整请求（方法+URL+参数名，如 /admin.php?m=ui&f=editTemplate&file=header）；"
                         "②该页面的表单 HTML 或截图；③回复「跳过」。"),
            "options": ["我给完整请求", "我给表单/页面 HTML", "跳过这条链"],
            "reason": ("不知道接口要哪些参数名就只能盲试，盲试会撞限流/风控，"
                       "也拿不到可引用的证据；参数名属于服务端无法推断的用户侧信息"),
            "next_step": ("按你给的参数名重放一次"
                          f"（{(nxt or blocked_at or '该接口')[:60]}），确认响应差异、"
                          "写入证据后再推进下一个节点"),
        }
    return {
        "question": (f"链路「{goal_txt}」卡在「{blocked_at[:80]}」"
                     + (f"，下一步要「{nxt[:60]}」" if nxt else "")
                     + "。请给出这一前提的具体值（URL / 参数 / Cookie / 账号任一种），"
                       "或回复「跳过这条链」。"),
        "options": ["我提供具体值", "跳过这条链"],
        "reason": (f"链路「{goal_txt}」的节点「{blocked_at[:60]}」缺的是用户侧信息，"
                   "服务端无法自己获取，不补齐这条链只能停在这里"),
        "next_step": (f"用你给的值重放卡点节点请求，按「{(nxt or '推进下一节点')[:60]}」继续，"
                      "把响应差异记入证据"),
    }


def _fallback_questions(state: Any, max_new: int = 1) -> int:
    """LLM 未提问、但链已标注 blocked_at 时，服务端按链兜底生成卡点问题。

    规则只补"事实缺口"：blocked_at 是服务端校验过的链卡点，直接问用户缺什么；
    已有待回答问题时不重复生成（避免一问再问）。
    """
    planner = state.planner
    # P0 卡点隔离：兜底提问不再"一有 pending 就整轮退出"，只按链去重（asked_chains），
    # 否则 B 链的卡点会挡住 A 链的兜底提问，最终一条新问题都问不出来。
    chains = [c for c in (getattr(planner, "chains", None) or []) if isinstance(c, dict)]
    existing = [q for q in (getattr(planner, "user_questions", None) or []) if isinstance(q, dict)]
    asked_chains = {str(q.get("chain_id") or "") for q in existing
                    if str(q.get("status") or "pending") == "pending"}
    _round_no = int(getattr(state, "execution_round", 0) or 0)
    _creds = [c for c in (getattr(planner, "credentials", None) or []) if isinstance(c, dict)]
    # 2026-11-29 实测：首轮 planner 先跑兜底提问、同一轮的 cred_spray 才执行，
    # 于是"还差一个账号"的问题在凭据已经试出来之后才弹给用户（噪音卡点）。
    # 现在按三条硬事实判定：已有凭据（命中后不问）、本轮已排入 cred_spray、
    # 仍在前两轮（确定性注入负责的阶段）——都不问凭据，交给服务端结果说话。
    _probe_queued = _cred_probe_queued(state)
    _skip_credential = bool(_creds) or _probe_queued or _round_no <= 1
    if _creds:
        # 凭据到手后只收口"凭据类"问题；非凭据卡点（入口/参数/模板写文件）继续问，
        # 否则有凭据就再也不提问，卡在链上时用户收不到任何求助（2026-12-09 26231 实测：
        # blocked_at=模板写 webshell，却因 creds 存在一条问题都没发出去）。
        _closed = _autoclose_credential_questions(state, _creds[-1])
        logger.info("credential_questions_autoclosed", closed=_closed, round=_round_no)
    # 弱口令撞时间预算且没命中：服务端改成"问用户要凭据"，而不是下一轮再自动烧一遍。
    # 2026-12-03 线上靶场实测：1987 组字典被 220s 预算截到 450 组，两轮共 518 秒白跑。
    if getattr(planner, "cred_budget_hit", False) and not getattr(planner, "cred_budget_asked", False):
        _tgt = _goal_url_of(state) or "目标"
        planner.cred_budget_asked = True
        _bq = (f"{_tgt} 的后台弱口令已按时间预算跑完（未命中、未锁定）："
               "继续自动跑同一份字典大概率还是同样的结果。"
               "请给一个能登录的账号/口令，或回复「用 medium 档继续」/「跳过这条链」。")
        existing.append({
            "id": f"Q{len(existing) + 1}",
            "question": _bq[:_QUESTION_MAX_TEXT],
            "options": ["我提供账号/口令", "用 medium 档继续", "跳过这条链"],
            "reason": ("上一轮 cred_spray 因时间预算被截断，只覆盖了字典的一部分；"
                       "继续自动跑会重复同样的时间开销"),
            "next_step": ("拿到账号口令后：http_request 登录 → 同 session 回访后台页 200 → "
                          "继续链上下一节点；选继续则改用 medium 档定向跑"),
            "kind": "credential",
            "source": "budget",
            "chain_id": "",
            "needed_for": "弱口令命中后的后台会话",
            "round": _round_no,
            "status": "pending",
            "answer": "",
        })
        try:
            planner.asked_texts = (list(getattr(planner, "asked_texts", None) or []) + [_bq])[-30:]
        except Exception:  # noqa: BLE001
            pass
        # 必须写回 planner，否则问题只在局部 existing 里、前端永远收不到（2026-12-03 离线探针实测）
        planner.user_questions = existing[:12]
        logger.info("cred_budget_question_created", round=_round_no, target=_tgt[:60])
        return 1
    added = 0
    for ch in chains:
        if added >= max_new or len(_pending_questions(planner)) >= _QUESTION_MAX_TOTAL:
            break
        cid = str(ch.get("id") or "")
        blocked_at = str(ch.get("blocked_at") or "").strip()
        if not blocked_at or cid in asked_chains:
            continue
        goal_txt = str(ch.get("name") or cid or "该链")[:48]
        nxt = str(ch.get("next") or "").strip()
        _kind = _question_kind(blocked_at + " " + nxt)
        if _fact_satisfies_blocker(planner, ch):
            _sk = dict(getattr(planner, "fact_skip_counts", None) or {})
            _sk[blocked_at] = int(_sk.get(blocked_at, 0)) + 1
            planner.fact_skip_counts = _sk
            if _sk[blocked_at] < 2:
                logger.info("fallback_question_skipped_by_facts", round=_round_no,
                            chain=cid[:24], blocked_at=blocked_at[:60],
                            times=_sk[blocked_at])
                continue
            logger.info("fallback_question_forced_after_skips", round=_round_no,
                        chain=cid[:24], blocked_at=blocked_at[:60],
                        times=_sk[blocked_at])
        # 自服务卡点（源码/测绘/构造/重放等）无论被判成哪类，都不该问用户：
        # 版本识别、路由族判定、模板写文件这些服务端自己就能做（2026-12-11 实测：
        # "ThinkPHP 版本识别"被当 param 问题问了用户，首轮就弹卡点）。
        _blk_txt = blocked_at + " " + nxt
        _ask_user_info = any(k in _blk_txt for k in ("参数名", "参数格式", "表单", "字段名", "字段"))
        if (_kind in ("generic", "param") and not _ask_user_info
                and _blocker_self_serviceable(_blk_txt)):
            logger.info("fallback_question_skipped_self_service", round=_round_no,
                        chain=cid[:24], blocked_at=blocked_at[:60], kind=_kind)
            continue
        if _kind == "credential" and _skip_credential:
            logger.info("credential_question_skipped", round=_round_no,
                        have_creds=bool(_creds), blocked_at=blocked_at[:60])
            continue
        _plan = _fallback_question_plan(_kind, blocked_at, nxt, _goal_url_of(state), goal_txt)
        question = _plan["question"]
        # 换 run/换轮之后 Planner 是全新的，同一件事会被再问一遍（2026-12-02 实测：
        # blocked_at 从"前台 SQL 注入点"改成"获取数据库配置"，问句几乎一样）。
        # 这里用语义相似度挡住重复追问，并且把"问过什么"记回 planner 供后续轮次使用。
        try:
            from . import answer_facts as _af

            _asked_now = list(getattr(planner, "asked_texts", None) or []) + \
                [str(q.get("question") or "") for q in existing]
            if _af.is_repeat(question, _asked_now):
                logger.info("fallback_question_deduped", round=_round_no,
                            kind=_kind, blocked_at=blocked_at[:60])
                continue
        except Exception:  # noqa: BLE001
            pass
        # reason/next_step 不能空着：兜底问题同样要说明"为什么非问不可"和"答完怎么继续"，
        # 否则前端问题卡片只剩一个问号，报告里的卡点段落也缺理由（2026-11-26 实测
        # 兜底 Q1 的 reason/next_step 都是空串，用户不知道该提供什么、答完有什么收益）。
        _fb_reason = _plan["reason"]
        _fb_next = _plan["next_step"]
        _fcid, _fdir = _match_case_for_block(planner, blocked_at)
        existing.append({
            "id": f"Q{len(existing) + 1}",
            "question": question[:_QUESTION_MAX_TEXT],
            "options": list(_plan["options"]),
            "kind": _kind,
            "chain_id": cid,
            "needed_for": blocked_at[:120],
            "reason": _fb_reason[:200],
            "next_step": _fb_next[:200],
            "case_id": _fcid,
            "round": int(getattr(state, "execution_round", 0)) + 1,
            "status": "pending",
            "answer": "",
            "source": "fallback",
        })
        # 兜底问题同样要登记卡点、只挂住对应用例（否则模型看到 pending 就整轮流停）
        try:
            _register_blocker(planner, existing[-1]["id"], case_id=_fcid,
                              direction=_fdir or goal_txt, desc=blocked_at,
                              round_no=int(getattr(state, "execution_round", 0)) + 1)
            _mark_case_blocked(planner, case_id=_fcid, direction=_fdir,
                               qid=existing[-1]["id"], desc=blocked_at)
        except Exception as _eb:  # noqa: BLE001
            logger.warning("fallback_blocker_register_failed", error=str(_eb)[:120])
        asked_chains.add(cid)
        added += 1
    planner.user_questions = existing[:12]
    # 记下"问过的文本"，供下一轮（含新 run）去重；只保留最近 30 条，避免无限增长。
    try:
        _seen = [str(q.get("question") or "") for q in existing if str(q.get("question") or "")]
        _keep = list(getattr(planner, "asked_texts", None) or [])
        for _t in _seen:
            if _t not in _keep:
                _keep.append(_t[:400])
        planner.asked_texts = _keep[-30:]
    except Exception:  # noqa: BLE001
        pass
    return added


# ── 卡点隔离（P0）：一个卡点只挂住对应用例，回答回来只解锁这一条 ──────────
# 旧行为：任何 ask_user 都把整轮判成 blocked_by_user / 或让模型把整个场景标 blocked，
# 其它能跑的用例被一起拖停。现在卡点登记（question_blockers）绑定 case/direction，
# blocked 状态只落在对应用例上；steering 里的「【用户已回答 Qn】」由 _resolve_blockers
# 服务端解锁，不依赖模型自觉。

def _pending_blockers(planner: Any) -> List[Dict[str, Any]]:
    return [b for b in (getattr(planner, "question_blockers", None) or [])
            if isinstance(b, dict) and str(b.get("status") or "open") == "open"]


def _iter_plan_cases(plan: Any):
    if not isinstance(plan, dict):
        return
    for d in (plan.get("directions") or []):
        if not isinstance(d, dict):
            continue
        for c in (d.get("cases") or []):
            if isinstance(c, dict):
                yield d, c


def _case_id_of(c: Dict[str, Any], i: int = 0) -> str:
    cid = str(c.get("id") or "").strip()
    if cid:
        return cid
    return f"C{i}"


def _match_case_for_block(planner: Any, text: str) -> Tuple[str, str]:
    """把卡点文本对到具体用例：命中就用例级隔离，没命中返回 ("","") 表示整链。

    对齐方式是"文本片段出现在用例描述/方向名里"，取最长命中（≥4 字符）——卡点文本
    通常直接抄了链节点的描述，最长公共片段能稳定落到那条用例上。
    """
    t = str(text or "").strip()
    if not t:
        return "", ""
    plan = getattr(planner, "test_plan", None)
    plan = plan if isinstance(plan, dict) else None
    if not plan:
        return "", ""
    best: Tuple[str, str] = ("", "")
    longest = 0
    for i, (d, c) in enumerate(_iter_plan_cases(plan) or []):
        if str(c.get("status") or "") in ("done", "found", "failed"):
            continue
        blob = " ".join(str(x or "") for x in (
            c.get("desc"), c.get("name"), c.get("direction"), d.get("name")))
        if not blob:
            continue
        hit = 0
        for L in (12, 8, 6, 4):
            for s in range(0, max(1, len(t) - L + 1)):
                frag = t[s:s + L]
                if len(frag) == L and frag in blob:
                    hit = L
                    break
            if hit:
                break
        if hit > longest:
            longest = hit
            best = (_case_id_of(c, i), str(d.get("name") or c.get("direction") or ""))
        if longest >= 12:
            break
    return best


def _mark_case_blocked(planner: Any, *, case_id: str = "", direction: str = "",
                       scenario: str = "", qid: str = "", desc: str = "") -> bool:
    """把对应用例/场景标 blocked（只标这一条，不动其它用例）。"""
    marked = False
    plan = getattr(planner, "test_plan", None)
    plan = plan if isinstance(plan, dict) else None
    if plan:
        for i, (d, c) in enumerate(_iter_plan_cases(plan) or []):
            cid = _case_id_of(c, i)
            dname = str(d.get("name") or d.get("direction") or "")
            st = str(c.get("status") or "pending")
            hit_case = bool(case_id) and cid == case_id
            hit_dir = (not case_id) and bool(direction) and direction in (dname, str(c.get("direction") or ""))
            if (hit_case or hit_dir) and st not in ("done", "found", "failed", "blocked"):
                c["status"] = "blocked"
                c["blocked_by"] = qid or "user"
                marked = True
                break
            if hit_case and st == "blocked":
                marked = True
                break
    if scenario:
        for s in (getattr(planner, "scenarios", None) or []):
            if isinstance(s, dict) and str(s.get("name") or "") == scenario:
                if str(s.get("status") or "") != "blocked":
                    s["status"] = "blocked"
                    s["blocked_by"] = qid or "user"
                    marked = True
                break
    return marked


def _unblock_case(planner: Any, case_id: str = "", scenario: str = "") -> bool:
    done = False
    plan = getattr(planner, "test_plan", None)
    plan = plan if isinstance(plan, dict) else None
    if plan and case_id:
        for i, (_d, c) in enumerate(_iter_plan_cases(plan) or []):
            if _case_id_of(c, i) == case_id and str(c.get("status") or "") == "blocked":
                c["status"] = "pending"
                c.pop("blocked_by", None)
                done = True
                break
    if scenario:
        # 同场景还有别的 open 卡点时不解除场景阻塞
        still = any(str(b.get("scenario") or "") == scenario for b in _pending_blockers(planner)
                    if str(b.get("question_id") or "") != "")
        if not still:
            for s in (getattr(planner, "scenarios", None) or []):
                if isinstance(s, dict) and str(s.get("name") or "") == scenario \
                        and str(s.get("status") or "") == "blocked":
                    s["status"] = "testing"
                    s.pop("blocked_by", None)
                    done = True
                    break
    return done


def _register_blocker(planner: Any, qid: str, *, case_id: str = "", direction: str = "",
                      scenario: str = "", desc: str = "", round_no: int = 0,
                      chain_id: str = "", node: str = "") -> Dict[str, Any]:
    blockers = [b for b in (getattr(planner, "question_blockers", None) or []) if isinstance(b, dict)]
    for b in blockers:
        if qid and str(b.get("question_id") or "") == qid:
            return b
    for b in blockers:
        if not qid and case_id and str(b.get("case_id") or "") == case_id \
                and str(b.get("status") or "open") == "open":
            return b
    b = {
        "id": f"B{len(blockers) + 1}",
        "question_id": qid,
        "chain_id": chain_id[:40],
        "node": node[:80],
        "case_id": case_id,
        "direction": direction[:80],
        "scenario": scenario[:40],
        "desc": desc[:160],
        "round": int(round_no or 0),
        "status": "open",
        "resolved_round": 0,
        "answer": "",
    }
    blockers.append(b)
    planner.question_blockers = blockers[-16:]
    return b


def _get_sub(state, sub_name: str):
    """安全地取 state 的子对象（兼容 dict 与 Pydantic 对象）。"""
    if isinstance(state, dict):
        val = state.get(sub_name, {})
        if isinstance(val, dict):
            return val
        return val  # Pydantic object
    return getattr(state, sub_name, None)


def _resolve_blockers(state: Any, text: str) -> int:
    """从 steering 文本里识别「【用户已回答 Qn】」，解锁该卡点绑定的用例。"""
    raw = str(text or "")
    m = re.search(r"【用户已回答\s*(Q\d+)】", raw)
    if not m:
        return 0
    qid = m.group(1)
    am = re.search(r"回答[：:]\s*(.+?)(?:。\s*请据此推进|\n|$)", raw, re.S)
    answer = (am.group(1).strip() if am else "")[:400]
    planner = state.planner
    qtext = ""
    for q in (getattr(planner, "user_questions", None) or []):
        if isinstance(q, dict) and str(q.get("id")) == qid:
            qtext = str(q.get("question") or "")
            if str(q.get("status") or "pending") == "pending":
                q["status"] = "answered"
                q["answer"] = answer[:300]
    resolved = 0
    for b in (getattr(planner, "question_blockers", None) or []):
        if not isinstance(b, dict):
            continue
        if str(b.get("question_id") or "") == qid and str(b.get("status") or "open") == "open":
            b["status"] = "resolved"
            b["resolved_round"] = int(getattr(state, "execution_round", 0)) + 1
            b["answer"] = answer[:200]
            _unblock_case(planner, str(b.get("case_id") or ""), str(b.get("scenario") or ""))
            resolved += 1
    ans = [a for a in (getattr(planner, "user_answers", None) or []) if isinstance(a, dict)]
    ans.append({
        "id": qid,
        "question": qtext[:200],
        "answer": answer[:300],
        "round": int(getattr(state, "execution_round", 0)) + 1,
        "source": "steering",
    })
    planner.user_answers = ans[-20:]
    if resolved:
        logger.info("blockers_resolved", qid=qid, count=resolved,
                    open=len(_pending_blockers(planner)))
    return resolved


def _render_blockers_view(planner: Any) -> str:
    """把"还在等用户回答的卡点"渲染成提示词，提醒模型别重试、别整轮停。"""
    open_bs = _pending_blockers(planner)
    if not open_bs:
        return ""
    lines = ["", "━━━ 卡点隔离（只挂住对应用例，其它用例继续跑）━━━"]
    for b in open_bs[-8:]:
        lines.append(
            f"· {b.get('id')} ← {b.get('question_id') or '?'} 卡点：{str(b.get('desc') or '')[:100]}"
            f"｜挂起用例：{b.get('case_id') or '（整链）'}"
            f"{'｜场景：' + str(b.get('scenario'))[:30] if b.get('scenario') else ''}"
        )
    lines.append("规则: 挂起用例在用户回答前不要再排任务；其它 pending 用例照常推进；"
                 "回答回来（steering 的「【用户已回答 Qn】」）后服务端会自动解锁对应用例。")
    return "\n".join(lines) + "\n"


def _normalize_state(state: Any) -> "DeepAgentState":
    """确保 state 的子对象是 Pydantic 模型而非 dict（LangGraph checkpoint 反序列化后可能丢失类型）。"""
    # 如果已经是 Pydantic 对象且子类型正确，直接返回
    if not isinstance(state, dict):
        if (isinstance(state.planner, PlannerContext) and
                isinstance(state.reflector, ReflectorContext) and
                isinstance(state.executor, ExecutorContext)):
            return state
        # 部分子类型被序列化为 dict → 恢复
        if isinstance(state, DeepAgentState):
            if isinstance(state.planner, dict):
                state.planner = PlannerContext(**state.planner)
            if isinstance(state.reflector, dict):
                state.reflector = ReflectorContext(**state.reflector)
            if isinstance(state.executor, dict):
                state.executor = ExecutorContext(**state.executor)
            return state
        return state

    # state 是 dict → 恢复为 Pydantic 对象
    planner_data = state.get("planner", {})
    reflector_data = state.get("reflector", {})
    executor_data = state.get("executor", {})

    if isinstance(planner_data, dict):
        state["planner"] = PlannerContext(**planner_data)
    if isinstance(reflector_data, dict):
        state["reflector"] = ReflectorContext(**reflector_data)
    if isinstance(executor_data, dict):
        state["executor"] = ExecutorContext(**executor_data)

    return DeepAgentState(**state)


# ── 「引用即验证」：把反思里写下的字面量变成下一轮必须重放的任务 ──────────
# 实网靶场实例（2026-11-22）：反思里写下了后台登录页的表单预填值
# value="gxngxngxn"，但下一轮只试了 gx / 123456 / yzmcms 这些自造变体，
# 从没把页面上那串真实字面值提交回去 —— 于是"验证码可绕过"这条真实发现
# 被判成 no_finding。字面量当轮不用，下一轮就再没有机会用到。
_LITERAL_VALUE_RE = re.compile(r"""value\s*=\s*(['"])([^'"]{4,64})\1""", re.IGNORECASE)
_LITERAL_TOKEN_RE = re.compile(
    r"""\b(?:token|csrf|xsrf|nonce|captcha|verify_?code|code)\b\s*[=:]\s*(['"]?)([A-Za-z0-9_\-\.]{4,64})\1""",
    re.IGNORECASE,
)
_LITERAL_STOPWORDS = {
    "text", "hidden", "submit", "button", "password", "username", "email",
    "true", "false", "null", "none", "value", "input", "form", "post", "get",
    "login", "admin", "captcha", "verify", "search", "class", "name", "type",
}

# 纯字母的字面量（如验证码 gxngxngxn）没有数字，只能用长度+黑名单兜住：
# ≥6 位且不是常见单词才收，短纯字母一律当属性值丢弃
_PURE_ALPHA_MIN = 6


def _extract_literal_tokens(text: str) -> List[Tuple[str, str]]:
    """从反思/证据文本里抽出「可直接重放」的字面量。\n\n    返回 [(kind, token)]，kind ∈ {"form_value", "token"}。只收看起来像真实\n    数据的值：长度 ≥4、不是常见属性值；纯字母的值额外要求 ≥6 位\n    （真实验证码如 gxngxngxn 没有数字，不能按"必须含数字"过滤掉）。\n    """
    if not text:
        return []
    out: List[Tuple[str, str]] = []
    seen: set = set()
    for kind, regex in (("form_value", _LITERAL_VALUE_RE), ("token", _LITERAL_TOKEN_RE)):
        for match in regex.finditer(text):
            token = (match.group(2) or "").strip()
            if len(token) < 4 or token.lower() in _LITERAL_STOPWORDS:
                continue
            if re.fullmatch(r"[A-Za-z]+", token) and len(token) < _PURE_ALPHA_MIN:
                continue
            if token in seen:
                continue
            seen.add(token)
            out.append((kind, token))
    return out[:3]


def _merge_pending_verifications(
    pending: List[Dict[str, Any]],
    tokens: List[Tuple[str, str]],
    round_no: int,
    focus: str,
    cap: int = 8,
) -> List[Dict[str, Any]]:
    """把新抽出的字面量并入待验证清单（按 token 去重，保留最近 cap 条）。"""
    existing = {str(p.get("token") or "") for p in pending}
    merged = list(pending)
    for kind, token in tokens:
        if not token or token in existing:
            continue
        merged.append({
            "token": token,
            "kind": kind,
            "round": round_no,
            "focus": focus or "",
            "tries": 0,
        })
        existing.add(token)
    return merged[-cap:]


def _consume_pending_verifications(
    pending: List[Dict[str, Any]],
    executed_text: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """本轮执行里出现过该字面量 → 视为已重放，移出清单；否则 tries+1。"""
    remaining: List[Dict[str, Any]] = []
    done: List[Dict[str, Any]] = []
    for p in pending:
        token = str(p.get("token") or "")
        if token and token in executed_text:
            done.append(p)
            continue
        q = dict(p)
        q["tries"] = int(q.get("tries") or 0) + 1
        remaining.append(q)
    return remaining, done


def _pending_verification_hint(pending: List[Dict[str, Any]]) -> str:
    """Planner 提示词里的最高优先级段落：必须把字面值放回去重放一次。"""
    if not pending:
        return ""
    lines = []
    for p in pending[-4:]:
        lines.append(
            f"- `{p.get('token')}`（{p.get('kind') or 'literal'}；"
            f"第 {p.get('round')} 轮从 {p.get('focus') or '当前方向'} 的响应里读到，"
            f"已错过 {p.get('tries', 0)} 轮）"
        )
    return (
        "\n━━━ 【必须闭环的验证（最高优先级）】━━━\n"
        "下列字面值不是猜的，是从上一轮目标响应/源码里**原样读到的**。"
        "本轮必须至少生成一个任务，把它**原样**放回原来的位置"
        "（表单字段/参数/请求头）重放一次：\n"
        + "\n".join(lines)
        + "\n只测自己改写的变体（把 code 换成 0000/123456、把 token 换成 x）不算验证；"
        "这些字面值没用掉就换方向，该发现只能停在 suspected。\n"
    )


def _evidence_gap_hint(gaps: List[Dict[str, Any]]) -> str:
    """把证伪者指出的"证据缺口"变成必须补证的任务清单（最高优先级之一）。"""
    items = [g for g in (gaps or []) if str(g.get("note") or "").strip()]
    if not items:
        return ""
    lines = []
    for i, g in enumerate(items[:4], 1):
        lines.append(
            f"{i}. 缺口（{g.get('focus') or '当前方向'}）："
            f"{str(g.get('note') or '').strip()[:120]}"
        )
    return (
        "\n━━━ 【必须补证的证据缺口（证伪者判定：缺这些无法定论）】━━━\n"
        + "\n".join(lines)
        + "\n本轮至少用 1 个任务补上它（补不上就换等价取证方式，例如换成"
        "无 Cookie 基线、缩小输出范围重取关键响应体）。缺口未闭环前，"
        "该方向不得判 no_finding，只能 suspected。\n"
    )


def _merge_evidence_gaps(gaps: List[Dict[str, Any]], notes: List[str],
                         focus: str, round_no: int, cap: int = 6) -> List[Dict[str, Any]]:
    """登记新的补证缺口（按 note 去重，超限裁旧）。"""
    merged = [dict(g) for g in (gaps or [])]
    seen = {str(g.get("note") or "") for g in merged}
    for note in notes or []:
        text = str(note or "").strip()[:120]
        if not text or text in seen:
            continue
        seen.add(text)
        merged.append({"note": text, "focus": focus or "", "round": round_no, "tries": 0})
    return merged[-cap:]


def _advance_evidence_gaps(gaps: List[Dict[str, Any]], solved_focus: str = "",
                           ) -> List[Dict[str, Any]]:
    """每轮回流：同方向已定论则清除，否则 tries+1，错满 2 轮自动放弃。"""
    kept: List[Dict[str, Any]] = []
    for g in (gaps or []):
        if solved_focus and str(g.get("focus") or "") == solved_focus:
            continue
        tries = int(g.get("tries") or 0) + 1
        if tries >= 2:
            logger.info("evidence_gap_dropped", note=str(g.get("note"))[:60], tries=tries)
            continue
        item = dict(g)
        item["tries"] = tries
        kept.append(item)
    return kept[-6:]


def _update_suspected_streak(streak: Dict[str, int], focus: str, level: str) -> int:
    """更新某方向的连续 suspected 计数；confirmed/no_finding 归零。"""
    key = focus or ""
    if not key:
        return 0
    if level == "suspected":
        streak[key] = int(streak.get(key) or 0) + 1
        if len(streak) > 8:                      # 只留最近 8 个方向，防状态膨胀
            for k in list(streak)[:-8]:
                streak.pop(k, None)
        return streak[key]
    streak[key] = 0
    return 0


def _stall_suppressed_by_suspected(streak_value: int) -> bool:
    """第一次 suspected 那一轮不推进停滞计数，给同一发现留第二轮闭环机会。"""
    return streak_value == 1


# ── P0 强制层：路由语法族账本 + 信息增益计分 ─────────────────────────
# 实网靶场两轮 41%/66.7% 的请求是 404：单纯把"测绘手册"塞进提示词没用，
# 模型一旦认准某个假设，会继续在手册没覆盖的路径上猜。强制层做三件事：
#   ① 语法族账本：同族连续 404 → 判死，进提示词禁止清单 + 执行前置跳过
#   ② 新语法族限流：每轮最多引入 1 个没试过的语法族，其余直接跳过
#   ③ 信息增益计分：连续 N 轮 0 增益（没有新 URL/新证据）→ 强制换向

_ROUTE_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+")
_ROUTE_STATUS_RE = re.compile(r"(?<!\d)([1-5]\d{2})(?!\d)")
_ROUTE_DEAD_TRIES = 4          # 同族累计尝试次数下限
_ROUTE_MAX_DEAD = 6            # 死族清单上限（提示词长度可控）
_ROUTE_NEW_PER_ROUND = 2       # 每轮允许引入的新语法族数量（非首轮）
_ROUTE_FIRST_ROUND_NEW = 3     # 首轮允许铺开的新语法族数量
_ROUTE_CORE_EXEMPT = 2         # 额度用尽后，链上关键动作每轮额外豁免的新族数
_ZERO_GAIN_ROUNDS = 2          # 连续几轮 0 增益触发强制换向
_CONVERGE_NO_FINDING_ROUNDS = int(
    os.environ.get("CONVERGE_NO_FINDING_ROUNDS", "4"))  # 连续几轮 no_finding 且无新证据 → 轮数收敛提前收尾
# 连续未确认轮数上限：suspected/no_finding 都算"没拿到 confirmed"，到这个数就收敛
_CONVERGE_UNPRODUCTIVE_ROUNDS = int(os.environ.get("CONVERGE_UNPRODUCTIVE_ROUNDS", "4"))
# 同一请求形状（方法+路径+参数名，忽略取值）连续拿到相同响应这么多次 → 判定换汤不换药
_SHAPE_MAX_TRIES = int(os.environ.get("SHAPE_MAX_TRIES", "4"))


def _url_grammar(url: str) -> str:
    """把 URL 归类到「路由语法族」——同族仅参数值不同，404 结论可互通。\n\n      query:m,c,a   → /index.php?m=admin&c=index&a=login（参数名集合）\n      pathinfo:3    → /index.php/admin/index/login\n      rewrite:2     → /link/index.html\n      plain         → /admin、/\n    """
    try:
        parsed = urlparse(str(url))
    except Exception:
        return "plain"
    path = parsed.path or "/"
    if parsed.query:
        names = []
        for pair in parsed.query.split("&"):
            name = pair.split("=")[0][:16]
            if name and name not in names:
                names.append(name)
        return "query:" + ",".join(sorted(names)[:5]) if names else "query:"
    segs = [s for s in path.split("/") if s]
    if not segs:
        return "plain"
    if path.endswith(".html"):
        return f"rewrite:{len(segs)}"
    if len(segs) >= 3 and not segs[-1].endswith(".php"):
        return f"pathinfo:{len(segs)}"
    return "plain"


def _task_urls(task: Dict[str, Any]) -> List[str]:
    """任务参数里出现的 URL（代码块/命令里内联的也算）。"""
    try:
        blob = json.dumps(task.get("arguments") or {}, ensure_ascii=False)
    except Exception:
        blob = str(task)
    out: List[str] = []
    for m in _ROUTE_URL_RE.finditer(blob):
        u = m.group(0).rstrip(".,;)")
        if u not in out:
            out.append(u)
    return out[:6]


# ── 5.1 语法族限流的「参数变体」豁免（2026-11-27 实测教训）──────────────
# 旧实现把 query 的参数名集合当语法族：/admin.php?m=user&f=login 是 `query:f,m`，
# /admin.php?m=ui&f=downloadtheme&theme=X 是 `query:f,m,theme` —— 同一路径上多带一个
# 参数就变成「全新族」，被限流直接跳过；跳过的恰好是链上最关键的利用请求（实测连续两轮），
# 与提示词里「请先用已确认可达的族换参数值」自相矛盾。现在按**路径**判定：
# 路径已经出现过（surface 路由 / 已请求过）→ 视为参数变体，不占新族额度；
# 真正的全新路径仍受限流约束，但链上关键动作（core）有独立豁免额度。

_TASK_CORE_HINTS = (
    "核心", "关键", "必须", "必需", "利用", "读取", "读文件", "下载", "上传", "登录成功", "已确认",
)

# 侦察/建模类工具：在"零测绘事实"的首轮里，只有这些值得执行。
_RECON_TOOLS = {
    "http_surface", "known_chain", "http_request", "http_history",
    "http_history_detail", "enumerate_actions", "probe_param", "framework_probe",
}


def _url_path_key(url: str) -> str:
    """URL 的路径键（忽略 query/参数名），用于判断「是不是同一条路由换参数」。"""
    try:
        path = urlparse(str(url)).path or "/"
    except Exception:
        return "/"
    path = re.sub(r"/+", "/", path).rstrip("/")
    return (path or "/").lower()


def _known_path_keys(planner: Any) -> Set[str]:
    """已经见过的路径集合：surface 里的路由 + 已请求过的 URL（不含根路径）。"""
    keys: Set[str] = set()
    try:
        surface = getattr(planner, "surface", None) or {}
        routes = surface.get("routes") if isinstance(surface, dict) else None
        for r in routes or []:
            u = r.get("url") if isinstance(r, dict) else str(r)
            if u:
                keys.add(_url_path_key(u))
    except Exception:  # noqa: BLE001
        pass
    for u in getattr(planner, "seen_urls", None) or []:
        if u:
            keys.add(_url_path_key(u))
    keys.discard("/")
    return keys


def _task_path_keys(task: Dict[str, Any]) -> Set[str]:
    return {_url_path_key(u) for u in _task_urls(task)}


def _is_param_variation(task: Dict[str, Any], planner: Any) -> bool:
    """任务里所有 URL 的路径都见过 → 只是换参数值，不算引入新语法族。"""
    paths = _task_path_keys(task)
    return bool(paths) and paths.issubset(_known_path_keys(planner))


def _has_surface_facts(planner: Any) -> bool:
    """是否已有"测绘事实"（路由/表单/清单/扫描种子任一即可）。"""
    surface = getattr(planner, "surface", None)
    surface = surface if isinstance(surface, dict) else {}
    if surface.get("routes") or surface.get("forms"):
        return True
    if getattr(planner, "surface_inventory", None):
        return True
    if getattr(planner, "scan_seeds", None):
        return True
    return False


def _force_recon_tasks(
    tasks: List[Dict[str, Any]],
    target: str,
    *,
    recon_tools: Optional[Set[str]] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """硬 gate：没有任何测绘事实时，只保留侦察类任务。

    零信息下"想"出来的路径，基本都是通用字典堆砌（2026-11-27 实测：258 条
    ffuf 种子全是软404 噪声）。保留侦察工具，其余全部丢掉，返回
    ``(tasks, dropped)``。
    """
    allow = set(recon_tools or _RECON_TOOLS)
    kept = [t for t in (tasks or [])
            if isinstance(t, dict) and str(t.get("tool") or "") in allow]
    if not kept and target:
        kept = [{"tool": "http_surface",
                 "arguments": {"url": target, "depth": 1},
                 "description": "首轮兜底测绘：模型未给出侦察任务，先建立事实基线"}]
    dropped = max(0, len([t for t in (tasks or []) if isinstance(t, dict)]) - len(
        [t for t in (tasks or []) if isinstance(t, dict) and str(t.get("tool") or "") in allow]))
    return kept, dropped


def _task_is_core(task: Dict[str, Any], planner: Any = None) -> bool:
    """任务是不是链上的关键动作（新族额度用尽时优先放行）。

    除了工具名/描述关键词，再按"任务描述与链节点 next/blocked_at/name 的文本重叠"
    判定：planner 生成的链节点动作描述常与模板文案一致，但未必含 _TASK_CORE_HINTS
    里的词（2026-12-11 实测：ThinkPHP 版本识别任务不豁免，新族额度被普通探测占满）。
    """
    blob = str(task.get("description") or "")
    tool = str(task.get("tool") or "")
    if tool in ("cred_spray", "known_chain", "http_surface"):
        return True
    if any(h in blob for h in _TASK_CORE_HINTS):
        return True
    if planner is None:
        return False
    chain_text = " ".join(
        str(c.get(k) or "") for c in (getattr(planner, "chains", None) or [])
        if isinstance(c, dict) for k in ("name", "next", "blocked_at", "goal")
    )
    if not chain_text:
        return False
    # 最长公共片段 ≥ 4 个字符即视为同一动作（中文描述通常足够区分）
    for seg_len in range(min(12, len(blob)), 3, -1):
        for i in range(0, len(blob) - seg_len + 1):
            if blob[i:i + seg_len] in chain_text:
                return True
    return False


def _grammar_gate(
    task: Dict[str, Any],
    planner: Any,
    *,
    known: Set[str],
    dead: Set[str],
    introduced: Set[str],
    budget: int,
    core_used: int = 0,
    core_quota: int = 0,
) -> Dict[str, Any]:
    """语法族前置判定。

    返回 `{action: run|skip, status, grammars, consume, core, error}`：
      - `run/variation`：同路径换参数，不占额度
      - `run/new_within_budget`：新族且在额度内，占 1 个额度
      - `run/core_exempt`：超额但属关键动作，用 core 豁免额度
      - `skip/skipped_dead`：全部 URL 落在已判死族
      - `skip/skipped_new`：新族且额度用尽
    """
    urls = _task_urls(task)
    grams = {_url_grammar(u) for u in urls} if urls else set()
    variation = _is_param_variation(task, planner)
    info: Dict[str, Any] = {
        "action": "run", "status": "ok", "grammars": sorted(grams),
        "consume": False, "core": False, "error": "",
    }
    if grams and not variation and grams.issubset(dead):
        info.update(action="skip", status="skipped_dead",
                    error=f"路由语法族已实测判死（全部 404），跳过: {sorted(grams)}")
        return info
    fresh = grams - known - introduced
    if not fresh:
        info["status"] = "variation" if variation else "ok"
        return info
    if variation:
        info["status"] = "variation"
        return info
    if len(introduced) < budget:
        info.update(consume=True, status="new_within_budget")
        return info
    if _task_is_core(task, planner) and core_used < core_quota:
        info.update(consume=True, core=True, status="core_exempt")
        return info
    info.update(
        action="skip", status="skipped_new",
        error=(f"本轮新语法族额度已用完（{len(introduced)}/{budget}），跳过未试过的族 "
               f"{sorted(fresh)}；已有确认路径上换参数值不算新族，可继续用它推进"),
    )
    return info


def _result_http_pairs(text: str) -> List[Tuple[str, int]]:
    """从一条工具输出里抽 (url, status)：同一行里既有 URL 又有状态码才算。"""
    pairs: List[Tuple[str, int]] = []
    for line in (text or "").splitlines()[:400]:
        codes = _ROUTE_STATUS_RE.findall(line)
        if not codes:
            continue
        for m in _ROUTE_URL_RE.finditer(line):
            pairs.append((m.group(0).rstrip(".,;)"), int(codes[0])))
    return pairs[:20]


def _result_text(result: Dict[str, Any]) -> str:
    out = result.get("output")
    if isinstance(out, str):
        return out
    if out:
        try:
            return json.dumps(out, ensure_ascii=False)
        except Exception:
            return str(out)
    return ""


_GOAL_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+")
# 用户经常只写 host:port（`node4.anna.nssnode.cn:28403 进行渗透测试`）。旧实现只认
# `http(s)://`，取不到目标就返回空串，下游 urljoin(base="") 会把相对路径原样传下去，
# 最终被 http 客户端拼成 `http://index.php/index.php/user-login.html`（2026-12-01 实测）。
_GOAL_HOST_PORT_RE = re.compile(
    r"(?<![\w.-])((?:[a-zA-Z0-9][a-zA-Z0-9-]*\.)*[a-zA-Z0-9][a-zA-Z0-9-]*"
    r"|localhost|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})(?!\d)"
)
_GOAL_BARE_HOST_RE = re.compile(
    r"(?<![\w.-])((?:[a-zA-Z0-9][a-zA-Z0-9-]*\.)+[a-zA-Z]{2,6})(?![\w.-])"
)
_GOAL_TLDS = frozenset({
    "com", "cn", "net", "org", "io", "dev", "app", "cloud", "xyz", "top",
    "info", "biz", "me", "cc", "site", "online", "tech", "edu", "gov", "mil",
    "local", "internal", "test", "example", "ltd", "vip", "shop", "club",
    "work", "link", "pro", "mobi", "asia", "hk", "tw", "jp", "kr", "us", "eu",
    "ru", "de", "fr", "uk", "in", "au", "ca", "br", "nl", "se", "no", "fi",
    "ch", "at", "be", "dk", "it", "es", "pl", "cz", "gr", "pt", "ro", "hu",
    "ie", "il", "mx", "ar", "cl", "za", "sg", "my", "th", "vn", "id", "ph",
    "tr", "ua", "by", "kz", "ir", "sa", "ae", "pk", "bd", "lk", "np",
})


def _goal_target_url(goal: str) -> str:
    """从目标文本里取第一个目标地址（含没有 scheme 的 host:port）。

    依次尝试：完整 http(s) URL → host:port（补 http://）→ 带常见 TLD 的裸域名。
    取不到返回空串（调用方必须能处理空串，不能拿它当 urljoin 的 base）。
    """
    text = str(goal or "")
    m = _GOAL_URL_RE.search(text)
    if m:
        return m.group(0).rstrip(".,;)")
    m = _GOAL_HOST_PORT_RE.search(text)
    if m:
        return "http://{}:{}".format(m.group(1), m.group(2))
    for m in _GOAL_BARE_HOST_RE.finditer(text):
        if m.group(1).rsplit(".", 1)[-1].lower() in _GOAL_TLDS:
            return "http://" + m.group(1)
    return ""


def _surface_from_result(result: Dict[str, Any], target: str = "") -> Optional[Dict[str, Any]]:
    """把工具结果归一成事实：http_surface 全量；http_request 抽动作路由。"""
    if not isinstance(result, dict):
        return None
    task = result.get("task") or {}
    tool = str((task or {}).get("tool") or "")
    if tool not in ("http_surface", "http_request"):
        return None
    out = result.get("output")
    if isinstance(out, str):
        try:
            out = json.loads(out)
        except Exception:
            out = {"text": out}
    # 代理错误页不是目标事实（2026-12-01：Caido 502 页曾被当成 HTML 抽动作）
    try:
        _pw = (out.get("proxy") if isinstance(out, dict) else None) or {}
        if str((_pw or {}).get("verdict") or "") in ("proxy_error", "proxy_shadow"):
            return None
    except Exception:  # noqa: BLE001
        pass
    # http_request 的 HTML 输出：后台页面里的 ?m=&f= 链接是参数矩阵的输入。
    if tool == "http_request":
        text = ""
        if isinstance(out, dict):
            for key in ("text", "body", "content", "html", "response", "raw"):
                val = out.get(key)
                if isinstance(val, str) and val:
                    text = val
                    break
            if not text:
                text = json.dumps(out, ensure_ascii=False)
        else:
            text = str(out or "")
        if not text:
            return None
        try:
            one = surface_facts.actions_from_html(text, target)
        except Exception as e:  # noqa: BLE001
            logger.warning("surface_html_actions_failed", error=str(e)[:120])
            return None
        return one if (surface_facts.stats(one) or {}).get("routes") else None
    if not isinstance(out, dict):
        return None
    for key in ("result", "data", "output"):
        inner = out.get(key)
        if isinstance(inner, dict) and (inner.get("verified_entries") is not None
                                        or inner.get("entries") is not None):
            out = inner
            break
    if out.get("ok") is False:
        return None
    try:
        return surface_facts.from_tool_result(out, target)
    except Exception as e:  # noqa: BLE001
        logger.warning("surface_result_normalize_failed", error=str(e)[:120])
        return None


def _surface_merge_results(
    surface: Dict[str, Any],
    seeds: List[Dict[str, Any]],
    results: List[Dict[str, Any]],
    target: str,
) -> Dict[str, Any]:
    """每一轮都刷新事实：预扫种子打底，http_surface 结果覆盖/补全。"""
    out = surface_facts.from_scan_seeds(seeds or [], target)
    if isinstance(surface, dict) and surface:
        out = surface_facts.merge(surface, out)
    for r in results or []:
        one = _surface_from_result(r, target)
        if one:
            out = surface_facts.merge(out, one)
    return out


# ── 覆盖度停止规则（方案 v2 附录 C.5）────────────────────────────────
# 旧实现 no_finding>=3 就把 total_rounds 压到本轮 → 9 轮计划只跑 3 轮。
# 新实现只在"用例全部终态 + LLM 场景全部有结论"时判 coverage_complete；
# 停滞只作为 Planner 的轮数建议，不再由服务端硬砍轮数。
_STOP_COVERAGE = "coverage_complete"
_STOP_BLOCKED = "blocked_by_user"
# 部分完成、部分等用户给前提：与"全卡住"区分，报告可写"已确认 N 条，另有 M 条待你提供前提"
_STOP_BLOCKED_PARTIAL = "blocked_partial"
_STOP_ROUNDS = "rounds_exhausted"
# 停滞收敛：目标遍历过、没有任何可确认的漏洞、也没有在等用户——停止继续空转
_STOP_NO_FINDING = "no_finding"
_STOP_GOAL = "goal_achieved"
_SCENARIO_TERMINAL = frozenset({"tested", "blocked", "out_of_scope"})


def _plan_pending_cases(plan: Optional[Dict[str, Any]]) -> int:
    if not isinstance(plan, dict):
        return 0
    n = 0
    for d in (plan.get("directions") or []):
        if not isinstance(d, dict):
            continue
        for c in (d.get("cases") or []):
            if str((c or {}).get("status", "pending")) == "pending":
                n += 1
    return n


def _scenarios_open(scenarios: List[Dict[str, Any]]) -> int:
    return sum(
        1 for s in (scenarios or [])
        if isinstance(s, dict) and str(s.get("status") or "observed") not in _SCENARIO_TERMINAL
    )


def _coverage_stop_reason(state: DeepAgentState) -> str:
    """返回覆盖度停止原因；不满足时返回 ""。"""
    planner = state.planner
    plan = getattr(planner, "test_plan", None)
    if not isinstance(plan, dict) or not (plan.get("directions") or []):
        return ""
    cases = [c for d in plan["directions"] for c in ((d or {}).get("cases") or [])]
    if len(cases) < 3 or any(str((c or {}).get("status", "pending")) == "pending" for c in cases):
        return ""
    # P0 卡点隔离：用例全部有结论，但其中有被卡点挂住的（blocked）或还有 open blocker
    # 时，这是"等用户"而不是"覆盖完成"——否则报告会把"缺前提"说成"测完了没洞"。
    _blk_cases = [c for c in cases if str((c or {}).get("status") or "") == "blocked"]
    if _blk_cases or _pending_blockers(planner):
        if getattr(planner, "scenarios", None) and _scenarios_open(planner.scenarios) > 0:
            return ""
        return _STOP_BLOCKED
    # LLM 场景：有产出时必须全部有结论；一条都没有时退回"有战果/覆盖过半"旧口径
    if getattr(planner, "scenarios", None):
        if _scenarios_open(getattr(planner, "scenarios", None) or []) > 0:
            return ""
        # 场景已收口：有 blocked 场景或仍有待回答的卡点 → 停下等用户，而不是"覆盖完成"
        if any(str(s.get("status") or "") == "blocked"
               for s in (getattr(planner, "scenarios", None) or []) if isinstance(s, dict)) or _pending_questions(planner):
            return _STOP_BLOCKED
        return _STOP_COVERAGE
    if getattr(planner, "confirmed_vulns", None):
        return _STOP_COVERAGE
    _appl = planner.applicable_directions or _ALL_DIRECTION_NAMES
    _appl_codes = {_dir_code(d) for d in _appl if _dir_code(d)}
    _done_codes = {_dir_code(d) for d in
                   (planner.completed_directions + planner.stalled_directions) if _dir_code(d)}
    _ratio = len(_appl_codes & _done_codes) / max(1, len(_appl_codes))
    if state.execution_round >= 3 and _ratio >= 0.6:
        return _STOP_COVERAGE
    return ""


# ── 目标物机器实证（goal_artifact）──────────────────────────────────
# 判定"有没有打通"不能只看 LLM 的 finding_level：2026-11-26 本地 28935 实测，
# http_request 已经读到 NSSCTF{local-param-hunt-ok}，reflector 仍判 no_finding，
# 收尾落到 blocked_by_user，报告里没有战果。这里按工具原始输出做确定性判定。
# 只认「前缀{载荷}」形态且前缀含 flag/ctf，且载荷至少 4 个非空白字符——避免把
# JSON/模板花括号、goal 里的占位 NSSCTF{...} 误判成 flag。
_GOAL_ARTIFACT_RE = re.compile(
    r"(?i)\b(flag|[a-z0-9_]{2,16}ctf)[\{]([^{}\s\"'<>]{4,120})[\}]"
)
_GOAL_ARTIFACT_PLACEHOLDERS = frozenset({
    "flag", "ctf", "...", "xxxx", "test", "example", "yourflag", "flaghere",
})


def _iter_result_strings(obj: Any, depth: int = 0) -> Iterator[str]:
    """递归取出结果里所有字符串（工具原文可能在 output/raw/body/data 等键下）。"""
    if depth > 6:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for _v in obj.values():
            yield from _iter_result_strings(_v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for _v in obj:
            yield from _iter_result_strings(_v, depth + 1)


def _artifact_output_texts(result: Dict[str, Any]) -> Iterator[str]:
    """只扫"工具输出"类字段，不扫 arguments/task——否则模型把 flag 形态的 payload
    写进参数、或任务描述里回显目标，就会被误判成"已经拿到目标物"。"""
    _out_keys = (
        "output", "output_preview", "preview", "stdout", "stderr", "body",
        "raw", "response", "result", "data", "content", "text", "logs",
    )
    _hit = False
    for _k in _out_keys:
        if _k in result:
            _hit = True
            yield from _iter_result_strings(result[_k])
    if not _hit:
        _skip = {"task", "arguments", "description", "goal", "reason"}
        for _k, _v in result.items():
            if _k in _skip:
                continue
            yield from _iter_result_strings(_v)


def _find_goal_artifact(
    results: Optional[List[Dict[str, Any]]],
    round_no: int = 0,
) -> Dict[str, Any]:
    """在本轮工具输出里找 flag 形态的目标物；命中返回实证 dict，否则返回 {}。"""
    for _r in (results or []):
        if not isinstance(_r, dict):
            continue
        # 知识库/技能检索返回的是"以前记下的经验"，可能包含别的靶场的 flag。
        # 把它当成本轮证据会误报 goal_achieved（2026-12-04 实测：knowledge_search
        # 返回本地 28935 的 NSSCTF{...}，模型据此宣布 26506 已拿下，实际目标仍 302）。
        _tool_early = str(_r.get("tool") or ("" if not isinstance(_r.get("task"), dict)
                                             else _r["task"].get("tool") or ""))
        if _tool_early in "knowledge_search knowledge_save skill_get knowledge_import".split():
            continue
        _task = _r.get("task") if isinstance(_r.get("task"), dict) else {}
        _args = _r.get("arguments") if isinstance(_r.get("arguments"), dict) else (
            _task.get("arguments") if isinstance(_task.get("arguments"), dict) else {}
        )
        _tool = str(_r.get("tool") or _task.get("tool") or "")
        _url = str(_args.get("url") or _r.get("url") or "")
        for _text in _artifact_output_texts(_r):
            if not _text:
                continue
            for _m in _GOAL_ARTIFACT_RE.finditer(_text):
                _token = _m.group(0)
                _payload = _m.group(2).strip()
                if not _payload or _payload.lower() in _GOAL_ARTIFACT_PLACEHOLDERS:
                    continue
                if set(_payload) <= {".", "_", "-", "x", "X"}:
                    continue
                _start = max(0, _m.start() - 60)
                return {
                    "token": _token,
                    "tool": _tool,
                    "url": _url,
                    "round": int(round_no or 0),
                    "excerpt": _text[_start:_m.end() + 60].replace("\n", " ")[:240],
                }
    return {}


def _update_route_stats(
    stats: Dict[str, Dict[str, int]],
    results: List[Dict[str, Any]],
    seen_urls: List[str],
) -> Tuple[Dict[str, Dict[str, int]], List[str], int, List[str]]:
    """累计每个语法族的 tried/ok，判定死族，并算本轮信息增益。\n\n    返回 (stats, 新死族, gain, 新见 URL 列表)。\n    """
    new_stats: Dict[str, Dict[str, int]] = {
        k: dict(v) for k, v in (stats or {}).items()
    }
    seen = set(seen_urls or [])
    gain = 0
    new_seen: List[str] = []
    for r in results or []:
        text = _result_text(r)
        pairs = _result_http_pairs(text)
        if not pairs:
            # 输出里没把 URL 和状态码打在同一行（很常见：只 print(status_code)）。
            # 此时按结果本身推断：成功且文本里没有 404/连接错误 → 记为可达，
            # 否则记为失败。绝不能再一律按 0 处理——那会把可用的语法族误判成死族。
            _codes = {int(c) for c in _ROUTE_STATUS_RE.findall(text)}
            _looks_ok = (
                bool(_codes & {200, 201, 202, 204, 301, 302, 303, 307, 308})
                or (bool(r.get("success")) and 404 not in _codes)
            )
            pairs = [
                (u, 200 if _looks_ok else 404)
                for u in _task_urls(r.get("task") or {})
            ]
        for url, code in pairs:
            g = _url_grammar(url)
            s = new_stats.setdefault(g, {"tries": 0, "ok": 0})
            s["tries"] = int(s.get("tries") or 0) + 1
            if code and code < 400:
                s["ok"] = int(s.get("ok") or 0) + 1
            if url not in seen:
                seen.add(url)
                new_seen.append(url)
                gain += 1
    fresh_dead = [
        g for g, s in new_stats.items()
        if int(s.get("tries") or 0) >= _ROUTE_DEAD_TRIES and int(s.get("ok") or 0) == 0
    ]
    return new_stats, fresh_dead, gain, new_seen


def _route_grammar_hint(
    dead: List[str],
    stats: Dict[str, Dict[str, int]],
    known: List[str],
) -> str:
    """Planner 提示词里的「禁止再试」段落；没有死族时为空串。"""
    if not dead and not known:
        return ""
    parts: List[str] = []
    if dead:
        lines = []
        for g in dead[-_ROUTE_MAX_DEAD:]:
            s = stats.get(g) or {}
            lines.append(
                f"- `{g}`（已试 {int(s.get('tries') or 0)} 次，0 次可达）"
            )
        parts.append(
            "\n━━━ 【禁止再试的路由语法族（服务端实测判死）】━━━\n"
            + "\n".join(lines)
            + "\n这些语法族在本目标上只返回 404/连接错误，本轮**禁止**再生成同族 URL。"
            "要扩大攻击面，只能用已从响应里读到的真实入口，或换一个没试过的语法族先探一次。\n"
        )
    if known:
        parts.append(
            "已确认可用的语法族：" + "、".join(f"`{g}`" for g in known[:4])
            + "；优先在同族内换参数值，而不是换路径形状。\n"
        )
    parts.append(
        "限流口径（服务端执行前强制）：**同一条已出现过的路径上换参数值/加参数不算新语法族**，"
        f"不占额度；每轮只对真正没试过的路径形状限 {_ROUTE_NEW_PER_ROUND} 个，"
        f"链上关键动作另有 {_ROUTE_CORE_EXEMPT} 个豁免。\n"
    )
    return "".join(parts)


_FP_NORM_RULES = (
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I), "<uuid>"),
    (re.compile(r"\b(?:1[5-9]\d{10}|1[5-9]\d{8})\b"), "<ts>"),
    (re.compile(r"\b\d{3,}\b"), "<n>"),
)


def _normalize_fp_value(value: Any) -> Any:
    """指纹取值归一：把 id/时间戳/数字这类"换一个值还是同一请求"的差异抹平。

    只抹平"明显是随机的部分"（UUID、10/13 位时间戳、≥3 位数字），不碰短值：
    `theme=L2ZsYWc` 这类 base64 载荷只有零星数字，必须保持可区分，否则会把
    "换 payload" 的探索误判成重复请求。
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return "<n>" if len(str(abs(int(value)))) >= 3 else value
    if isinstance(value, str):
        out = value
        for pat, repl in _FP_NORM_RULES:
            out = pat.sub(repl, out)
        return out
    if isinstance(value, dict):
        return {str(k): _normalize_fp_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_fp_value(v) for v in value]
    return value


def _task_fingerprint(task: Dict[str, Any]) -> str:
    """任务指纹：tool + 归一后的 arguments（排序 JSON）。

    比"精确 JSON"更粗一档：`id=1001` 与 `id=1002`、`t=1732000000` 与 `t=1732000001`
    视为同一请求；真实 payload 差异（不同路径、不同编码串）仍然区分。
    """
    tool = str((task or {}).get("tool") or "")
    args = _normalize_fp_value((task or {}).get("arguments") or {})
    try:
        return f"{tool}_{json.dumps(args, sort_keys=True, ensure_ascii=False)}"
    except Exception:  # noqa: BLE001
        return f"{tool}_{args!r}"


_PY_STR_LIT_RE = re.compile(
    r'"""(?:.|\n)*?"""'
    r"|'''(?:.|\n)*?'''"
    r'|"(?:[^"\\\n]|\\.)*"'
    r"|'(?:[^'\\\n]|\\.)*'")
_PY_NUM_LIT_RE = re.compile(r"(?<![\w.])(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?j?)(?![\w.])")


def _python_shape(code: Any) -> str:
    """Python 代码的"形状"：字面量/数字/注释换成占位，只留结构。

    `theme=safe64` → `theme=safe65`、端口或 ID 递增这类"同一个脚本换一个字面量
    再跑一遍"是精确指纹拦不住的典型空转：脚本整体文本不同（新指纹）、结构完全
    一样（同形状）。形状相同只代表"可能重复"，到底是不是空转由输出签名说了算
    （见 executor._result_sig：连打 4 次同样输出才掐）。
    """
    txt = str(code or "")
    txt = _PY_STR_LIT_RE.sub('"<lit>"', txt)
    txt = re.sub(r"#[^\n]*", " #<c>", txt)
    txt = _PY_NUM_LIT_RE.sub("<n>", txt)
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt[:400]


def _request_shape(task: Dict[str, Any]) -> str:
    """请求"形状"指纹：方法 + host/path + 参数名集合（**不含取值**）。

    精确指纹只能拦"参数一字不差"的重复；实测更常见的是同一形状换取值反复打
    （`?m=ui&f=downloadtheme&theme=A/B/C`…），每次都算新请求、每次都拿到同样长度的响应。
    形状指纹配合"响应签名连续相同"计数，用来掐掉这类换汤不换药的重复。
    execute_python 同理：同一个脚本改一个字面量重跑（`theme=safe64` → `safe65`）
    在指纹上是新任务，在形状上是同一个脚本——由 `_python_shape` 归一后一并纳入。
    """
    tool = str((task or {}).get("tool") or "")
    args = (task or {}).get("arguments")
    if not isinstance(args, dict):
        return ""
    if tool in ("execute_python", "execute_py", "python"):
        code = args.get("code") or args.get("script") or args.get("python")
        shape = _python_shape(code)
        return f"PYTHON {shape}" if shape else ""
    if tool not in ("http_request", "http_fuzz"):
        return ""
    raw = str(args.get("url") or "")
    if not raw:
        return ""
    try:
        from urllib.parse import parse_qsl, urlsplit

        parts = urlsplit(raw)
        path = "/" + "/".join(x for x in (parts.path or "").split("/") if x)
        names = {k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}
        body = args.get("data") or args.get("json")
        if isinstance(body, dict):
            names |= {str(k) for k in body}
        elif isinstance(body, str):
            names |= {k for k, _ in parse_qsl(body, keep_blank_values=True)}
        key = ",".join(sorted(names))
        return f"{str(args.get('method') or 'GET').upper()} {parts.netloc.lower()}{path}?{key}"
    except Exception:  # noqa: BLE001
        return ""


def _converge_mark_pending(planner: Any, round_no: int) -> int:
    """把剩余 pending 用例标成 skipped（保留真实状态，不假装测过），返回条数。"""
    plan = getattr(planner, "test_plan", None)
    if not isinstance(plan, dict):
        return 0
    n = 0
    for d in (plan.get("directions") or []):
        if not isinstance(d, dict):
            continue
        for c in (d.get("cases") or []):
            if isinstance(c, dict) and str(c.get("status", "pending")) == "pending":
                c["status"] = "skipped"
                c["skip_reason"] = "stagnation"
                c["skipped_round"] = int(round_no)
                n += 1
    return n


def _maybe_converge_rounds(state: Any) -> bool:
    """停滞收敛（5.3）：连续多轮没新证据 → 确定性收尾，而不是把剩余轮次跑成空转。

    与旧实现（v2 附录 C.5 的"只提醒不砍轮数"）的区别：旧实现怕"3 轮就收场、
    A02/A04 全 pending"，所以完全不收敛；结果 2026-11-27 两个真实目标都跑满 10 轮、
    每轮 planner+reflector 各一次、30 万 token 换来零结论。这里给收敛加了三道硬门槛：
      ① 没有任何 confirmed/目标物实证（有战果就不收敛，交给覆盖度规则正常收尾）；
      ② 没有待用户回答的提问、没有 open 卡点（在等用户 ≠ 空转）；
      ③ 至少跑过 2 轮，且确实还有未收口的工作（否则覆盖度规则自己会停）。
    收敛时不改 total_rounds，也不假装测过：剩余用例标 `skipped/stagnation`，
    由 _should_continue 以 no_finding 收尾，报告里能说清"哪些没测、为什么停"。

    触发条件（2026-11-29 首次标定 3 轮；2026-12-01 按真实跑批上调为 4 轮）是 **或**：
    4 连空窗，或连续 4 轮没拿到 confirmed（suspected 算没确认）。语料里每次触发点之后
    都没有再出现 confirmed，没观察到"把还会出结果的目标提前砍掉"；真正决定停不停的是
    上面 ①②③ 三道硬门槛（有 confirmed / 在等用户 / 还有未收口工作 → 都不收敛）。
    """
    planner = getattr(state, "planner", None)
    if planner is None:
        return False
    if bool(getattr(planner, "converged", False)):
        return True
    streak = int(getattr(planner, "no_finding_streak", 0) or 0)
    unproductive = int(getattr(planner, "unproductive_streak", 0) or 0)
    # 触发语义是 **或**：3 连空窗，或连续 N 轮没拿到 confirmed（suspected 也算没确认）。
    if (streak < _CONVERGE_NO_FINDING_ROUNDS
            and unproductive < _CONVERGE_UNPRODUCTIVE_ROUNDS):
        return False
    if getattr(planner, "confirmed_vulns", None):
        return False
    if (getattr(planner, "goal_artifact", None) or {}).get("token"):
        return False
    rnd = int(getattr(state, "execution_round", 0) or 0)
    # 焦点节点还没试过 → 不能判停滞（评测基线里凭据已命中、后台首页已抓回，
    # 仍在第 3 轮 converged→no_finding，就是缺这道闸）。
    try:
        from .focus import focus_pending as _focus_pending
        if _focus_pending(planner):
            logger.info("rounds_converge_suppressed", reason="focus_pending",
                        focus=(getattr(planner, "focus", None) or {}).get("next_node", ""))
            return False
    except Exception:  # noqa: BLE001
        pass
    _q_pending = _pending_questions(planner)
    _open_blk = _pending_blockers(planner)
    if _q_pending or _open_blk:
        logger.info(
            "rounds_converge_suppressed",
            round=rnd,
            reason="waiting_for_user",
            pending_questions=len(_q_pending),
            open_blockers=len(_open_blk),
        )
        return False
    if rnd < 2:
        return False
    pending_before = _plan_pending_cases(getattr(planner, "test_plan", None))
    open_scenarios = _scenarios_open(getattr(planner, "scenarios", None) or [])
    if pending_before == 0 and open_scenarios == 0:
        return False
    skipped = _converge_mark_pending(planner, rnd)
    if skipped == 0 and open_scenarios == 0:
        return False
    planner.converged = True
    planner.converge_note = (
        f"连续 {streak} 轮无新发现 / {unproductive} 轮未确认（第 {rnd} 轮判定停滞）："
        f"停止继续试探，剩余 {skipped} 个待测用例标记为跳过，另有 {open_scenarios} 个场景未收口。"
    )
    logger.warning(
        "rounds_converged",
        round=rnd,
        trigger=("no_finding_streak" if streak >= _CONVERGE_NO_FINDING_ROUNDS
                 else "unconfirmed_rounds"),
        total_rounds=int(getattr(planner, "total_rounds", 0) or 0),
        no_finding_streak=streak,
        unproductive_streak=unproductive,
        skipped_cases=skipped,
        open_scenarios=open_scenarios,
        chains=len(getattr(planner, "chains", None) or []),
    )
    return True


def _build_identity_task(target: str, prereq: str, product: str = "") -> Dict[str, Any]:
    """把"缺 admin/登录"这个前提翻译成一次弱口令/字典爆破（服务端工具）。

    旧实现是 3 个硬编码端点 × 3 组口令的 execute_python 脚本：不读内置字典、
    不按产品选口令、锁定/验证码也照打——2026-11-27 两个真实目标都因此卡在后台。
    现在统一交给 cred_spray 工具：它自带产品默认口令 + 小字典 50 组、命中/锁定即停，
    并把候选数、锁定/验证码证据写回 probe 文本，Planner 据此决定继续或提问。
    默认放开到 large 档 / 最多 900 次（2026-11-29 删掉授权白名单后能力不再回落）；
    ``engagement.yaml`` 仍可选，用来收窄档位或上限。
    """
    mode, cap = "small", 50
    try:
        from . import scope as _scope  # noqa: PLC0415
        modes = _scope.cred_modes()
        mode = "large" if "large" in modes else ("medium" if "medium" in modes else "small")
        cap = min(_scope.max_attempts(900), 2000) if mode != "small" else 50
    except Exception:  # noqa: BLE001
        mode, cap = "small", 50
    return {
        "tool": "cred_spray",
        "arguments": {
            "url": target,
            "mode": mode,
            "product": product,
            "max_attempts": cap,
            "session": "auth",
        },
        "description": ("【补前提】弱口令/字典爆破（prereq=" + prereq[:40] + f"）："
                        f"产品默认口令 + {mode} 字典（最多 {cap} 次），命中即返回账密；"
                        "遇账号锁定/验证码立即停并报告，"
                        "不要再用 execute_python 手写试口令循环"),
    }


__all__ = [
    "_ALL_DIRECTION_NAMES",
    "_BLOCK_TOKEN_STOPWORDS",
    "_CODE_TO_DOMAIN",
    "_CONVERGE_NO_FINDING_ROUNDS",
    "_CONVERGE_UNPRODUCTIVE_ROUNDS",
    "_CTF_WEB_DIR",
    "_CTF_WEB_KEYWORD_FILES",
    "_CWE_PATTERNS_DIR",
    "_DIRECTION_CATALOG",
    "_DIR_BY_CODE",
    "_DNSX_BIN",
    "_FFUF_BIN",
    "_GAU_BIN",
    "_GOAL_ARTIFACT_PLACEHOLDERS",
    "_GOAL_ARTIFACT_RE",
    "_GOAL_URL_RE",
    "_GOAL_HOST_PORT_RE",
    "_GOAL_BARE_HOST_RE",
    "_GOAL_TLDS",
    "_HTTPX_BIN",
    "_KATANA_BIN",
    "_LITERAL_STOPWORDS",
    "_LITERAL_TOKEN_RE",
    "_LITERAL_VALUE_RE",
    "_NAABU_BIN",
    "_NMAP_CANDIDATES",
    "_NUCLEI_BIN",
    "_NUCLEI_TEMPLATES",
    "_PROMPT_BUDGET",
    "_PROMPT_DROPPABLE",
    "_PURE_ALPHA_MIN",
    "_QUESTION_MAX_PER_ROUND",
    "_QUESTION_MAX_TEXT",
    "_QUESTION_MAX_TOTAL",
    "_RECON_PLAYBOOK_DIR",
    "_ROUTE_DEAD_TRIES",
    "_ROUTE_CORE_EXEMPT",
    "_ROUTE_FIRST_ROUND_NEW",
    "_ROUTE_MAX_DEAD",
    "_ROUTE_NEW_PER_ROUND",
    "_ROUTE_STATUS_RE",
    "_ROUTE_URL_RE",
    "_SCENARIO_DIR",
    "_SCENARIO_RANK",
    "_SCENARIO_STATUSES",
    "_SCENARIO_STATUS_LABEL",
    "_SCENARIO_TERMINAL",
    "_SECKNOWLEDGE_DIR",
    "_SEED_FACT_KINDS",
    "_SEED_FACT_PROMPT_CHARS",
    "_SEED_SOFT404_MAX",
    "_SEED_HYPOTHESIS_MAX",
    "_SKILL_BLOCK_RE",
    "_SKILL_BOOTSTRAP_FILES",
    "_SKILL_BY_DIR",
    "_SKILL_CATALOG_MAX_CHARS",
    "_SKILL_KEYWORD_FILES",
    "_SKILL_PAYLOAD_HINT_RE",
    "_SKILL_REFLECT_FILES",
    "_SKILL_REFLECT_PREFER",
    "_SKILL_SECTION_RE",
    "_STOP_BLOCKED",
    "_STOP_COVERAGE",
    "_STOP_GOAL",
    "_STOP_NO_FINDING",
    "_STOP_ROUNDS",
    "_SUBFINDER_BIN",
    "_TOOLS_DIR",
    "_WORDLIST_DIR",
    "_WORDLIST_SMALL_FILES",
    "_ZERO_GAIN_ROUNDS",
    "_accumulate_skill_usage",
    "_advance_evidence_gaps",
    "_apply_llm_questions",
    "_apply_llm_scenarios",
    "_autoclose_credential_questions",
    "_artifact_output_texts",
    "_block_entry",
    "_block_keywords",
    "_block_signature",
    "_build_identity_task",
    "_consume_pending_verifications",
    "_count_block_usage",
    "_coverage_stop_reason",
    "_cred_hit",
    "_cred_probe_queued",    "_cwe_patterns_cache",
    "_dir_code",
    "_domain_hint",
    "_evidence_gap_hint",
    "_extract_json",
    "_extract_literal_tokens",
    "_fallback_questions",
    "_fallback_scenarios",
    "_ffuf_available",
    "_find_goal_artifact",
    "_fit_prompt_budget",
    "_get_sub",
    "_goal_target_url",
    "_history_of_goal",
    "_iter_result_strings",
    "_llm_invoke_with_retry",
    "_llm_stream_with_retry",
    "_load_cwe_patterns",
    "_load_scenarios",
    "_converge_mark_pending",
    "_maybe_converge_rounds",
    "_merge_evidence_gaps",
    "_merge_pending_verifications",
    "_merge_playbook_angles",
    "_nmap_available",
    "_nmap_path",
    "_norm_dir",
    "_normalize_state",
    "_normalize_threat_model",
    "_nuclei_available",
    "_patterns_for_focus",
    "_pending_questions",
    "_pending_verification_hint",
    "_plan_pending_cases",
    "_question_key",
    "_real_goal",
    "_render_questions_view",
    "_render_scenarios_view",
    "_result_http_pairs",
    "_result_text",
    "_route_grammar_hint",
    "_scenario_cache",
    "_scenario_entry_resolvable",
    "_scenario_hint",
    "_scenario_hits",
    "_scenarios_open",
    "_skill_referenced_files",
    "_stall_suppressed_by_suspected",
    "_surface_from_result",
    "_surface_merge_results",
    "_task_urls",
    "_update_route_stats",
    "_update_suspected_streak",
    "_url_grammar",
    "_validate_skill_index_consistency",
    "_wordlist_catalog",
    "_wordlist_dir",
    "logger",
    # ── P0 卡点隔离（2026-11-27 新增，必须显式导出：nodes/* 靠 import * 取用）──
    "_pending_blockers",
    "_iter_plan_cases",
    "_case_id_of",
    "_match_case_for_block",
    "_mark_case_blocked",
    "_unblock_case",
    "_register_blocker",
    "_resolve_blockers",
    "_render_blockers_view",
    "_STOP_BLOCKED_PARTIAL",
    # ── 5.1 语法族限流：参数变体豁免（2026-11-27 新增）──
    "_grammar_gate",
    "_url_path_key",
    "_known_path_keys",
    "_task_path_keys",
    "_is_param_variation",
    "_is_credential_ask",
    "_python_shape",
    "_request_shape",
    "_SHAPE_MAX_TRIES",
    "_task_is_core",
    "_RECON_TOOLS",
    "_has_surface_facts",
    "_force_recon_tasks",
    "_normalize_fp_value",
    "_task_fingerprint",
]
