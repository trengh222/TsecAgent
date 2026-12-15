"""意图编译（P0-1）：每个任务都带一条可检验的假设。

planner/LLM 给的 task 常常只有 tool+arguments（"做什么"），没有"为什么做、
做完看什么、什么算成功"。这里把任务编译成 TaskSpec：

    hypothesis   —— 这一步在验证哪条假设（可被下轮证据推翻）
    purpose      —— 攻击链上的作用（拿会话/拿源码/确认可达…）
    observation  —— 做完看响应里的什么
    expected     —— 什么结果算印证
    preconditions—— 需要的前置条件

弱假设（"探测攻击面""尝试获取源码"这类复述任务的句子）会被替换成与工具
语义匹配的默认假设，避免反思时把"执行了"当成"验证了"。
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _independent_mode() -> bool:
    """root 下发 + 子代理独立执行的开关（默认开）。"""
    return str(os.environ.get("AGENT_INDEPENDENT", "1")).strip().lower() not in ("0", "false", "no", "off")

WEAK_PATTERNS = (
    "探测攻击面", "探测", "尝试获取", "尝试", "收集信息", "信息收集",
    "进一步", "继续", "检查", "验证一下", "看看", "找找", "扫描",
)

# tool -> (hypothesis, purpose, observation, expected)
DEFAULTS: Dict[str, tuple] = {
    "http_surface": ("入口页面与表单可以通过未鉴权访问暴露可枚举的资源",
                     "建立初始攻击面（路由/表单/参数）", "响应中的链接、表单 action、参数名",
                     "至少一个可访问的业务入口或参数"),
    "known_chain": ("目标使用的产品版本存在已公开的利用链",
                    "把指纹映射到已知链，确定下一步方向", "命中的产品/版本与链节点",
                    "命中产品链并给出缺失节点"),
    "cred_spray": ("登录接口存在弱口令或默认口令",
                   "拿到有效会话（进入后台/用户态）", "登录响应状态、Set-Cookie、跳转",
                   "出现会话 Cookie 或跳转到后台"),
    "verify_session": ("当前会话 Cookie 确实代表已认证身份",
                       "确认拿到的会话可用于受保护页面", "受保护页响应状态与正文特征",
                       "受保护页返回 200 且不是登录页"),
    "http_request": ("该请求的响应能给出下一步可利用的信息",
                     "获取/探测某个具体资源", "状态码、正文关键内容、跳转",
                     "响应含目标资源或明确的可利用线索"),
    "source_audit": ("泄露的源码里存在可直接利用的入口（未鉴权 action 或反序列化 sink）",
                     "从源码定位可利用入口与参数", "未鉴权路由、反序列化/命令执行 sink、参数名",
                     "至少一条可复现的入口或 sink"),
    "probe_param": ("参数存在未过滤的注入/遍历语义",
                    "确认参数级漏洞（读取/注入）", "不同编码变体的响应差异",
                    "至少一个变体返回文件内容或异常差异"),
    "confirm_file_read": ("参数可读取服务器上的任意文件（含 /flag）",
                          "把文件读取从疑似变为已确认", "响应正文是否包含目标物/系统文件特征",
                          "正文出现 flag 或 root:x:0:0"),
    "confirm_sqli": ("参数存在 SQL 注入（布尔/报错/时间）",
                     "确认注入并取得数据或命令执行", "注入与基线的响应差异",
                     "响应长度/状态/时间出现可重复差异"),
    "confirm_upload": ("上传接口可以把文件写到 Web 可访问目录",
                       "获取 webshell/读取权限", "上传响应状态与文件回访结果",
                       "上传成功且回访到内容"),
    "confirm_idor": ("接口未做对象级鉴权，可越权访问他人资源",
                     "越权读取敏感数据", "不同对象 ID 的响应差异",
                     "他人资源可读"),
    "confirm_cmdi": ("参数会进入系统命令拼接，且没有过滤", "把命令注入从疑似变为已确认",
                     "响应里出现独有标记（echo 结果）", "命令输出原样回显"),
    "confirm_ssti": ("参数会进入模板引擎渲染", "确认模板注入并评估执行能力",
                     "页面出现随机乘积", "模板表达式被求值"),
    "confirm_xss": ("参数会原样反射到 HTML 输出", "确认反射型 XSS",
                    "脚本片段未转义出现", "响应包含原始 script 片段"),
    "confirm_redirect": ("参数可控制跳转目标", "确认开放重定向",
                         "Location 或正文出现外域标记", "跳转到外部域名"),
    "confirm_ssrf": ("参数会被服务端当作 URL 发起请求", "确认 SSRF 并评估内网可达性",
                     "响应出现回连/元数据标记", "服务端代发请求"),
    "confirm_xxe": ("XML 解析器未禁用外部实体", "确认 XXE 并读取文件",
                    "响应出现文件内容", "实体被解析并回显"),
    "confirm_jwt": ("服务端接受 alg=none 或未校验签名", "确认 JWT 可伪造",
                    "伪造 token 访问受保护页成功", "越权进入"),
    "confirm_deser": ("写入的数据在读取时被反序列化（存储型反序列化）",
                      "把反序列化从疑似变为已确认并判断是否可执行代码",
                      "写入标记/错误特征是否出现在读取响应里",
                      "读取端回显标记，或出现 unserialize 错误特征"),
    "execute_python": ("本地可执行的脚本能力足以完成源码审计/载荷构造",
                       "用本地能力推进链（解压、审计、生成 payload）", "stdout/exit code",
                       "命令成功且产出可用于下一步的结果"),
    "execute_shell": ("目标侧/本地命令执行能力可用于验证命令执行",
                      "验证 RCE 或完成本地辅助操作", "stdout/exit code",
                      "命令成功且输出符合预期"),
    "framework_probe": ("目标使用存在已知漏洞的框架/中间件版本",
                        "识别框架与版本，匹配公开利用", "响应头/正文/报错特征",
                        "命中框架与版本"),
    "knowledge_search": ("本地知识库存在该产品/漏洞的利用资料",
                         "取回可复用的链与 payload", "命中的知识条目",
                         "命中相关条目"),
    "skill_get": ("存在与当前卡点匹配的技能手册",
                  "按手册执行下一步", "技能内容与步骤", "取到可执行步骤"),
}


def _weak(text: str) -> bool:
    t = (text or "").strip()
    if len(t) < 8:
        return True
    if any(p in t for p in WEAK_PATTERNS) and len(t) <= 24:
        return True
    return False


@dataclass
class TaskSpec:
    tool: str
    arguments: Dict[str, Any] = field(default_factory=dict)
    hypothesis: str = ""
    purpose: str = ""
    observation: str = ""
    expected: str = ""
    preconditions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "arguments": self.arguments,
            "hypothesis": self.hypothesis,
            "purpose": self.purpose,
            "observation": self.observation,
            "expected": self.expected,
            "preconditions": list(self.preconditions),
        }


def defaults_for(tool: str, args: Dict[str, Any]) -> TaskSpec:
    h, p, o, e = DEFAULTS.get(tool, (
        f"{tool} 的响应能推进当前链",
        "推进当前攻击链", "状态码/正文关键内容", "响应出现预期线索",
    ))
    pre: List[str] = []
    s = str((args or {}).get("session") or "")
    if s and s not in ("anon", "probe", "src"):
        pre.append(f"需要有效会话 {s}")
    return TaskSpec(tool=tool, arguments=dict(args or {}), hypothesis=h,
                    purpose=p, observation=o, expected=e, preconditions=pre)


def compile_task(task: Dict[str, Any]) -> Dict[str, Any]:
    """给任务补全 intent 字段（原地拷贝，不改原 task）。"""
    out = dict(task or {})
    tool = str(out.get("tool") or out.get("name") or "")
    args = out.get("arguments") if isinstance(out.get("arguments"), dict) else {}
    spec = defaults_for(tool, args)
    h = str(out.get("hypothesis") or "").strip()
    if h and not _weak(h):
        spec.hypothesis = h
    spec.purpose = str(out.get("purpose") or "").strip() or spec.purpose
    spec.observation = str(out.get("observation") or "").strip() or spec.observation
    spec.expected = str(out.get("expected") or "").strip() or spec.expected
    pre = out.get("preconditions")
    if isinstance(pre, list) and pre:
        spec.preconditions = [str(x) for x in pre] + spec.preconditions
    out["intent"] = spec.to_dict()
    out["hypothesis"] = spec.hypothesis
    out["purpose"] = spec.purpose
    return out


def compile_tasks(tasks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [compile_task(t) for t in (tasks or []) if isinstance(t, dict)]


_CONFIRM_TOOLS = {
    "confirm_file_read", "confirm_sqli", "confirm_idor", "confirm_upload",
    "confirm_cmdi", "confirm_ssti", "confirm_xss", "confirm_redirect",
    "confirm_ssrf", "confirm_xxe", "confirm_jwt", "confirm_deser",
}
_CONFIRM_PARAM_REQUIRED = {
    "confirm_cmdi", "confirm_ssti", "confirm_xss", "confirm_redirect",
    "confirm_ssrf", "confirm_xxe",
}
_PARAM_DEFAULTS = {"confirm_idor": "id"}
# 这些确证工具不靠"注入参数名"工作：上传看 multipart 字段，反序列化看写入边字段
_NO_PARAM_CONFIRM = {"confirm_deser", "confirm_upload"}


def gate_tasks(tasks: List[Dict[str, Any]]) -> tuple:
    """计划期证据门：确证任务必须有目标/参数，其余任务必须有成功判据。

    返回 (kept, stats)。stats = {"filled": int, "rejected": [{"tool","reason"}], "total": int}
    """
    kept: List[Dict[str, Any]] = []
    filled = 0
    rejected: List[Dict[str, Any]] = []
    for raw in (tasks or []):
        if not isinstance(raw, dict):
            continue
        task = compile_task(raw)
        tool = str(task.get("tool") or "")
        args = task.get("arguments") if isinstance(task.get("arguments"), dict) else {}
        reason = ""
        if tool in _CONFIRM_TOOLS:
            url = str(args.get("url") or "").strip()
            param = str(args.get("param") or "").strip()
            if not url:
                reason = "确证任务缺目标 URL"
            elif (tool == "confirm_deser"
                  and str(task.get("source") or "") != "subagent"
                  and _independent_mode()):
                # 独立模式下反序列化确证由 deser 子代理负责：写入字段必须来自审计树
                # （flow-n29314 实测：planner 自己把 DB 列名 serialize 当表单字段，写坏数据表）
                reason = "反序列化确证由 deser 子代理执行（写入字段须取审计树）"
            elif tool in _CONFIRM_PARAM_REQUIRED and not param:
                reason = "注入确证缺参数名（先 probe_param/fuzz 定位参数）"
            elif not param and tool in _PARAM_DEFAULTS:
                args["param"] = _PARAM_DEFAULTS[tool]
                task["arguments"] = args
                filled += 1
            elif not param and tool not in _NO_PARAM_CONFIRM:
                reason = "确证任务缺参数名（先探测参数再确证）"
        if not reason:
            inten = task.get("intent") if isinstance(task.get("intent"), dict) else {}
            if not str(inten.get("expected") or "").strip():
                inten["expected"] = "输出中出现与假设一致的新证据（状态/长度/内容差异）"
                task["intent"] = inten
                filled += 1
        if reason:
            rejected.append({"tool": tool, "reason": reason})
        else:
            kept.append(task)
    return kept, {"filled": filled, "rejected": rejected, "total": len(tasks or [])}


def render_hint(compiled: List[Dict[str, Any]], limit: int = 6) -> str:
    rows = []
    for t in (compiled or [])[:limit]:
        intent = t.get("intent") or {}
        if not intent.get("hypothesis"):
            continue
        rows.append(f"- {t.get('tool')}: 假设={intent['hypothesis']}；成功判据={intent['expected']}")
    return "\n".join(rows)
