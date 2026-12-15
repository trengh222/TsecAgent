# TsecAgent —— 自主渗透测试 AI Agent（面试项目介绍）

> 简历一句话版：**基于 LangGraph 的自主渗透测试 Agent，用「Planner-Finder-Reflector 循环 + 对抗式验证 + 确定性事实注入」把渗透测试方法论工程化，解决 LLM 做安全的三件难事——幻觉、上下文爆炸、误报。**

---

## 1. 30 秒电梯演讲

> “我做的是一个自主渗透测试 Agent。通用 LLM Agent 直接拿去做渗透，会死在三件事上：**编造结论**（没验证就说有洞）、**上下文爆炸**（几十轮后忘掉前面的事实）、**不会收敛**（在同一个方向反复打转）。
> 我把渗透流程拆成 **规划 → 执行 → 反思** 的状态图：规划层做威胁建模和任务 DAG，执行层用 8 路确定性预扫 + 30 多个工具铺底，反思层用**三道验证关**（多路证伪投票、机器校验、复现协议）把候选漏洞卡成「已确认/疑似/无发现」。
> LLM 只负责它擅长的推理与决策，**事实由代码确定性产出**——源码结构、HTTP 指纹、payload 手册都是服务端解析后注入，不让模型凭印象编。
> 最终形态是一个 3.8 万行代码、千级测试、Windows/Linux 双平台、支持 12 家 LLM Provider 的完整工程，在 NSSCTF 真实靶场上打通了「源码审计 → 未鉴权接口 → 反序列化 RCE → 读取 flag」的完整链路。”

---

## 2. 项目要解决的三个核心问题

| 问题 | 现象 | 本项目的解法 |
|------|------|--------------|
| **幻觉与误报** | LLM 报“SQL 注入存在”，但实际只是 200 回显；编造不存在的类名/payload | 三道验证关 + 服务端确定性注入 payload（不依赖模型记忆）+ 四级置信度仅 L1/L2 上报告 |
| **上下文爆炸** | 长任务 30+ 轮，对话历史压垮窗口；关键事实被滚掉 | 结构化工作记忆（资产面板/证据库/事实表，不进消息流）+ LLM 驱动压缩 + 指纹去重 + 知识懒加载 |
| **不收敛/停滞** | 反复测同一个参数、同一类 payload；方向切换靠运气 | 任务依赖 DAG + 工具/参数指纹硬去重 + 三级防沉迷（循环任务/相似输出/方向停滞自动 pivot）+ 全方向覆盖队列 |

---

## 3. 项目定位与技术栈

| 维度 | 内容 |
|------|------|
| 定位 | 面向**授权渗透测试/靶场**的自主安全测试 Agent（可跑单目标全流程、可人工在环） |
| 语言/框架 | Python 3.12 · LangGraph（StateGraph + Checkpointer）· Pydantic v2 · asyncio |
| LLM 接入 | Anthropic 原生 SDK + OpenAI 兼容端点，**12 家 Provider 预设**（Claude / DeepSeek / Qwen / GLM / Kimi / MiniMax / Doubao / Baichuan / Gemini / Grok / Yi / OpenAI） |
| 多 Agent | 角色模型隔离：`LLM_VERIFIER_*`（裁决）与 `LLM_REPORTER_*`（报告）独立配置，`LLM_FAST_MODEL` 分流高频低创意调用 |
| 工具层 | MCP（Model Context Protocol）stdio 服务 + 统一 `MetaToolExecutor`（超时/重试/结果标准化/工具缓存）；**30+ 个可调用工具（含 10 类 confirm 验证器）** |
| 执行后端 | Python 沙箱、PowerShell/tmux 持久 Shell 会话、Playwright 浏览器、Caido 代理流量 |
| 知识层 | secknowledge 57 篇方法论 + CWE 14 条质问清单 + recon 8 篇 + 场景 14 类 + ctf-web 24 篇 + ChromaDB 向量库（经验回写/检索） |
| 预扫引擎 | nuclei / ffuf / httpx / katana / subfinder / gau / dnsx / naabu（可选，缺失静默跳过）+ nmap |
| UI/交互 | FastAPI + WebSocket 的 Web UI（Round Card 时间线，可实时纠偏）、CLI、MCP 服务三种形态 |
| 工程规模 | `deepagent` 主体 123 个 Python 文件、**约 3.85 万行**；千级 pytest 用例（975 条通过基线）；`docs/` 15 篇设计/复盘文档 |
| 平台 | Windows / Linux 双平台（Windows 走长驻 PowerShell 会话，保留 CWD 与环境变量） |

---

## 4. 总体架构

### 4.1 主循环：PFR + 多 Agent 编排（形态 D）

LangGraph 里是 **6 个节点、3 条条件边**组成的循环：

```
planner ──► executors ──► reflector ─┬─ continue ─────────────► planner
  ▲                                  ├─ compress ─► compressor ─► planner
  │                                  ├─ summarize ─► summarizer ─► END
  └────────── pause ◄────────────────┘  (卡点提问：等人工回答后 resume)
```

- **planner**：威胁建模 → 方向筛选 → 生成/修订测试文档 → 产出带 `depends_on` 的任务列表
- **executors**：多模态分道并行（Python ×3 ∥ Shell ∥ Browser ∥ Proxy），按依赖波次调度
- **reflector**：证据判断 → 利用链沉淀 → 停滞检测 → 方向切换 → 是否压缩/收尾
- **compressor / summarizer**：LLM 驱动上下文压缩 / 收尾总结
- **pause**：运行中卡点（缺凭据、缺参数、范围确认）时原地挂起等人工回答，不结束 run

状态用 Pydantic 的 `DeepAgentState`（**100+ 字段**）承载：任务队列、资产面板、源码情报、证据原文库、已确认/疑似漏洞、覆盖率台账、预算消耗、登录会话、子 Agent 统计……**结构化状态天然不丢**，压缩只作用于消息流。

### 4.2 分层视角

| 层 | 关键模块 | 职责 |
|----|----------|------|
| 编排层 | `graph.py` `agents.py` `nodes/planner|executor|reflector|skills.py` | 状态图、6 节点、Verifier/Reporter 独立 Agent、Orchestrator |
| 决策层 | `threat_model.py` `hypothesis.py` `focus.py` `chain.py` `blockers.py` | 威胁建模、假设管理、方向聚焦、利用链、卡点识别 |
| 事实层 | `source_audit.py` `gadget.py` `surface_facts.py` `observation.py` `response_diff.py` | 源码审计（controller/action/sink）、gadget 扫描、HTTP 响应指纹、差异对比 |
| 执行层 | `mcp/executors/*` `mcp/meta_executor.py` `mcp/anti_addiction.py` | 沙箱/终端/浏览器/代理执行器、超时重试、防沉迷 |
| 验证层 | `confirm.py` `agents.py:VerifierAgent` `finding.py` `evidence.py` | 10 类 confirm 工具、三关验证、证据卡、置信度分级 |
| 知识层 | `knowledge/*` `skills/` `subagents/` | 路由表/懒加载/向量检索/经验回写、技能手册、子 Agent |
| 记忆层 | `memory.py` `context.py` `session_state.py` `state_brief.py` | 压缩、状态模型、会话持久化、工作记忆摘要 |
| 服务层 | `chat_server.py` `run_agent.py` `run_server.py` `web/` | WebSocket UI、CLI、MCP 服务、告警/事件流 |

---

## 5. 八个关键设计（面试重头戏）

### 5.1 规划：威胁建模 → 入口点切分 → 依赖 DAG

- 首轮**强制产出结构化威胁模型**：资产清单 / 信任边界 / 入口点（未认证可达 vs 需认证）/ 反例假设
- 后续轮按入口点切分攻击面，**每个任务必须标注目标 EP#**，避免“大而全”的空泛任务
- 任务带 `depends_on`，执行层做**依赖波次调度**：同波并行、跨波等待，天然形成“先侦察后利用”的节奏
- 计划不是一次性的：中间轮修订增补测试文档，报告以文档为准

**面试点**：这不是简单的 ReAct 循环，而是“计划-执行-反思”的显式控制流，LLM 有稳定的结构化输出契约（JSON schema + 容错修复），任务可审计。

### 5.2 确定性预扫 8 路（两波）

- 第一波：nuclei（指纹/敏感文件）、ffuf（目录）、httpx（存活/WAF/技术栈）、katana（爬虫端点）、subfinder/gau（子域/历史 URL）、naabu（端口）
- 第二波：dnsx（子域存活）、nmap（naabu 命中端口 `-sV` 精测）
- 结果 round-robin 交错去重成 `scan_seeds`（≤30 条）注入 Planner —— **让 Agent 从地图开始，而不是从盲测开始**
- 工具缺失静默跳过，不影响主流程（可移植性）

### 5.3 事实与推理分离（anti-hallucination 的核心）

三类事实由代码确定性产出，LLM 只能引用不能编造：

1. **源码事实**：`source_audit.py` 解析 PHP/Java 等源码结构 —— 版本、controller/action、未鉴权方法、sink 点（unserialize/call_user_func/include…）、路由文件、gadget 候选。反序列化等利用**必须基于已解析结构构造，禁止盲猜类名**
2. **HTTP 事实**：沙箱自动回传 status/length/正文片段指纹，reflection 侧做差异对比（`response_diff.py`），2xx 不等于漏洞，要看业务语义
3. **知识事实**：payload/绕过片段由服务端读取 playbook 后**直接注入提示词**，不依赖模型“自觉查阅”

### 5.4 对抗式验证三道关（防误报核心）

```
候选漏洞 → ① N 路证伪者多数裁定 → ② 机器校验 → ③ 复现协议 → Finding(L1-L4)
             3 路并行，温度 0.1/0.25/0.4    字段完备性/       重放 payload，
             轮转，有罪推定，异常计 REFUTED  SURVIVED 硬校验   硬证据信号/最长公共片段比对
```

- **证伪者**：与 Planner/Finder 隔离的独立模型，多路投票取多数；输出异常（解析失败）一律计 REFUTED（有罪推定）
- **机器校验**：Finding 字段完备性 + SURVIVED 关卡硬校验；四级置信度仅 **L1/L2 上报告**
- **复现协议**：重放候选 payload，比对硬证据；L1 无复现自动降 L2
- 效果：把“模型说有洞”变成“工具链证明有洞”，误报从“满篇报告”收敛到“可复现清单”

### 5.5 三层知识体系 + 确定性注入

| 层 | 内容 | 加载方式 |
|----|------|----------|
| 方法论 | secknowledge 57 篇（SQLi/XSS/RCE/反序列化/AI 安全） | 漏洞类型路由表 + 懒加载（grep-then-read），不入向量库 |
| 模式库 | CWE 14 条质问清单（触发特征/必证项/误报自检） | 按 OWASP 方向确定性路由注入 |
| 场景 | 14 类入口场景（登录/API/上传/注册…）+ 测试角度 | 服务端正则识别，payload 确定性注入 |
| 动态 | ChromaDB（STE 经验 + 确认漏洞回写） | 域名/路径/技术栈多维检索，跨会话加载 |

**面试点**：RAG 常见的坑是“检索不到就不注入”，这里把「必须知道的东西」做成确定性路由，把「可能有用」的做成向量检索，二者互补。

### 5.6 上下文工程

- **结构化工作记忆**：资产面板、证据原文库、事实表、覆盖率台账都是 `DeepAgentState` 字段，压缩消息不丢事实
- **LLM 压缩**：`memory.py` 摘要历史，保留关键经验
- **去重**：工具+参数指纹（deque maxlen=40）执行前硬去重；知识检索按方向缓存；源码情报按类名指纹去重
- **实时纠偏**：`steering` 队列，用户在 Web UI 中途补充指令，下一轮 Planner 消费，不打断任务
- **懒加载**：skill 手册按块缓存、按需读，避免一次性塞满 prompt

### 5.7 防沉迷 / 停滞 / 换向

- 三级拦截：① 工具+参数指纹硬去重 ② 无效任务清单注入 Planner ③ 一轮内 ≥2 相同回显强制换向
- 循环任务检测、相似输出检测（`guard.py` + `mcp/anti_addiction.py`）
- 方向停滞（连续 N 轮无新证据）自动 pivot，并在 `rejected_strategies` 里记下原因，防止反复走死路

### 5.8 安全与多 Agent 隔离

- **服务安全**：默认只监听 127.0.0.1；对外必须 `CHAT_TOKEN` + WS Origin 校验（该服务等同本机 RCE 入口，README 有明确警告）
- **执行安全**：Python 沙箱 `safe_globals` + `_SafeSocket` 防连接泄漏；Shell 命令超时强制中断（PowerShell `taskkill` / tmux `C-c`）+ 历史清理防输出串台
- **多 Agent 隔离**：裁决/报告 Agent 独立模型、独立上下文，避免“自己审自己”
- **子 Agent**：`spawn_agent` / `wait_agents` 派发子任务（recon/auth/file/injection/client_side/deser…17 个角色模块），结果进 `subagent_results`，主循环只消费结论

---

## 6. 工程化底座

| 方向 | 做法 |
|------|------|
| 测试 | 千级 pytest 用例（975 通过基线），覆盖方向目录/验证链/skill 路由/指纹/源码情报/字典库/写入门/复放闭环 |
| 评测 | `eval/` 框架：`targets.yaml` 定义本地靶场 + 期望 artifact/failure 判据，重复 N 次统计**成功率 / tokens / 轮次 / 误报**，baseline 与优化版对比出报告 |
| 可观测性 | structlog 事件流（`event_log.py`）、Web UI 实时 Round Card、`/health` 暴露 pid/启动时间/`code_fingerprint`（**代码指纹一致性校验，防止跑旧代码**） |
| 稳定性 | 会话持久化（重启恢复）、单会话单任务互斥、卡点 pause/resume、guard 进程自动拉起服务 |
| 文档 | `docs/` 15 篇：架构计划、多 Agent 架构、事故复盘、各靶场报告、根因分析计划 |
| 跨平台 | Windows PowerShell 长驻会话 + 路径/编码适配（`WINDOWS_MIGRATION.md`），Linux tmux |

---

## 7. 实战成果（可量化）

| 靶场 | 技术栈 | 链路 | 结果 |
|------|--------|------|------|
| NSSCTF 23641 | ThinkPHP 6.1.4 + think-orm 2.0.61 | 源码审计发现未鉴权 `/api/users` 泄露 admin 凭据 → 登录 → 发现 `/api/update` 走 `unserialize` → 构造 think-orm POP 链（`Model::__destruct → save → checkAllowFields → db() → __toString → getJsonValue` 的闭包调用）→ 命令执行 → `cat /flag` | ✅ 拿到 flag（`NSSCTF{...}`），从审计到验证 6 轮内闭环 |
| 本地靶场（eval） | 蝉知 CMS / 多框架 | 目录/指纹/未授权入口 | ✅ 成功率、误报、token 统计见 `eval/results/*.md` |
| 历史靶场 | 见 `docs/report-*.md` | 21417 / 21824 / 22556 / 26506 / 26954 / 24041-autonomy | ✅ 各靶场中文报告（[已确认]/[疑似]/[无发现] 分级） |

**面试讲法**：不要只讲“拿到了 flag”，要讲**链路是怎么被系统性地发现的**——源码审计给出未鉴权 action 清单和 sink 点，确定性复放把“审计发现”变成“HTTP 证据”，验证链再把证据变成 Finding。这套机制换个 CMS/框架同样适用，才是有价值的点。

---

## 8. 我的贡献：4 个可讲的故事

> 讲项目时最容易露怯的是“全是框架没有自己的东西”。下面四个故事都是真实的工程细节，能撑起 10 分钟深聊。

### 故事 1：让“源码审计发现”真正变成“可利用证据”（确定性复放闭环）

**问题**：审计模块给出“`/api/update` 的 `data` 参数进 `unserialize`、且无需登录”，但 Agent 拿到事实后不会自动去验证——它要么重试登录、要么把 payload 扔给模型“试试看”。

**做法**：
1. 审计输出补全 **endpoint 结构**（controller slug + action + HTTP method + 参数名 + auth 标记），从“看见了什么”变成“能直接打哪里”
2. 执行层做**确定性复放**：未授权 action 用原方法复放；POST 自动带 `json_body`；命中 200+业务字段后，用泄露凭据自动登录并复用 session 重放
3. 登录成功后自动串联 `verify_session → enumerate_actions → 重放`，把“认证态”作为事实沉淀进 `auth_session`

**踩过的坑**（面试可讲）：
- 复放日志一直为空，排查发现审计输出的 action 是 dict 没有 path，拼出来是 `"GET "`，正则 `^\s*(GET|POST)\s+(\S+)` 匹配不上 → 补 endpoint 结构
- POST 复放被服务端拒（ThinkPHP 只认 JSON body）→ 按 content-type 分支构造
- 登录态没复用：`login_session` 与复放用的 session 不是同一个 → 状态里统一 `auth_session`

### 故事 2：确认工具（confirm_*）的误报治理

**问题**：Agent 早期把“HTTP 200”直接当漏洞确认，报告里一堆假阳性。

**做法**：
- 10 类 confirm 工具（sqli/idor/file_read/upload/cmdi/ssti/xss/ssrf/xxe/jwt/redirect）统一三态输出：`confirmed / refuted / inconclusive`
- 判定不只看状态码：**200 且正文含业务错误文本 → refuted**；payload 回显要匹配“必证信号”（如命令输出/文件内容/数据库报错特征），否则 inconclusive
- 与反思层联动：`inconclusive` 不计入确认，只记疑似；`refuted` 进 `rejected_strategies` 防重复

**效果**：报告从“200 就报”收敛为“有必证信号才报”，与三道验证关形成双保险。

### 故事 3：ThinkPHP + think-orm 反序列化链（讲“如何被系统性发现”）

- 源码审计给出：`/api/update` → `unserialize`；think-orm 2.0.61 版本 + `Model` 魔术方法清单（`__destruct/__toString/save` 等）
- 从 `Model::__destruct → lazySave → save → checkAllowFields → db() → name($name.$suffix)` 的**字符串拼接**触发 `__toString`，再到 `getJsonValue` 的 `$closure($value[$key], $value)` 闭包调用，构造出可控调用链
- 关键工程点：**payload 由确定性代码按目标框架结构生成**（反射拿属性、按序列化格式拼装），模型只负责“选择哪个 chain/参数”，不负责“背 payload”
- 验证：命令执行回显 → 写入标记文件 → HTTP 读回，三通道交叉证明 RCE

### 故事 4：Windows 沙箱与进程治理

- 终端后端从 tmux 切到**长驻 PowerShell 会话**（保留 CWD/环境变量），命令超时用 `taskkill` 强杀
- 后台服务治理：HTTP 探活 + 端口占用检查（沙箱里 `Get-NetTCPConnection` 不可用 → 用 `netstat -ano` 匹配 LISTENING），连续失败才重启，避免“抖动重启 → 端口占用 → 僵尸进程”
- 代码指纹 `code_fingerprint`（路径+大小+mtime 的 sha1）配合 `/health` 校验“线上跑的是不是最新代码”，杜绝“改了没生效”的调试幻觉

---

## 9. 三分钟口述稿

> “这个项目解决的是 LLM 做渗透测试的三个硬伤。
> 第一是**幻觉**：模型会编造漏洞和 payload。我的做法是把事实交给代码——源码审计解析出 controller/action/sink，HTTP 响应回传指纹，payload 手册从知识库确定性注入，模型只能引用事实，不能凭印象编。
> 第二是**误报**：候选漏洞要过三道关——三路独立证伪者投票（有罪推定，异常算否）、机器字段校验、payload 复现协议，只有 L1/L2 置信度才上报告。
> 第三是**不收敛**：长任务用 LangGraph 状态图组织成规划-执行-反思循环，任务带依赖 DAG，工具参数指纹硬去重，方向停滞自动换向；上下文用结构化工作记忆 + LLM 压缩，三十轮也不丢资产。
> 工程上是 3.8 万行、123 个模块、千级测试、12 家模型 Provider、Windows/Linux 双平台，还有 eval 框架做成功率/误报/token 的回归评测。
> 最有成就感的一次：在一个 ThinkPHP + think-orm 的靶场上，从源码审计发现未鉴权接口泄露凭据，到构造反序列化 POP 链拿到命令执行、读出 flag，整条链路是被机制系统性打通而不是碰运气。”

---

## 10. 八分钟讲稿提纲

1. **背景（1 分钟）**：渗透测试的重复劳动、专家依赖；LLM Agent 的三个坑
2. **架构（2 分钟）**：PFR 循环 + 6 节点 + 状态模型；规划层的威胁建模/任务 DAG/预扫种子
3. **事实层（1.5 分钟）**：源码审计、HTTP 指纹、知识确定性注入——为什么这是防幻觉的根本
4. **验证层（1.5 分钟）**：三道关的具体机制 + confirm 工具三态 + 误报治理例子
5. **上下文与收敛（1 分钟）**：结构化记忆、压缩、去重、防沉迷
6. **工程化（0.5 分钟）**：测试、eval、指纹、跨平台
7. **成果与反思（0.5 分钟）**：靶场链路 + 不足（自主性、成本、覆盖面）

---

## 11. 高频追问 Q&A

**Q1：为什么不直接用 ReAct / AutoGPT？**
A：长任务上 ReAct 没有显式计划，容易漂移和重复；没有事实层会幻觉；没有验证层会误报。PFR 是显式控制流：计划可审、任务可依赖、反思可换向，节点可单测。

**Q2：误报到底怎么量化？**
A：eval 框架跑固定靶场集、重复 N 次，统计“报告漏洞数 vs 真实漏洞数”的误报率；仓库里已有 baseline/focus 多轮结果对比（`eval/results/*.md`）。机制上靠 L1/L2 门控 + 三道关。

**Q3：上下文怎么控？30 轮对话不会爆吗？**
A：事实进结构化状态不进消息；消息由压缩器摘要；工具结果只留指纹/片段；知识按块懒加载；同方向检索结果缓存。所以 30 轮后仍然“记得”资产面板，而不是记得每段原始输出。

**Q4：LLM 输出的 JSON 不稳定怎么办？**
A：结构化输出契约 + 解析容错/修复重试；关键字段（任务依赖、EP 编号）服务端校验；工具调用用显式签名工厂（MetaToolExecutor 按函数签名过滤参数），不用 `**kwargs`，避免模型乱塞参数。

**Q5：为什么用 LangGraph 而不是自研编排？**
A：状态图原生支持条件边、检查点、暂停恢复（pause 节点等人工回答），还能 `astream` 出事件给 UI 做实时时间线；节点是纯函数式方法，可测试。

**Q6：多 Agent 怎么协作、会不会互相甩锅？**
A：角色隔离 + 职责固定：Verifier 只裁决不生产、Reporter 只写报告不裁决；Orchestrator 统一调度；子 Agent 结果只回结论不回过程；复现协议由编排器用 MetaExecutor 重放，不依赖任何 Agent 的“记忆”。

**Q7：怎么保证可复现？**
A：Finding 带证据卡（请求/响应原文、payload、时间、代码指纹）；复现协议重放 payload 并比对硬证据；`code_fingerprint` 记录评测时的代码版本。

**Q8：卡住了怎么办？**
A：pause 节点原地挂起，向用户提问（缺凭据/缺参数/范围确认），超时兜底转 summary；不打断 run、不重启流程。

**Q9：沙箱真的安全吗？**
A：服务只监听回环 + CHAT_TOKEN/Origin 校验；Python 沙箱限制 globals + `_SafeSocket`；命令超时强杀；这是“授权测试工具”的定位，不是多租户 SaaS。

**Q10：成本怎么样？**
A：角色模型隔离（裁决/报告/快模型分开）；工具结果压缩；同质任务指纹去重跳过执行；知识懒加载；预算台账（`budget.py`）控制单次 run 的调用上限。

**Q11：如何扩展新的漏洞方向/新工具？**
A：方向目录（17 子方向）注册表 + 场景 YAML + CWE 清单 + skill 手册 + confirm 工具工厂，新增方向是“加配置 + 加确认器 + 加手册”，不动主循环。

**Q12：最难的 bug 是什么？**
A：曾出现“复放闭环完全不触发”，日志静默为空——层层排查发现审计输出缺 path、正则匹配失败、forced 计数永远是 0。修复方式是把“审计发现→复放”做成一等公民的数据结构（endpoint 对象），而不是字符串拼接。

**Q13：和 Xray / Burp AI 的区别？**
A：扫描器是规则驱动，覆盖确定但不会“多步利用”；本项目的价值在规划+验证+知识闭环，能做“发现→组合→验证”的多步链路，且验证协议让它不是“黑盒报洞”。

**Q14：合规边界？**
A：README 明确仅授权测试；Agent 有 scope 校验（目标域/端口）；Web 服务默认回环 + token。

**Q15：这个项目你最大的收获？**
A：把“安全专家的方法论”翻译成可执行、可验证、可回归的工程结构——LLM 负责决策，代码负责事实，验证负责结论。

---

## 12. 不足与演进方向（面试官爱问，主动说显得成熟）

1. **自主性仍有上限**：复杂链路的“最后一公里”（如特定框架 POP 链的参数细节）仍依赖确定性代码，LLM 主要负责选择与组合
2. **成本与延迟**：多 Agent 投票 + 复现协议使单轮成本偏高，需要按目标价值做预算分级（已在 `budget.py` 起步）
3. **覆盖面**：目前 web + ai-llm 17 子方向，二进制/云原生/内网横向尚未覆盖
4. **评测集规模**：本地靶场数量有限，误报率统计的置信度还需扩大样本
5. **可解释性**：报告已分级，但“为什么排除某个方向”的证据链还可以更结构化

---

## 附录 A：一页纸 Cheat Sheet（面试前 5 分钟速览）

- 三个问题：幻觉 / 上下文 / 误报 → 三套机制：事实层 / 结构化记忆+压缩 / 三道验证关
- 六个节点：planner → executors → reflector →（continue/compress/summarize/pause）
- 三道关：3 路证伪投票（温度 0.1/0.25/0.4，有罪推定）→ 机器校验 → 复现协议；L1/L2 才上报
- 三个事实源：源码审计（controller/action/sink）、HTTP 指纹、知识库确定性注入
- 规模：3.85 万行 / 123 模块 / 30+ 工具 / 千级测试 / 12 Provider / Win+Linux
- 一个战例：ThinkPHP 6.1.4 + think-orm 2.0.61 → 未鉴权接口泄露凭据 → `/api/update` 反序列化 → POP 链 RCE → 读 flag
- 四个故事：复放闭环、confirm 误报治理、反序列化链、Windows 进程治理


