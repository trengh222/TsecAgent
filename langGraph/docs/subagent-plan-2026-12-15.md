# 子代理体系方案：固定内置专家 + 运行时技能代理（2026-12-15）

## 0. 目标

在现有 9 个固定子代理（recon / source / auth / file / access / injection / client / deser / validator）
的基础上：

1. 为常见主流漏洞补齐**固定内置子代理**；
2. 新增**代码审计**与 **RCE** 两个能引出其它漏洞并继续利用的固定代理；
3. 其余长尾漏洞参考 Strix：由 root 运行时创建代理并**注入技能提示词**（动态技能代理）。

原则：**内置代理 = 确定性、多步链路、有专用工具/预算的执行者；动态代理 = 知识增强的通用执行者**。
不把每个漏洞都做成内置代理，也不让动态代理重复内置代理已经覆盖的确定性链路。

## 1. 判定标准

### 做内置代理的条件（满足任意两条即可）
- 有多步状态链或专用工具（如 deser：确证 → gadget_scan → payload → flag）；
- 能产出/消费结构化交接（handoff）给其它代理（code_audit、rce、upload→rce）；
- 高频、高价值，需要稳定回归评测；
- 需要严格预算、写闸门、阶段控制。

### 做动态技能代理的场景
- 长尾/低频/知识密集：business_logic、race_conditions、mass_assignment、prototype_pollution、
  http_request_smuggling、cache_poisoning、cors、graphql、websocket、oauth、llm 应用等；
- 工作主要是知识 + 通用工具（http_request / execute_python / 可选 confirm_*）；
- 需要 root 按现场情况组合知识。

## 2. 目标名册

### A. 支撑类（内置）
| 代理 | 职责 | 工具 |
|---|---|---|
| recon | 资产、接口面枚举（保留） | http_request, http_surface |
| source | 源码获取/解包/清单（保留） | execute_python |
| auth | 登录、会话；扩展 JWT 确认（`confirm_jwt` 已存在） | login_session, http_request, confirm_jwt |
| validator | 证据确认/去重（保留） | http_request |

### B. 主流漏洞（内置）
现有保留：`file`（文件读取+上传）、`access`（IDOR）、`client`（XSS/开放重定向）、
`deser`（反序列化 + gadget 升级）。

`injection` 目前把 sqli/ssti/ssrf/xxe/cmdi 五种工具放在一个代理里，plan 只是按信号分派。
建议拆成独立代理（工具/流程确实不同），并保留 `injection` 作为兼容别名：

| 新代理 | 工具 | 典型链路 |
|---|---|---|
| sqli | confirm_sqli | 报错/布尔/时间确认 → 数据提取 |
| ssti | confirm_ssti | 模板求值确认 → 交 rce 升级 |
| ssrf | confirm_ssrf | 回连/内网/metadata 探测 |
| xxe | confirm_xxe | 外部实体/文件读取/OOB |
| file | confirm_file_read, confirm_upload | 路径读取/上传；上传 webshell 交 rce |
| access | confirm_idor | 越权对比 |
| client | confirm_xss, confirm_redirect | 回显/反射验证 |
| deser | confirm_deser, gadget_scan | 反序列化链（保留） |

### C. 元能力代理（内置，新）
| 代理 | 职责 | 输入 | 输出 |
|---|---|---|---|
| code_audit | 源码审计：入口 → 数据源 → 危险汇，产出待确认线索 | planner.tree / source_audit / 下载的源码 | audit 候选 + handoff |
| rce | 命令/代码执行**汇聚与升级**：cmdi、ssti、deser gadget、上传 webshell、audit 的 exec sink | handoff / 已确认证据 | 命令执行 → flag/artifact |

code_audit 只产出**候选**（不把审计线索标 CONFIRMED），由对应专家或 rce 去确认。

### D. 动态技能代理（运行时）
- root 通过 `spawn_agent(agent=<自由名>, goal=..., skills=[...], steps=[...])` 创建，没有固定名册；
- 技能来自 `deepagent/subagent_skills/<category>/<name>.md`（frontmatter：`name` / `description` /
  可选 `tools`），最多 5 个，未知名称报错并列出可用清单；
- root 提示词里给**目录**（名字 + 一句话描述），不是全文；
- 动态代理工具集 = 全局白名单（http_request、execute_python、只读工具）+ 技能声明可选的
  confirm_*；**禁止** spawn_agent / finish_scan / 写类工具；
- 需要 LLM 规划，不能只有确定性 planner（否则 goal 文本不生效）。

## 3. 对 Strix 的改进点

| 点 | Strix | 我们的方案 |
|---|---|---|
| skills→tools | 不绑定，工具对所有代理相同；`select_tools` 只是外部扩展点 | 技能可声明 `tools`，叠加全局白名单，动态代理不能越界 |
| 代理间协作 | send_message_to_agent / view_agent_graph | 保留 GoalSpec 状态与 wait；新增 **handoff 总线**（结构化线索含目标/参数/文件/行号） |
| 覆盖控制 | coverage ledger | **复用 + 扩展**：记录 (vuln_class, target, param) 已测/候选/确认，防止 root 重复 spawn |
| 预算 | max_turns + effort | 沿用 GoalSpec attempts≤2、spawn 配额；动态代理加 max_rounds/max_steps/LLM 成本，`AGENT_DYNAMIC=0` 可关 |
| 安全 | 通用工具 | 全部任务仍走 executor 写闸门、store_dirty 冻结、scope 校验；动态代理不直接持有发包绕过 |
| 提示词 | 静态内容 | 技能文件不得写死靶场名/flag 路径（与 gadget.py 去写死一致） |

## 4. 数据模型与接口

### PlannerContext 新字段
- `handoffs: List[Dict[str, Any]]`（见 §5）
- `coverage: Dict[str, Any]`（可选，类→状态）
- `agent_skills: Dict[str, List[str]]`（每个代理的技能名）+ `agent_spawn_queue` 条目带 `skills`
- `code_audit`（或复用 source_audit 结构 + 新字段）

### GoalSpec (`specs.py`)
新增字段：`kind: "builtin" | "dynamic"`、`skills: List[str]`；旧 spec 默认 `kind="builtin"`、`skills=[]`。

### Orchestrator
- `BUILTIN_AGENTS: Dict[str, Type[BaseAgent]]`（含 `injection` 别名映射）；
- `agent_for(name, *, skills=None)`：内置优先；未知且带 skills → 动态 `SkillAgent`（按 name 缓存）；
  未知且无 skills → 返回 None，`spawn_agent` 返回可用清单错误（不再静默丢弃，见 dispatch.py:172）。

### spawn_agent
签名扩展为 `(agent="deser", goal="", steps=None, success="", parent="", skills=None)`；
`handle()` 透传 skills。新增 `list_subagent_skills` 编排工具（executor 拦截，`_ROOT_ORCH_ALLOW` 加白）。

### dispatch.py
`_spawns()` 保留条目里的 skills；执行前 `orch.agent_for(name, skills=skills)`；
spec 照旧 start/finish；动态代理结果同样回写 `agent_sessions`。

### 动态 SkillAgent
- `deepagent/subagents/skill_agent.py`：`SkillAgent(BaseAgent)`；
- 技能注入：system prompt（该子代理专属，不是 root）加载 marker 正文；
- planner：复用主图 LLM（`graph_support._llm_invoke_with_retry`，需把 llm 透传给 Orchestrator）
  输出结构化任务列表；无 LLM 时只能执行 root 给的 steps；
- 运行时复用 `AgentSession`、`run()` 循环、`_explicit_steps`。

## 5. Handoff 协议

字段：
```
{
  "id": "H1",
  "from": "code_audit|sqli|deser|upload|...",
  "to": "rce|deser|sqli|file|...",       # 建议目标内置代理，或留空由 root 决定动态代理
  "vuln_class": "rce|deser|sqli|ssrf|xxe|file_read|upload|ssti|cmdi",
  "target": "http://host:port",
  "url": "/api/list", "method": "GET|POST", "param": "data",
  "file": "app/controller/Api.php", "line": 42, "sink": "unserialize",
  "source": "request body serialize",
  "evidence": "...",
  "status": "pending|scheduled|done|refuted",
  "payload_hint": "...",
}
```
- 去重键：`vuln_class|target|url|param|file:line`；
- `chain.vuln_advance_tasks` 消费 pending handoff，映射到目标代理任务；
  done/refuted 后更新状态，避免重复；
- code_audit 的 sink → 代理映射：
  - eval/system/exec/shell_exec/proc_open → rce
  - unserialize / readObject / pickle.loads / yaml.load → deser
  - SQL 拼接 → sqli
  - include/require/file_get_contents 路径 → file
  - move_uploaded_file / 上传 → file → (webshell) rce
  - curl/file_get_contents 用户 URL → ssrf
  - XML 解析 → xxe
  - 模板渲染 → ssti
- code_audit 命中写入 handoff（pending），不直接产生 CONFIRMED finding。

## 6. code_audit 与 rce 细节

### code_audit
- 输入：`planner.tree`/`source_audit` 的源码目录；没有时由 source agent 先下载；
- 静态扫描（新模块 `deepagent/audit.py`，新工具 `code_audit_scan`，模式同 `gadget_scan`）：
  - 语言识别（composer.json / package.json / pom.xml / requirements.txt）；
  - PHP/Python/Java/JS 危险汇正则 + 行号 + 上下文；
  - 数据源（`$_GET/$_POST/$_REQUEST`、flask request.args、express req.query 等）匹配；
  - 路由/控制器到 handler 的路径提示（ThinkPHP controller/method、Flask route、Express router）；
  - 依赖文件清单（可复用 gadget 的 deps 逻辑）；
- 输出候选：`{id, vuln_class, file, line, sink, source, route_hint, confidence, suggested_agent}`
- 首版语言建议 PHP + Python（覆盖现有靶场），Java/JS 随后；
- `_after_result` 收到结果后写 handoffs（pending）。

### rce
- 入口：`confirm_cmdi` 结果；ssti 已求值/可 rce；deser confirmed 且 gadget payload 可执行命令；
  上传 webshell；code_audit 的 exec sink handoff；
- 链路：
  1. 选原始点（若未确认先 `confirm_cmdi`/对应 confirm）；
  2. 发标记命令（`id; echo <tok>`）确认回显含 tok；
  3. 执行取证命令（`cat /flag`、`env`、`ls`），拿 artifact；
  4. 写 CONFIRMED finding + artifact；
- 不重复 gadget 扫描/反序列化验证，只消费其结果；
- 预算：单点尝试上限（如 3 次命令），盲执行时改用文件写/回连（后续）。

## 7. 落地文件

| 文件 | 改动 |
|---|---|
| `deepagent/subagents/orchestrator.py` | 内置注册表统一、`agent_for(name, skills=None)`、动态缓存 |
| `deepagent/subagents/injection.py` | 拆出 sqli/ssrf/xxe/ssti；injection 兼容别名 |
| `deepagent/subagents/sqli.py` `ssrf.py` `xxe.py` `ssti.py` | 新内置代理（从 injection 拆） |
| `deepagent/subagents/auth.py` | 加 `confirm_jwt` |
| `deepagent/subagents/code_audit.py` | 新；消费 `code_audit_scan`，写 handoff |
| `deepagent/subagents/rce.py` | 新；消费 handoff，升级执行 |
| `deepagent/subagents/skill_agent.py` | 新；动态代理 + LLM 规划 |
| `deepagent/subagents/skill_registry.py` | 新；技能加载/校验/目录清单（≤5、unknown 报错） |
| `deepagent/subagents/specs.py` | GoalSpec 加 `kind`/`skills` |
| `deepagent/subagents/orchestrator_tools.py` | spawn 增 skills；`list_subagent_skills` 工具；去重键含 skills |
| `deepagent/subagents/dispatch.py` | 传 skills；动态 resolver；unknown 错误透传 |
| `deepagent/subagents/base.py` | 可选 llm 注入 |
| `deepagent/chain.py` | handoff 调度；`vuln_advance_tasks` 扩展映射 |
| `deepagent/context.py` | `handoffs`、`agent_skills` 等字段 |
| `deepagent/audit.py` | 新；静态审计扫描（工具 `code_audit_scan`） |
| `deepagent/nodes/executor.py` | 拦截 `list_subagent_skills`；ingest code_audit 结果 |
| `deepagent/nodes/planner.py` | 工具说明 + 技能目录提示词 |
| `deepagent/chat_server.py` / `run_agent.py` | 注册 `code_audit_scan`（若新增）与编排工具 |
| `deepagent/subagent_skills/**/*.md` | 动态代理技能库（每类一份，含 frontmatter tools） |
| `tests/test_skill_agent.py` 等 | 新测试 |

## 8. 分期与验收

| 阶段 | 内容 | 估时 | 验收 |
|---|---|---|---|
| P0 | 技能注册表 + GoalSpec skills/kind + handoffs 字段 + 约定 | 0.5 天 | 目录列出、≤5 校验、未知报错测试 |
| P1 | `SkillAgent` + LLM 规划 + 步骤兜底 + Orchestrator 动态解析 + spawn skills + 工具白名单 | 1–1.5 天 | root 能 spawn 任意名字带技能代理并跑 ≥1 轮；越权工具被拒；结果回写 GoalSpec |
| P2 | injection 拆分为 sqli/ssrf/xxe/ssti、新增 rce、auth 加 JWT、别名兼容、chain 映射 | 1 天 | 全量测试绿；旧 injection 别名可用 |
| P3 | code_audit：audit.py 扫描、工具、代理、handoff 映射 | 1–1.5 天 | 本地 fixture 出候选 + file:line + 路由到对应代理；不产生误判 CONFIRMED |
| P4 | rce：handoff 汇聚 + 确认→执行→flag 链路 | 1 天 | 本机靶场（deser/cmdi）拿到 flag；预算与写闸门生效 |
| P5 | 本地靶场/评测用例、文档、全量回归 | 0.5–1 天 | eval scorecard 与 1229+ 测试全绿 |

总计约 5–6.5 天。

## 9. 风险与注意

- **避免代理爆炸/重复**：内置只放有专用工具与链路的；长尾走动态代理。
- **goal 文本对内置确定性 planner 无效**：root 必须给 `steps` 或等待前置产出，否则出现
  `no_plan`（现有 orchestrator_tools.py:116-118 已在 advisory 中提示）。
- **动态代理 LLM 成本**：按 eval 的 cost 记录观察；默认小步数、可关闭。
- **安全**：动态代理不持 spawn/finish 工具；所有请求过 scope、写闸门、store_dirty 冻结；
  目标响应内容视为不可信，防止响应内注入指令污染技能代理。
- **兼容**：`spawn_agent` 未知名从“静默丢弃”改为“报错+可用清单”；`injection` 名称保留别名。
- **评测稳定性**：chanzhi 存在偶发失败，新增能力上线前应先跑 repeat，避免把波动误判为收益。


## 10. 实施结果（2026-12-15 落地）

按用户四项决策实现并合入：
1. 动态代理走 LLM（`SkillAgent.aplan`，默认开启，`AGENT_DYNAMIC=0` 关闭；无 LLM 时安全返回 no_plan）；
2. injection 作为初始代理，按 param_diffs 的 sql/ssti/ssrf/xxe 信号派生对应孙子代理（GoalSpec + spawn 队列，同轮续跑）；cmdi/RCE 不在此族内；
3. code_audit 覆盖 PHP+Python：`deepagent/audit.py` + `code_audit_scan` 工具 + `CodeAuditAgent`，候选写 handoffs（file/line/sink/vuln_class/to）；
4. root 编排模式（`AGENT_ROOT_ORCHESTRATOR=1`）放行 `list_subagent_skills` 并拦截代码审计工具调用。

**RCE 独立化（按用户要求追加，2026-12-15）**：`RceAgent` 是独立的通用升级代理，加入 `Orchestrator` 默认列表，旧名 cmdi/command 经 `registry.canonical_name` 规范化到 rce；任何漏洞 confirmed（sqli/ssti/ssrf/xxe 由 `SignalAgent._after_result`，上传由 `FileAgent._after_result`，code_audit 的 command_exec sink 直接写）都能 `handoffs.escalate(to="rce")`；RceAgent 对 url+param 出 `confirm_cmdi`、对已落地 webshell 入口出 `webshell_exec`；chain 不再把 rce 别名映射到 confirm_cmdi、且 `handoff_tasks` 跳过 `to="rce"` 留给 RceAgent 消费。

新增测试：`tests/test_agent_dynamics.py`（含 RCE 独立化 6 例）；修改测试：`tests/test_subagents_contract.py` / `tests/test_subagents_extra.py`（InjectionAgent 不再自己产 confirm_*、Orchestrator 顺序含 rce）。
全量：**1256 passed in 36.90s**。
后续：动态技能代理的 LLM 端到端实测、AuthAgent JWT、纯源码 handoff 的 url 推导。

**收尾（2026-12-15）**：
- AuthAgent JWT：`confirm_jwt` 进 tools，`planner.jwt_tokens` 收集工具输出里的 JWT，产无会话的 `confirm_jwt(url, token, header/scheme, protected_url)`（`tests/test_auth_jwt.py` 7 例）。
- 纯源码 handoff 入口推导：`audit` 候选带 `param/method`，`code_audit` 写入 handoff，`handoffs.derive_endpoint` 按 `source_audit` 的 sinks/actions/deser 补全 url/method/param，供 `chain.handoff_tasks` 与 `RceAgent.plan` 使用（`tests/test_agent_dynamics.py` 增 6 例）。
- 动态代理 LLM 验证：`_tool_catalog` 兼容 `ToolGateway.signature`；`scripts/verify_dynamic_agent.py`、`scripts/verify_dynamic_dispatch.py` 真 LLM PASS（dispatch + 假工具）；`tests/test_agent_dynamics.py` 24 例。
- 全量：`python -m pytest tests -q` → **1270 passed in 49.88s**。
- 实流冒烟（28960，`AGENT_ROOT_ORCHESTRATOR=1`，FLOW_MAX_ITER=3）：root spawn recon/auth（无 skills），无 `skill_agent_plan`，3 轮 `rounds_exhausted` 无 artifact；动态代理的 root 主动选择尚待真流验证。
- 后续只剩：JWT 真实靶场端到端；真实靶场下 root 主动 spawn 动态代理的完整 flow；更多技能库。

**第二轮收尾（2026-12-15 17:30）**：
- 技能库扩到 16 个，新增关键词匹配与 planner 强制引导（`_dynamic_skill_force_hint`）；tests `test_agent_dynamics.py` 28 passed。
- root 主动 spawn 动态代理在 vulhub CVE-2017-14849（localhost:3000）真实 flow 验证通过（`spawn_agent agent=path-traversal skills=['path-traversal']` + `skill_agent_plan tasks=3`）。
- RCE 独立升级链本地靶场端到端 PASS（`scripts/verify_rce_chain.py`，`_labs/rce_cmdi_28970`）。
- JWT 弱校验链本地靶场端到端 PASS（`scripts/verify_jwt_chain.py`，`_labs/jwt_28980`）；顺带修复 HttpClient params 双编码 bug（`_normalize_param`）。
- 待办：评测编排模式对照、chanzhi 偶发失败（失败轮未调用 login_session/enumerate_actions/execute_python，确认文件读取无会话被拒）、可选 git 提交。
- 评测 repeat：`repeat-chanzhi-1215` 2/3 PASS（1 次 FAIL / 2 次 PASS，成本 0.48–0.70 CNY）；全量测试 **1275 passed in 35.98s**（一次偶发 73% 挂起重跑通过）。

**第三轮收尾：chanzhi 偶发失败修复（2026-12-15 18:50）**：
- `context.py` 新增 `chain_trials`（inconclusive 不再每轮重复）与 `forced_surface_session`；`chain.py` 新增 `_read_hint`（`login` 不再因含 `log` 被当 read 动作）。
- `executor._admin_page_ok` 拒绝登录页/密码框 200；新增 `_forced_surface_target`，真实会话变化后重新认证补测绘；`_landing_candidates`/`_forced_surface_url` 跳过 soft404 并优先真实动作页。
- executor 返回前用 `_merge_results_into_surface` 即时把本轮 admin 动作页并入 `planner.surface`，避免 pause/rounds_exhausted 后动作链接丢失。
- 新增 8 个回归测试；全量 **1286 passed in 38.18s**。chanzhi 评测 `surfacemerge-1215` 2/2 PASS、`surfacemerge3-1215` 3/3 PASS（均 goal_achieved 且拿到 artifact，2–3 轮），修复偶发失败。
- 编排模式对照（单次 `orch-1215`）：0/1 FAIL（417.1s/6 轮，root 主动派 path-traversal/file-inclusion/business-logic/crlf-injection/auth 等动态代理，但未触发 cred_spray/login_session，surface 6→9、param_hunt candidates=0、0 confirmed）；对照默认模式 5/5 PASS，后续优化编排模式的认证链路与预算分配。

**第四轮收尾：编排模式确定性任务放行（2026-12-16）**：
- `_origin` 任务来源标记：`planner` 中 LLM 任务标 `llm`，其余非 `llm` 任务在 intent gate 前统一标 `system`（含 round0 测绘、弱口令、参数猎取、链推进、强制确认/执行）；`executor._root_exec_blocked(tool, task=None)` 只放行 `_origin=="system"` 的确定性任务，root 的 LLM 自主发包仍按 `_ROOT_ORCH_ALLOW` 拦截。
- 新增测试 2 例；全量 **1288 passed in 35.45s**。
- 编排模式评测 `--only chanzhi-28935 --tag orchfix-1216`：**PASS**（203.7s / 2 轮 / q=1 / goal_achieved / artifact=Y / cost=0.4355）。日志 `cred_probe_injected` → `cred_spray_found` → `auth_surface_forced` → `param_hunt_injected` → `goal_achieved`；LLM 的 `cred_spray`/`http_request` 仍被 `root_exec_blocked` 拦下。结果：`eval/results/20261216-184134-orchfix-1216.json|.md`。

**第五轮收尾：技能库 21 个 + 工程整理（2026-12-16）**：
- 新增 5 个技能：`password-reset`、`host-header-injection`、`prototype-pollution`、`cache-deception`、`cloud-metadata`；技能库 16→21。
- `skill_registry.catalog()` 改按整行截断；planner 技能目录上限 900→1600 字符，避免 `path-traversal` 被截断；`test_agent_dynamics.py` 29 passed。
- 四份真实链路验证脚本重跑全部 PASS（JWT/RCE/动态代理规划/动态派发）。
- `.gitignore` 补充本地临时/解压产物忽略；分支 `feat/subagent-dynamics-2026-12-15` 提交 `efbd3a1`。
- 稳定性评测结果：chanzhi repeat5 **5/5 PASS**（170.9/136.7/112.1/107.3/123.9s，均 2 轮 goal_achieved+artifact）；frameworks-28940 **PASS**（92.1s / 2 轮 / framework_probe_done=Y）；pickle-28950 回归失败后修复并通过（见下）。

**第六轮收尾：Python pickle 回归修复（2026-12-16）**：
- 根因：`PythonExecutor.validate_security` 拦截 `import pickle`/`os.system`，LLM 构造 pickle 载荷被安全校验拒绝；`confirm_deser` 仅支持 PHP 序列化载荷；旧 PASS 依赖 `/api/items` 预置 flag 行，属脏靶场状态。
- 修复：`PythonExecutor.py` 增加 `deser_payload(expr)` 沙箱助手（只生成 `__reduce__=(eval,(expr,))` 的 base64 pickle 字节，不本地反序列化、不放开 `import pickle`/`os.system`），注入 `_create_safe_globals`；planner execute_python 工具描述与 prompt rule 7c 说明用法。
- 测试：`tests/test_autonomy_fixes.py::test_python_sandbox_deser_payload_helper`；全量 **1289 passed in 37.62s**。
- 验证：重启 pickle 靶场 + 服务（fp `4a2f3fa2df082155`），`--only pickle-28950 --tag picklefix-1216` **PASS**（161.0s / 3 轮 / q=2 / goal_achieved / artifact=Y / cost=0.2493，session `ev-pickle-28950-30202`，结果 `eval/results/20261216-190951-picklefix-1216.json|.md`）；planner 使用 `deser_payload("open('flag.txt').read()")` 投递，`/api/items` 读回 `NSSCTF{pickle-50d27ce0}`。
- 最终代码复验：chanzhi-28935 repeat2 **2/2 PASS**（224.6s、131.2s，均 2 轮 goal_achieved+artifact，结果 `eval/results/20261216-191821-final-1216.json|.md`）；frameworks-28940 **PASS**（172.8s/4 轮/q4/framework_probe_done=Y，结果 `eval/results/20261216-192304-final-1216.json|.md`）；picklefix-1216 **PASS**。

**第七轮收尾：编排模式显式 steps 与 pickle 复跑（2026-12-16）**：
- `deepagent/subagents/base.py` 新增 `_explicit_tool_allowed`：显式 steps（`source="goal_spec"`）可调用网关普通工具（如 deser 用 `execute_python`），编排类工具永久排除；自主 aplan 仍只允许代理自身工具；`orchestrator_tools.py` 代理预算 2→3、整场 6→8。
- `planner.py` 编排提示补充：禁止占位符、生成→提交→回读写进同一个 `execute_python`、提交编码必须沿用证据（JSON 200/form 400 时必须 `json={'data': p}`）、列表接口 `200 []` 即存在、flag 文件名以源码/证据为准；`chat_server.py`/`run_agent.py` 同步 spawn 描述。新增/更新测试后全量 **1291 passed in 44.67s**。
- 编排模式评测：`orch-frameworks-1216` PASS（101.2s/2 轮/q1/framework_probe_done=Y，`eval/results/20261216-194923-orch-frameworks-1216.json|.md`）；`orch-pickle-fix-1216` FAIL（331.7s/6 轮）、`orch-pickle-fix2-1216` FAIL（391.1s/6 轮，子代理按 form 提交被 400 invalid json 拒绝）、`orch-pickle-fix3-1216` **PASS**（132.9s/2 轮/q1/goal_achieved/artifact=Y/cost=0.1812，`eval/results/20261216-201110-orch-pickle-fix3-1216.json|.md`）。
- 说明：`pickle-28950` 旧 PASS 依赖 `/api/items` 中预置 flag 行，属脏靶场状态；本轮重置 STORE 后亦通过，确认 `deser_payload` 链路真实可用。
