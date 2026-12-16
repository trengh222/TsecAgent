# 多子代理架构改造方案

日期：2026-12-12
范围：`langGraph/deepagent/`（97 个 Python 文件，约 41,400 行）
目标：从“单 planner 大循环 + 提示堆叠”改为“编排器 + 领域子代理 + 独立验证”，让每种漏洞有专门的执行者、上下文和判据。

---

## 1. 现状与问题（有数据）

### 1.1 单点过大

| 文件 | 行数 | 职责 |
|---|---|---|
| `deepagent/chat_server.py` | 4,360 | WS/HTTP + 会话 + 工具装配 + 提示拼装 |
| `deepagent/graph_support.py` | 3,239 | LLM 调用 + 预扫 + 提示 + 工具 + 会话 |
| `deepagent/nodes/planner.py` | 3,041 | 规划 + 链推进 + 覆盖 + 提问 + 提示装配 |
| `deepagent/nodes/executor.py` | 2,231 | 波次执行 + 工具特判 + 链推进 + 确证入账 |
| `deepagent/nodes/reflector.py` | 1,395 | 反思 + 收敛 + 假设更新 |
| `deepagent/agents.py` | 1,352 | 报告/验证（LLM） |

一个 planner 同时负责：侦察规划、利用链推进、工具选择、预算分配、提问决策、覆盖账本。上下文被 20+ 段提示挤满（实测 `planner_hint_sizes` 约 10.5k 字符），真正关键的一段（链视图 191–238 字符）只占 2%。

### 1.2 用“确定性特判”补分工

这些逻辑本质上是“某个领域代理该做的事”，现在塞在 planner/executor 里：

- `planner._force_unauth_tasks`（未鉴权入口）
- `planner._force_confirm_tasks` / `_probe_confirm_bindings`（差异→确证）
- `planner._deser_chain_tasks`（存储型反序列化两阶段）
- `planner._sink_tasks` / `_coverage_gap_text`
- `executor._post_auth_probe`（登录后探测）
- `executor._auto_advance_chain`（链自动推进）
- `executor._login_with_leaked_creds`（泄露口令登录）
- `executor._shape_gate`（重复形状抑制）

每一段都是为某个场景打的补丁，互相不知道对方存在，执行顺序靠插入位置。

### 1.3 已暴露的后果（22611 实测）

- planner 自己生成了正确用例 `A08-3：用 think\model\Pivot + withAttr 构造 POP 链`，但 6 轮里它一直 `pending`——轮次被 SQLi 探测和 `confirm_file_read` 占用；
- 写入→触发跑了（`POST /api/update 200` → `GET /api/list 500`），但**没有基线对比**，无法判定是否触发成功；
- 触发端 `/api/list` 基线就是 500，agent 继续在它上面做 SQLi/fuzz，浪费 2 轮；
- 自服务问题（“读 Api.php 确认字段”）被拿去问用户，导致 `blocked_partial`。

### 1.4 结论

问题不在模型能力，在**没有职责边界**：一个模型既要“发现”，又要“选择工具”，还要“决定覆盖优先级”，最后被自己的提示淹没。多子代理要解决的是这个结构问题，而不是换更强的模型。

---

## 2. 目标架构

```
                       ┌──────────────────────────┐
                       │      Orchestrator        │  只派单，不调工具
                       │  按覆盖缺口/证据分配任务   │
                       └────────────┬─────────────┘
                                    │ TaskSpec
     ┌──────────────┬───────────────┼────────────────┬──────────────┐
     ▼              ▼               ▼                ▼              ▼
 ReconAgent    SourceAgent      AuthAgent        DeserAgent    InjectionAgent
 端口/指纹      源码获取+审计     登录口/凭据/会话   反序列化        SQLi/CMDi/SSTI
 爬虫/JS/流量   → tree           → session        gadget 合成     XXE/SSRF
     │              │               │                │              │
     ├──────────────┴───────────────┴────────────────┴──────────────┤
     │                    FileAgent / AccessAgent / ClientAgent      │
     │                    LFI/上传/下载   IDOR/越权    XSS/重定向      │
     └────────────────────────────┬─────────────────────────────────┘
                                  ▼
                         ValidatorAgent（独立复现）
                         confirm_* + 基线 + 请求级重放
                                  ▼
                         ReporterAgent（报告门禁）
```

### 2.1 共享服务（不是代理）

| 服务 | 职责 | 现有代码 |
|---|---|---|
| ToolGateway | 工具注册/参数校验/超时/缓存/去重/沙箱 | 从 `chat_server._build_tools` + `executor` 抽出 |
| FactStore / TreeStore | 事实层、源码树、会话状态 | `caido_facts.py`、`tree.py`、`session_state.py` |
| CoverageLedger | 五态覆盖（reported/ruled_out/…） | `coverage_ledger.py` |
| Budget | 轮次/工具/token/时长 | `budget.py` |
| FindingStore | 证据卡、状态、门禁 | `finding.py`、`evidence.py` |
| EventBus | 事件流/前端协议 | `event_log.py` + WS |
| LLM Router | 按 agent 选模型/温度/预算 | `graph_support` 里的调用层 |

### 2.2 每个代理的契约

```python
TaskSpec = {
  "id": "T-...", "agent": "deser", "target": "http://...",
  "entry": {"url": "...", "method": "POST", "params": ["data"]},
  "hypothesis": "字段 data 入库后会被 unserialize",
  "preconditions": ["登录会话", "写入点可写"],
  "expected": "触发端响应出现命令回显/长度变化",
  "budget": {"tools": 8, "seconds": 120},
}

AgentResult = {
  "status": "done|blocked|refuted|no_issue",
  "findings": [Finding...],          # 复用 finding.py
  "evidence": [EvidenceCard...],     # 复用 evidence.py
  "coverage": [{"key": "...", "state": "..."}],
  "artifacts": ["..."],
  "next": [TaskSpec...],             # 子代理可以建议后继，但不直接派给自己
}
```

编排器只做三件事：按覆盖缺口生成 TaskSpec、把结果写回 FindingStore/CoverageLedger、决定下一个代理。它不读源码、不发请求。

---

## 3. 重点改哪里

### 3.1 新增

```
deepagent/agents/
  base.py          # Agent 基类：run(TaskSpec) -> AgentResult；统一日志/预算
  orchestrator.py  # 派单、去重、收敛
  recon.py         # 端口/指纹/爬虫/JS/流量 → surface facts
  source.py        # 源码包获取 + audit → tree
  auth.py          # 登录口、凭据、会话验证、泄露口令登录
  deser.py         # 反序列化：确认 + gadget 合成 + 写入/触发
  injection.py     # SQLi/CMDi/SSTI/XXE/SSRF
  file.py          # LFI/上传/下载/穿越
  access.py        # IDOR/未授权/越权
  client.py        # XSS/重定向/CSRF
  validator.py     # 独立复现（confirm_* + 基线 + 重放）
  reporter.py      # 报告生成与门禁

deepagent/runtime/
  contracts.py     # TaskSpec/AgentResult/Event 定义
  tool_gateway.py  # 工具注册、schema、超时、缓存、去重
  event_bus.py     # 事件发布（复用 event_log + WS）
  task_queue.py    # 优先级队列（链用例优先于泛探测）
  budgets.py       # 每代理预算
```

### 3.2 改造

| 现有 | 改法 |
|---|---|
| `nodes/planner.py` | 保留“派单”函数；20+ 段提示拆成各 agent 的 prompt builder；删除领域特判 |
| `nodes/executor.py` | 波次执行移入 ToolGateway + agent runner；`_post_auth_probe`→AuthAgent；`_auto_advance_chain`→Deser/FileAgent |
| `graph_support.py` | 拆 `llm.py` / `recon.py` / `prompts/` / `session.py` |
| `chat_server.py` | 只留 HTTP/WS 与装配，目标 ≤1,500 行 |
| `redblue.py` | 变成 ValidatorAgent 的一个策略（请求级重放保留） |
| `agents.py` | Reporter/Verifier 接口保留，内部改为子代理 |
| `run_agent.py` | 与 `chat_server` 的双份工具装配合并到 ToolGateway |

### 3.3 保留（不要重写）

- `confirm.py`（12 个确证函数）——只补 `confirm_deser`；
- `finding.py` / `evidence.py` / `synthesizer.py`（证据与门禁）；
- `tree.py` / `source_audit.py` / `caido_facts.py` / `session_state.py`；
- `coverage_ledger.py` / `budget.py` / `metrics.py`（扩 per-agent 指标）；
- `report_md.py` / `report_export.py` / 前端协议 / 评测框架。

---

## 4. 需要摒弃或降级的代码

1. **单 planner 的万能提示装配**：`planner._assemble_hint_block` 里 20+ 段全部拼给一个模型。功能不删，改成“每个 agent 只拿自己需要的 3–5 段”，目标单代理提示 ≤4k 字符。
2. **planner 里的确定性注入**：`_force_unauth_tasks`、`_force_confirm_tasks`、`_probe_confirm_bindings`、`_deser_chain_tasks`、`_sink_tasks`——迁移为对应 agent 的计划模板后删除。迁移期保留开关 `AGENT_MODE=legacy`。
3. **executor 里的领域特判**：`_post_auth_probe`、`_auto_advance_chain`、`_login_with_leaked_creds`、`_shape_gate`——分别并入 Auth/Deser/File/ToolGateway。
4. **双份工具装配**：`chat_server._build_tools` 与 `run_agent._build_tools` 合并。
5. **重复的 `_confirm_tool` / `_inject_tool` 工厂**：统一由 ToolGateway 按签名生成。
6. **目标特判**：历史上出现过的 `www.zip`、`theme`、`/flag`、`downloadtheme` 硬编码已清理；新架构立规矩——任何目标特有字符串只允许出现在知识库 YAML / 技能文档，不允许进代码。
7. **`agents.py` 里的旧 Verifier 逻辑**：四轴 LLM 证伪保留为 Validator 的一个策略，但与请求级重放合并成一张 VerificationBundle（已有 `finding.combined_verdict`）。
8. **`web_search` 这类“注册了但没人用”的工具**：ToolGateway 统计 `never_used`，每轮报告；连续未用则从 agent 工具箱移除（保留按需加载）。

---

## 5. 迁移阶段与验收

| 阶段 | 内容 | 验收 |
|---|---|---|
| P0 | `contracts.py` + `ToolGateway` + `EventBus`，行为不变 | 1014 tests 绿；e2e 结果与现版本一致 |
| P1 | Orchestrator + ReconAgent + ValidatorAgent **影子模式**（旧 planner 仍主导，对比决策） | 影子决策差异 <30%；无回归 |
| P2 | SourceAgent + AuthAgent 接管源码审计/登录；删除 planner 对应注入 | 22591/22611 能自动拿到 tree 与会话 |
| P3 | **DeserAgent 垂直切片**（22611 首个）：`confirm_deser`（基线→写→回读→触发→对比）+ gadget 合成 | 22611 上能判定“是否触发”；成功则拿 flag |
| P4 | Injection/File/Access/Client 逐个接入 | 每个有专属 e2e 用例 |
| P5 | 旧 planner 降级为 fallback，默认 `AGENT_MODE=multi` | 三靶场 artifact rate ≥ legacy |

### 验收指标

- 每个靶场：是否拿到 artifact、用时、工具数、重复率；
- 每个 finding：从发现到确证的工具调用数（越少越好）；
- 每轮上下文 tokens（目标：单代理 ≤4k 字符提示）；
- 误报率：`refuted` 后重新尝试同一组合的次数；
- 覆盖：ruled_out 是否带证据。

---

## 6. 风险与对策

| 风险 | 对策 |
|---|---|
| LLM 调用变多 → 成本/延迟 | 确定性优先（source_audit/confirm_* 不调 LLM）；共享缓存；每代理预算上限 |
| 子代理重复劳动 | 去重键 `(vuln_type, origin+path, param)`；CoverageLedger 五态 |
| 协调开销 | Orchestrator 只派单，不参与执行；TaskSpec 结构化 |
| 回归 | P1 影子对比；`AGENT_MODE=legacy` 可一键回退 |
| 上下文仍然过大 | 每代理独立提示模板；技能 JIT 加载；facts 按需查询 |

---

## 7. 立即可做的三件事

1. **`runtime/contracts.py` + `tool_gateway.py`**（1–2 天）：先把工具入口收成一处，后面所有代理共用。
2. **`confirm_deser`**（半天）：解决 22611 “500 无法判定”的观测缺口；这是 DeserAgent 的前置。
3. **DeserAgent 垂直切片**（2–3 天）：只做反序列化一条线，端到端跑 22611；成功后再复制模式到其他漏洞类。

> 原则：先做“一个代理 + 一条链”的完整闭环，再横向复制。不要先搭空架子。


## P0 实施记录（2026-12-12 18:35–18:45）

落地文件：

- deepagent/runtime/contracts.py：TaskSpec（goal/tool/arguments/hypothesis/expected/preconditions/budget/source）、AgentResult（status/findings/evidence/coverage/next）、CoverageUpdate（五态校验）、Event。
- deepagent/runtime/tool_gateway.py：ToolGateway 统一注册/
ormalize（与 MetaToolExecutor._normalize_arguments 同语义、同别名表）/signature/subset/call/stats。
- deepagent/runtime/event_bus.py：EventBus 订阅、emit、环形历史、订阅者异常隔离、stats。
- deepagent/mcp/executors/meta_executor.py：__init__ 建 self.gateway = ToolGateway(tools, aliases=_ARG_ALIASES)；execute 改用 gateway.get/normalize 并记录成功/超时/异常/参数错误四类统计；self.tools 与 _normalize_arguments 保留兼容。

验证：

- 新增 	ests/test_runtime_p0.py 10 例（契约往返、归一/别名/缺参、**kwargs 兼容开关、调用统计、超时、事件总线、MetaExecutor 接入）。
- 全量 pytest tests -q --ignore=tests/test_ops_tools.py → **1024 passed in 32.52s**。
- 服务重启 p=7d4127b26eb98348，/health 200；本地 mock（8099）跑 low-p0smoke 2 轮正常结束，工具调用路径无回归。
- 已知 flake：	ests/test_caido_replay.py::test_send_raw_keeps_body_and_custom_headers 在整套并发下偶发失败，单跑通过（与本次改动无关，待单独排查）。

行为不变：引擎/决策逻辑未改，仅工具入口与统计收口。下一步 P1：Orchestrator + Recon/Validator 影子模式。


## P3 预备：confirm_deser（2026-12-12 18:50–19:00）

存储型反序列化的判据工具，解决 22611 上「写了、打了 500，但无法判定是否触发」的问题。

API：`confirm_deser(client, url, param="", *, write_url="", write_param="data", method="POST", session="", payload="", mode="object", marker="", timeout=20)`。

流程：读取端基线 → 写入序列化载荷（默认 `stdClass` 对象探针，带独有标记）→ 回读 → 对比。

判定：

| 观测 | 结论 |
|---|---|
| 读取响应含写入载荷的标记 | `confirmed`（数据被反序列化读取） |
| 读取响应含 `unserialize(`/`ErrorException`/`__PHP_Incomplete_Class` 等特征 | `confirmed` + `weak=True`（触发但未证明代码执行） |
| 仅写入响应回显标记 | `inconclusive`（只证明写入） |
| 写入后读取与基线一致 | `refuted` |
| 状态/长度变化但无标记无错误 | `inconclusive`（trigger_suspected） |

关键口径：**500 本身不是证据**；必须先取读取端基线，只有“基线 vs 回读”的差异或标记/错误特征才进结论。

验证：

- `tests/test_confirm_deser.py` 6 例（标记/错误特征/一致/仅变化/写入不可达/仅回显）通过。
- 本机起真实 HTTP mock（写入→存储→读取）用 `HttpClient` 跑通：`verdict=confirmed`、`evidence=写入载荷中的标记 MKLIVE1 出现在读取响应里（200/45B）`。
- 全量回归 **1030 passed**；服务重启 `fp=3c98206f4fe84028`。
- 线上 22611/22591 当前不可达，待恢复后用真实目标复测。


## P1 实施记录：Orchestrator + Recon/Validator 影子模式（2026-12-12）

### 新增文件

| 文件 | 作用 |
|---|---|
| `deepagent/subagents/base.py` | `BaseAgent`（`plan()` 只产计划、`handle()` 经 ToolGateway 执行单条任务）+ 状态取值/去重键工具 |
| `deepagent/subagents/recon.py` | ReconAgent：优先读审计树 `tree.next_tasks()`，无树时用 `surface.routes/entries` 兜底 |
| `deepagent/subagents/validator.py` | ValidatorAgent：对 `CONFIRMED/SURVIVED` 且无 `verification` 的 finding 排一次重放 |
| `deepagent/subagents/orchestrator.py` | 合并各代理计划、按 `(工具, 方法, 路径)` 去重、`dispatch()` 分发 |
| `deepagent/subagents/shadow.py` | 影子对账：`compare()` 算 legacy/shadow 重叠率，`record_shadow()` 写 `planner.shadow_stats` 并记 `shadow_plan` 日志 |

### 接线

- `deepagent/context.py`：`PlannerContext.shadow_stats`。
- `deepagent/nodes/planner.py`：任务定稿（`_force_unauth_tasks` 之后）调用 `shadow.record_shadow(self, state)`；异常只记 `shadow_record_failed`，不影响主流程。
- 开关：`AGENT_SHADOW=0` 关闭（默认开启，纯本地计算，不调 LLM/不发请求）。

### 验证

- `tests/test_agents_p1.py` 7 例（树计划、surface 兜底、validator 过滤、orchestrator 去重、shadow 对账、record 不改任务、gateway 执行）。
- 全量回归 **1037 passed**（50.79s）。
- 本机 mock（`_mock_lab.py 8099`）e2e `flow-p1shadow4`：日志 `shadow_recon_surface origin=http://127.0.0.1:8099 routes=9 tasks=3`、`shadow_plan ... shadow_tasks=3 overlap=3 overlap_rate=0.429`；主流程任务未被修改。
- 服务 fp `062320c3302d7011`。

### 下一阶段准入条件

P2（Source/Auth 接管）前需要：shadow 重叠率连续 3 轮 ≥0.5，且 `only_shadow` 中至少 1 条被证明是 legacy 漏掉的真实入口。


## P2 实施记录：Auth/Source 接管（只增不改，2026-12-12）

### 新增

| 文件 | 作用 |
|---|---|
| `deepagent/subagents/auth.py` | AuthAgent：`planner.credentials` 有凭据且 `auth_session` 为空时，产出一条 `login_session` 任务（用户/口令/登录 URL 取自最后一条凭据） |
| `deepagent/subagents/source.py` | SourceAgent：审计树里 `untested/unverified` 的 PHP sink → `execute_python` 调 `source_snippet(asset, file, line)` 读上下文 |
| `deepagent/subagents/takeover.py` | `merge_tasks()`：Orchestrator 计划**只增不改**并入 `state.current_tasks`，每轮 ≤2 条，同 `(工具,方法,路径)` 去重，同一任务累计尝试 ≥2 次后不再加；`AGENT_TAKEOVER=0` 关闭、`AGENT_TAKEOVER_LIMIT` 调上限 |
| `deepagent/context.py` | `PlannerContext.subagent_attempts` |
| `deepagent/nodes/planner.py` | 任务定稿后 `shadow.record_shadow()` → `takeover.merge_tasks()`；异常只记日志 |
| `tests/test_subagent_takeover.py` | 6 例（Auth 计划/无会话不排、Source 读 snippet、merge 去重/尝试上限/开关、Orchestrator 顺序） |

Orchestrator 默认代理顺序：`auth → source → recon → validator`。

### 验证

- 单测：`test_subagent_takeover.py` 6 例 + `test_agents_p1.py` 7 例通过。
- 全量回归 **1043 passed**（36.57s）。
- 本机 mock e2e `flow-p2takeover`（2 轮）：
  - `shadow_plan ... only_shadow=['http_request|GET|.../member/login', 'http_request|GET|.../admin'] overlap=1 shadow_tasks=3` —— 两条正是 legacy 计划没有的入口；
  - `subagent_takeover added=2 tasks=['http_request|GET|.../member/login', 'http_request|GET|.../admin']`；
  - 事件流 `tool_start desc='覆盖入口 http://127.0.0.1:8099/member/login'` 真实执行并 `200/219B`（表单字段 username/password 入库），证明接管任务进入执行而非只写计划。

### 边界

- 接管是加法：旧 planner 的 LLM 任务仍在，子代理只补它漏掉的入口/sink/登录，不会退回"纯确定性流程"。
- AuthAgent 只在 `auth_session` 为空时排登录；登录失败重试到 2 次上限停止。
- SourceAgent 需要审计树（`tree.load`）与 `assets[0].target`（源码包路径）；没有树时不产任务。


## P3 实施记录：DeserAgent（写入 → 触发两跳，2026-12-12）

### 新增

| 文件 | 作用 |
|---|---|
| `deepagent/subagents/deser.py` | `DeserAgent`：读 `tree.load(sid)`，用 `tree.stored_chain_step()` 取「写入边/触发边/字段」，产出一条 `confirm_deser` 任务；已有 `CONFIRMED/SURVIVED` 同类 finding 时不再排；日志 `deser_plan stage=write_trigger` |
| `deepagent/subagents/orchestrator.py` | 默认顺序改为 `auth → source → deser → recon → validator` |
| `tests/test_deser_agent.py` | 4 例（有链排任务/已确认不排/无树不排/编排顺序） |

判定交给工具侧 `confirm_deser`（基线 → 写入 → 回读 → 触发对比）：读取响应出现写入标记或反序列化错误特征才算 confirmed；只有状态/长度变化判 inconclusive——不把「写后 500」当证据（22611 的 `/api/list` 基线就是 500）。

### 验证

- `tests/test_deser_agent.py` 4 例 + `test_subagent_takeover.py` 6 例通过；全量 **1047 passed**（37.21s）。
- 端到端待靶场恢复：`node4.anna.nssnode.cn:22591` 当前 TCP 拒绝（ConnectionRefused），本机 8099 是 YzmCMS mock、无存储型 sink，因此本轮只到单测与接线验证。


## P4 补充：其余确定性代理（2026-12-12）

- 新增 deepagent/subagents/injection.py（sql/ssti/ssrf/xxe/cmdi 差异信号 → 对应 confirm_*；2026-12-15 起 injection 只派生 sqli/ssti/ssrf/xxe 子代理，cmdi/RCE 独立为 `rce` 代理）
- 新增 deepagent/subagents/client_side.py（xss/redirect 信号 → confirm_xss / confirm_redirect）
- 新增 deepagent/subagents/file.py（文件类参数 → confirm_file_read；表单文件字段 → confirm_upload）
- 新增 deepagent/subagents/access.py（id 类参数 + 已有 auth_session → confirm_idor）
- 输入信号：
odes/executor.py::_collect_param_diffs 新增 signal 键（sql/xss/redirect/ssti/ssrf/cmdi/file），由结果文本确定性判定，认不出为空。
- 默认编排：auth → deser → file → access → injection → client → source → recon → validator（共 9 个；Reporter 仍由 summarizer 承担；2026-12-15 起加入独立 rce 代理，共 10 个）。
- 测试：	ests/test_subagents_extra.py 6 例；全量 1056 passed；服务 fp 2cde4e49d7157bdd。
- 已知限制：接管名额默认 2 条/轮，只有排序靠前且能出计划的代理会进入执行；如需并行覆盖更多漏洞族，应提高 AGENT_TAKEOVER_LIMIT 或按轮轮换优先序。


## P5 子代理产出统计与归属（2026-12-12）

- 新增 deepagent/subagents/stats.py：ump(planner, agent, field) / snapshot / summary，字段 planned/executed/ok/confirmed。
- 写入点：	akeover.merge_tasks +planned；executor.run_one 入口 +executed、成功返回前 +ok；_ingest_confirm_findings 对 subagent 来源的 CONFIRMED 结果 +confirmed。
- 读取点：metrics.collect 新增 subagents 段（rows/total），
ender_md 输出「子代理（计划/执行/成功）」行，
ender_text 输出汇总一行；随 done 事件与报告度量段下发。
- PlannerContext 新增 subagent_stats 字段。
- 测试：	ests/test_subagent_stats.py 4 例（计数/非法字段/takeover 计数/指标呈现），全量 1063 passed。
- 说明：子代理任务仍由旧 executor 统一执行（结果经过现有证据/覆盖/确证入账），统计只做归属，不改变执行路径。


## P6 子代理运行时（2026-12-12）

- 新增 deepagent/subagents/runtime.py：execute(meta_executor, task, *, timeout, state)。
  - 任务 source=subagent 且 gent 存在、工具在 allowlist → 走 Orchestrator.dispatch → gent.handle() → AgentResult；
  - 回写 planner.subagent_results（最多 50 条），日志 subagent_result；
  - 代理不存在 / 工具不允许 / 派发异常 → 返回 None，executor 回退旧路径（日志 subagent_tool_not_allowed / subagent_dispatch_failed）。
- 
odes/executor.py 新增模块级 _route_execute()：替换 meta_executor.execute(task) 的三处调用（stateless/并发 lane、串行 lane、http_surface 重试），旧链的事实入库、覆盖账本、形状闸门、确证入账保持不变。
- 修复 Orchestrator.dispatch：takeover 并入的任务没有 goal 字段（只有 description），TaskSpec 必填 goal → 派发必然失败；改为按 description/代理名兜底。
- 测试：	ests/test_subagent_runtime.py 5 例（代理执行、工具越界、未知代理、旧路径回退、运行时异常回退），全量 1068 passed。
- 边界：执行结果仍由旧 executor 做证据/覆盖/入账；AgentResult.findings/coverage 尚未直接驱动账本更新；
econ/deser 之外的代理仍以计划为主。


### P6 补充：公平派发

- 	akeover.merge_tasks 默认上限 2→**3**（AGENT_TAKEOVER_LIMIT），同一代理每轮最多占 max(1, cap//2) 条。
- 原因：此前 auth 一有凭据就独占 2 个名额，deser/file/access/injection 等排在后面的代理永远轮不到。
- 测试：	ests/test_subagent_takeover.py::test_merge_fair_one_per_agent。


## P7 AgentResult 入账（2026-12-13）

- 新增 deepagent/subagents/ingest.py：pply_result(state, payload)。
  - coverage[] → planner.coverage_states（键 路径?参数，带 agent/source/evidence）；已有 
eported/ruled_out 的键不会被 
o_issue_found 覆盖；
  - indings[] → planner.findings（dict 存储，缺字段按 inding.from_vuln_dict 归一，默认 CANDIDATE/L3）。
- BaseAgent.handle() 现在会按执行结果生成 CoverageUpdate：confirm confirmed→reported、
efuted→ruled_out、其它成功 
o_issue_found、失败 
eeds_follow_up。
- 
untime._remember() 在回写 AgentResult 后调用 ingest，日志 subagent_ingest。
- 测试：	ests/test_subagent_ingest.py 5 例；全量 1077 passed。
- 修补：
oute_param_key 在「URL 无 query 且无 param」时返回空串，导致 recon 打 /admin 这类无参入口的覆盖记录丢失；ingest._key_of 现回退为 path-only 键，新增 2 例测试（共 7 例），全量 1079 passed。

## P8 root 下发 + 子代理独立（2026-12-13）

背景：22083 跑测中 `deser_plan` 到第 6 轮才出现，`rounds_exhausted` 时 `confirm_deser`
一次都没执行；写入→触发这类确定性任务被 root 的参数探测/文件读取挤到队尾。

### 变更

| 文件 | 变更 |
|---|---|
| `deepagent/subagents/dispatch.py` | 新增：`run_round(meta_executor, state)` 在每轮执行开始时，按 root 委托顺序让每个代理**自己跑完 plan**（独立循环、独立预算）；结果写回 `planner.subagent_results` 与覆盖账本 |
| `deepagent/nodes/executor.py` | `_executor_node` 开头先跑 `dispatch.run_round()`，结果并入本轮 `results`，随后才做参数猎取/root 任务 |
| `deepagent/nodes/planner.py` | plan JSON 新增 `delegate` 字段（如 `["deser","auth"]`）→ `planner.delegations`；独立模式下 `_deser_chain_tasks` 不再向 root 队列重复注入 |
| `deepagent/subagents/takeover.py` | 独立模式（默认）下 `merge_tasks()` 直接返回，避免同一任务被 root 和代理各跑一遍 |
| `deepagent/context.py` | `PlannerContext.delegations: List[str]` |

### 语义

- **root 下发**：planner 用 `delegate` 点名本轮要跑的代理；`dispatch` 按点名顺序优先，
  其余代理补位（有活才跑）。
- **子代理独立**：每个代理有自己的步骤预算（`AGENT_INDEPENDENT_STEPS`，默认 3）与总预算
  （`AGENT_INDEPENDENT_BUDGET`，默认 6）；代理在自己的循环里可连续执行多步，
  拿到 `confirmed` 立即停，不再由 root 决定它排第几。
- **回退**：`AGENT_INDEPENDENT=0` 恢复旧 takeover 行为。

### 测试

`tests/test_subagent_dispatch.py` 3 例（代理自跑多步、尝试上限、开关回退）；
与 `test_subagents_contract`/`test_subagent_runtime` 合计 12 passed。

### 待验证

22083 复跑：预期日志出现 `subagent_round agents=['deser', ...]` 且 `confirm_deser`
在第 2–3 轮执行，而不是第 6 轮。

## P9 二段式写脏防护（2026-12-14）

背景：存储型反序列化的“写入→回读”链接管了确证，但**确证本身可能写脏数据表**：早期一条
畸形 payload 或 planner 自排的 `/api/update` 就会让读取端永久 500，之后所有确证只能是
`baseline_error`。P8 的三道闸只拦“非 confirm 的写”，不拦 confirm 自己按预算试 gadget 时
写坏。

### 设计（两段式）

- **第一段（确证）**：只允许 `confirm_deser` 写，且写入形状必须是“完整行对象”（从基线字段
  构造），保证读取端可解析。
- **第二段（升级）**：`confirmed` 后按预算逐个试 gadget 候选；每次写入后立即用
  `_store_integrity(baseline, read)` 校验触发端——**基线原本可读、写后变 5xx 或 JSON 不再可
  解析**即判定 `store_damaged`。
- **熔断**：`planner.store_dirty=True`、`deser_write_budget=0`；执行期的写守卫、计划期的
  `_plan_write_gate`、deser 的 plan/escalation/confirm argv 全部转向“冻结写入、只用只读链”。

### 变更

| 文件 | 变更 |
|---|---|
| `deepagent/context.py` | 新增 `store_dirty`、`deser_confirmed`、`deser_write_budget`（默认 3）、`store_writes` |
| `deepagent/confirm.py` | 新增 `_store_integrity()`；`confirm_deser(..., freeze=False)` 冻结态在 preflight 前直接返回、不发写请求；写后 damage 附 `store_damaged`，无标记无错误但写坏 → `inconclusive/store_damaged` |
| `deepagent/nodes/executor.py` | 新增 `_note_store_health(planner, tool, out)`（damaged → `store_dirty`+预算归零；confirmed → `deser_confirmed`；write 行计数），在 `_ingest_confirm_findings` 拿到 dict 结果后调用；`_stored_sink_write_guard` 在 `store_dirty` 时返回冻结原因 |
| `deepagent/subagents/deser.py` | `plan` 在 `store_dirty` 时 `deser_plan_skip reason=store_dirty`；confirm argv 带 `freeze`；`_after_result` 见 `store_damaged` 立即熔断；`_escalation` 受 `deser_write_budget` 约束（`write_frozen`/`budget`） |
| `deepagent/nodes/planner.py` | `_plan_write_gate` 增 planner 形参，`store_dirty` 时丢弃所有非认证路径的写请求（`store_dirty_frozen`） |
| `deepagent/chat_server.py` / `deepagent/run_agent.py` | `confirm_deser` 工具签名透传 `freeze` |

### 语义

- **写入预算**：默认 3 次（`deser_write_budget`），只计 confirm 实际发出的写；预算耗尽即停，
  避免“无限试 payload”。
- **判定顺序**：标记回显 > 反序列化错误特征 > 仅长度/状态变化；写坏基线不改变“触发证据”的
  成立（错误特征本身就是强证据），但**必须**同时上报 `store_damaged` 供上层熔断。
- **暂停条件**：`store_dirty` 后同会话不再有任何存储型写入，`gadget_scan`/只读探针不受影响。

### 测试与验证

- 新增 `tests/test_store_integrity.py` 10 例：damage 判定（200→500、基线本身 500 不误判、
  JSON→HTML）、写坏返回 `store_damaged`、`freeze=True` 零写入、`_note_store_health` 熔断/
  confirmed/写计数、守卫拦截、计划期丢弃、`store_dirty` 时 deser plan 返回空。
- 全量 **1193 passed**（37.86s）。
- 端到端：新增本机 PHP 靶场 `_labs/php_deser_28960/`（`/api/users` 泄露凭据、`/api/login`
  建会话、`/api/list` 逐行 `unserialize`、`/api/update` 原样入库）与
  `scripts/verify_store_guard.py`：

  ```
  login 200 / baseline 200/244B
  干净 payload → confirmed，evidence=标记 MKguard01 出现在读取响应里（200/264B）
  garbage 写入 → 读取 500，store_damaged=True
  freeze=True → verdict=inconclusive，precondition=store_dirty_frozen，数据表哈希不变
  _note_store_health → store_dirty=True、预算 0；写守卫拦截 → RESULT: PASS
  ```

- 服务重启 `fp=edfc9b8c2ddb2d4c`。
- 远端靶场（24310/26209/27273/24706 等）当前全部不可达，故本轮用本机 PHP 靶场做执行层
  验证；真实目标恢复后应再跑一次 `_flow_run4.py` 观察 `store_dirty_detected` /
  `confirm_deser_frozen`。

## P10 链覆盖扩展 + P3 GoalSpec（2026-12-14）

### P3：goal → TaskSpec 生命周期

- 新增 `deepagent/subagents/specs.py`：`create/get/mark/start/finish/recover/summary/render`。
  spec 字段：`id/agent/goal/steps/success_criteria/status/attempts/parent/round/report/reason/next_hint`，
  状态 `pending/running/done/failed/blocked`，`MAX_ATTEMPTS=2`。
- `spawn_agent` 现在先生成 GoalSpec 再入队；同一 `(agent, goal)` 在 done/running 时复用结果，
  failed/blocked 且 `attempts<2` 时自动派生 `attempts+1`、`parent=旧 id`，第 3 次拒绝
  （`skipped=attempts_exhausted`）。`wait_agents`/`finish_scan` 返回 spec 列表与统计。
- `dispatch.run_round` 在代理执行前后 start/finish spec：有 CONFIRMED finding 或
  `output.verdict=="confirmed"` 记为 done，否则 failed（附 `loop.stop_reason` 与 report）。
- 测试 `tests/test_goal_specs.py`（9 例）：创建/状态/汇总、失败重派、attempts 上限、dispatch 收口。

### 链覆盖：从“只推文件读取/上传”扩到确定性确证

- `deepagent/chain.py` 新增 `vuln_advance_tasks(planner, goal="")`：把 `findings`/`confirmed_vulns`
  里的**未确认**漏洞类映射到 `confirm_sqli/confirm_ssrf/confirm_xxe/confirm_cmdi/confirm_ssti/
  confirm_idor/confirm_upload`；只在该类有 url（finding.url 或 surface 动作）且拿得到 session 时排；
  相对路径用目标 origin 补全；`chain_trials` 里 refuted/inconclusive 的 `url|param|` 跳过；每轮最多 2 条。
- Java 反序列化：没有源码构造器时不伪造 payload，只排 `gadget_scan(language="java")`（需
  `planner.gadget_scan_root` 已存在且未扫过）。
- `deepagent/gadget.py` 新增 `scan_java(root, limit, command)`：按文件名识别依赖（jar/pom/gradle 名
  含 commons-collections/fastjson/shiro/xstream 等），扫 `.java` 的 `class|interface` +
  `readObject|readResolve` → `Runtime.exec/ProcessBuilder/InitialContext/ScriptEngine` 等 sink；
  候选 `payload=""`、`language="java"`，附 `note` 说明需外部构造器；`scan(..., language="auto")`
  在“只有 .java 没有 .php”时自动走 Java。
- `DeserAgent._escalation` 只挑“有 payload 且非 java”的候选写入；全不可写时记
  `deser_escalate_skip reason=no_payload`。
- `gadget_scan` 工具签名加 `language`（chat_server/run_agent 两处透传）；`executor._ingest_gadget_scan`
  落 `java_files/language/deps`，planner 工具描述同步。

### 验证

- 新增 `tests/test_chain_vuln_advance.py` 11 例、`tests/test_gadget_java.py` 5 例；全量
  **1223 passed**（52.22s）。
- 说明：链覆盖只解决“已发现漏洞 → 下一步确定性确证”，入口发现仍由 root/子代理负责；
  Java 分支只给事实，不代表可直接利用。

### goal → TaskSpec：`steps` 通道（P3 收尾）

问题（§9.4 记录）：子代理是确定性 planner，`spawn_agent(goal=...)` 只把自由文本写进
`agent_goals`，不改变它生成的任务，于是编排模式常见 `no_plan` 空转。

做法：root 是链路里唯一的 LLM，让它把目标拆成**具体工具调用**，随 GoalSpec 一起下发。

- `spawn_agent` 新增 `steps`：`[{"tool": "execute_python", "arguments": {"code": "..."}},
  {"tool": "confirm_deser", "arguments": {...}}]`。`specs.normalize_steps()` 归一：
  带 `tool` 的保留 tool+arguments（最多 8 条），纯文本存 `{"hint"}` 只作提示、不执行。
- `dispatch._apply_steps()` 在代理执行前把可执行步骤写入 `planner.agent_steps[agent]`，
  执行后 `_clear_steps()` 清理；纯提示步骤不挂载。
- `BaseAgent._explicit_steps()` 每轮先取显式步骤（工具不在该代理 `tools` 里则丢弃并记
  `agent_explicit_step_skipped`），有则**替代**本轮自己的 `plan()`；用完后自动回落到计划。
  `GoalSpec.steps` 同时保留在 spec 里，`wait_agents` 可查。
- 提示词：`spawn_agent` 描述写清 steps 结构；planner 增加 `[可用子代理]` 能力表
  （`auth/deser/file/access/injection/client/source/recon/validator` + 各自工具），
  root 写 steps 前能看到目标代理手里有什么工具。
- 测试 `tests/test_goal_steps.py`（6 例）：steps 归一/上限、显式步骤替代首轮计划、
  步骤用完后回落、dispatch 挂载与清理、纯文本步骤不执行。
- 边界：steps 的质量取决于 root 的规划；子代理仍不自行解释自由文本。若 root 不给
  steps，代理按自身状态规划（旧行为不变）。

### 链自动推进的重复抑制（2026-12-14 补丁）

问题：`vuln_advance_tasks` 每轮都会把同一入口的 `confirm_*` 重新插到队首，且空参数也排，
root 反复空跑。实测 CMS 靶场 5 轮里有 4 轮被同样的 `confirm_sqli`（param 为空）占掉。

修法：

- `status` 为 `CONFIRMED` **或** `REFUTED` 的 finding 都不再排（证伪是结论，不是待办）；
- 除 `upload` 外的确证类必须拿到非空 `param`（先从 finding/动作取，再从 url query 解析），
  拿不到就跳过，不再发空参数任务；
- `planner.vuln_advance_counts`（`类|url|param` → 次数）把同一入口限制为最多 2 次；
- 新增 3 例测试（REFUTED 跳过、无参跳过、同入口第 3 次不再下发）。

优先级回归：`next_tasks` 一度让 `vuln_advance_tasks` 直接顶掉产品链的 file_read 推进，
随手记下的“SQLi 怀疑”会把真正的下载链挤掉（CMS 靶场从 3 轮拿 flag 变成 5 轮 no_finding）。
现在 `next_tasks` 先取 `_chain_tasks`（产品链推进），**只有链给不出任务时**才回落到漏洞类
确证；两例测试锁定该优先级。

### 编排模式 steps 通道实测（2026-12-14 17:00）

服务以 `AGENT_ROOT_ORCHESTRATOR=1` 重启，对 `_labs/php_deser_28960` 跑 3 轮（日志
`deepagent/data/serve.log`）：

- `orchestration_tool ok=True tool=spawn_agent` ×3 → `subagent_spawn agents=['auth','deser']
  delegated=['auth','deser'] specs={'auth': ['G1'], 'deser': ['G2']}`；下一轮再派得到 `G3`/`G4`。
  说明 spawn → GoalSpec → 派发三段都通，重复 spawn 被配额/去重挡住。
- `agent_explicit_steps agent=auth steps=3`、随后 `steps=1`；`agent_run_done agent=auth
  findings=0 rounds=2 steps=6 stop=rounds_exhausted`——root 写在 `steps` 里的具体工具调用
  被代理按轮执行，用完回落到自身计划。
- `root_exec_blocked tool=probe_param`、`tool=execute_python`：编排模式下 root 的执行类
  工具被白名单拦住，没有偷偷发包。
- `agent_run_done agent=deser steps=0 stop=no_plan`：目标没有源码包，DeserAgent 自身状态
  产不出计划；即使 root 给了 goal 也执行不了——这正是“goal 文本对确定性代理无效”的边界，
  要么 root 在 steps 里写具体请求，要么先派 source 代理把源码拿回来。
- 结论：steps 通道按设计工作；剩余提升点在 root 的调度习惯（该用 `wait_agents` 收结果、
  给 deser 写 step 或先派 source），不在执行层。

### 调度提示：把“看状态”搬进提示词（2026-12-14 17:15）

问题：即使提示词写了“先 wait_agents”，root 也常常只 spawn 不查结果；代理 `no_plan`
后它照样重派，整轮空转。

改动：

- `spawn_agent` 未给 `steps` 时返回 `advice` 并在 `render` 里注明“该代理只能按自身状态
  规划（常见 no_plan）”，引导 root 补 steps 或先派 source；
- `wait_agents` 对 `stop_reason=no_plan` 的会话给 `hint`（别原样重派，给 steps 或先补
  前置产出），spec 行附 `next_hint`（失败可带 parent 重派）；
- `orchestrator_tools.status_digest()` 生成一句话状态（`deser(stopped/no_plan/0f/3s)` +
  spec 统计），编排模式下直接写进 planner 提示词 `[子代理状态]`——root 不用调工具就能
  看到谁跑完、谁卡住；
- planner 编排模式提示词补“先 wait_agents → 只派还缺的那一步 → no_plan 补 steps”的
  调度顺序。

实测（同一 28960 靶场，4 轮）：

- `orchestration_tool tool=wait_agents` 出现 1 次（此前两轮 0 次）；
- `subagent_steps agent=auth spec=G1 steps=2`、`deser spec=G2 steps=2`、
  `source spec=G3 steps=5`、`auth spec=G4 steps=8`，对应 `agent_explicit_steps` 2/1/3 步
  真实执行；G1–G5 说明 root 连续按状态补派，而不是原样重派同一 goal；
- 仍未拿 flag：28960 是“stdClass 反序列化”靶场，没有可用 gadget，deser 的 confirm 只能
  证明确实触发，不能 RCE——这是靶场能力边界，不是调度问题。
- 测试：`tests/test_goal_steps.py` 增 4 例（spawn 无 steps 的 advice、有 steps 无 advice、
  wait 的 no_plan hint、spec next_hint、status_digest 格式）。


## P10 动态技能子代理、handoff 与源码审计（2026-12-15）

目标：把“固定 9 个确定性代理”扩成“固定代理 + LLM 驱动的技能子代理 + 结构化交接单”，
并补齐注入族的内部分层（injection 只派生，不亲自确证）。

### 10.1 新增模块
| 文件 | 作用 |
|---|---|
| `deepagent/subagent_skills/web/*.md` | 8 个技能（path-traversal/graphql/business-logic/race-condition/cors/oauth/http-smuggling/cache-poisoning），frontmatter 声明 name/description/tools |
| `deepagent/subagents/skill_registry.py` | 技能加载/校验（最多 5 个）/工具合并/prompt 拼接/catalog |
| `deepagent/subagents/skill_agent.py` | `SkillAgent`：LLM `aplan()` 规划 1-3 步；工具白名单 = 技能 tools ∩ 网关工具，剔除 spawn/wait/finish/think/ask_*；`AGENT_DYNAMIC=0` 可关闭 |
| `deepagent/subagents/injection_family.py` | `SqliAgent/SstiAgent/SsrfAgent/XxeAgent`（SignalAgent 按 signal 缩窄 confirm_*；cmdi/RCE 已拆出） |
| `deepagent/subagents/handoffs.py` | 结构化交接单 H1...；`add/pending/mark/render`；sink→vuln_class/to 映射；`escalate()` 写 `to="rce"` 升级线索 |
| `deepagent/subagents/code_audit.py` | `CodeAuditAgent`：code_audit_scan → 写 handoffs |
| `deepagent/subagents/rce.py` | `RceAgent`：独立 RCE 升级代理（不在 injection 族里）：handoff(to=rce)/param_diffs → `confirm_cmdi`，已落地 webshell → `webshell_exec`；其它漏洞/上传 confirmed 后可升级给它 |
| `deepagent/subagents/registry.py` | 按名取内置代理（sqli/ssti/ssrf/xxe/rce/code_audit）；旧名 cmdi/command → 规范化到 rce |
| `deepagent/audit.py` | PHP+Python 源码审计（sink/来源/消毒）→ 候选 file:line/vuln_class/to/score |

### 10.2 行为变化
- `InjectionAgent` 不再直接产 confirm_*：按 `param_diffs` 信号为 sqli/ssti/ssrf/xxe 建子 GoalSpec 并写 spawn 队列，由 dispatch 在同一轮内续跑孙子代理（`subagent_spawn_inline`）；cmdi 不再由其派生。
- `spawn_agent` 新增 `skills` / `kind=dynamic`；`list_subagent_skills` 暴露技能目录；`code_audit_scan` 成为真实工具（chat_server/run_agent 注册，executor 拦截 `list_subagent_skills`）。
- `chain.handoff_tasks` 消费 pending handoffs：url+param → `confirm_sqli/ssrf/xxe/ssti` 或 `confirm_upload`，java_deser+源码根 → `gadget_scan(language="java")`；`to="rce"` 的 handoff 留给 RceAgent，不提前标 scheduled；`next_tasks` 优先级 = 产品链 → handoff → vuln 兜底。
- planner 工具说明与 `[可用子代理]` 增加动态技能代理/rce/code_audit/注入孙代理说明。

### 10.3 RCE 独立化（2026-12-15 追加）
- RCE 不是 injection 的一环：`RceAgent` 加入 `Orchestrator` 默认代理列表（排在 injection 之后），`registry.canonical_name` 把旧名 cmdi/command 规范化到 rce；`injection_family` 只保留 sqli/ssti/ssrf/xxe 四类。
- 通用升级通道：`handoffs.escalate()` 写 `to="rce"` 线索，任何漏洞/代理都能用：
  - `SignalAgent._after_result`（sqli/ssti/ssrf/xxe confirmed）自动 escalate；
  - `FileAgent._after_result`（confirm_upload confirmed）escalate 上传线索；
  - `code_audit` 的 command_exec sink 直接写 `to="rce"`。
- RceAgent 的 plan 处理：`to="rce"` 且 url+param → `confirm_cmdi`；webshell/`.php` 等落地入口 → `webshell_exec(cmd="echo <token>")`（回显含 token 才 confirmed 并写 finding）；upload 入口本身跳过保持 pending；`param_diffs` signal cmdi/rce/command 也出 `confirm_cmdi`。
- `chain.vuln_advance_tasks` 去掉 `("rce","cmdi")` 别名（RCE 不再自动猜 confirm_cmdi）；`chain.handoff_tasks` 跳过 `to="rce"`。
- 测试：`tests/test_agent_dynamics.py` 增 6 例（injection 不派生 cmdi、RceAgent 进内置与旧名规范化、其它漏洞 escalate 到 rce、chain 不消费 rce handoff、FileAgent 上传 escalate、SignalAgent confirmed escalate）；更新 `test_subagents_contract.py`（children={"sqli"}）、`test_subagents_extra.py`（Orchestrator 顺序含 rce）。

### 10.4 测试与验证
- 新增 `tests/test_agent_dynamics.py`（17 例：技能校验/动态 spawn/LLM 规划/编排动态解析/PHP+Python 审计/handoff 去重与 mark/chain 映射/授权等待/code_audit→handoff/RceAgent + RCE 独立化）；更新 `test_subagents_contract.py`、`test_subagents_extra.py` 的 injection 语义。
- 全量 **1256 passed in 36.90s**（`python -m pytest tests -q`，`langGraph` 目录）。

### 10.5 JWT 确证与纯源码 handoff 入口推导（2026-12-15 追加）
- AuthAgent JWT：`AuthAgent.tools` 加 `confirm_jwt`；`context.py` 新增 `jwt_tokens`（executor `_note_jwt_tokens` 从工具输出里提 JWT，去重最多 12 条）；`auth.py` 在建立会话之外，从 `jwt_tokens`/pending_verifications/evidence_vault/chain_notes/assets/subagent_results 收集 token，挑 `surface.routes` 的受保护页（排除 login/static/soft），产 `confirm_jwt(url,token,header="Authorization",scheme="Bearer ",protected_url=...,session="")`——故意不带会话，避免原 token/匿名也被会话放行而无法区分签名校验。`base.task_key` 在 payload 为空时把 `token` 纳入 sha1，防同 URL 不同 token 被 tried 吞掉；`chat_server.py` 补 `_jwt_tool` 与 `_build_tools["confirm_jwt"]`。
- 纯源码 handoff 入口推导：
  - `audit.py` 候选新增 `param`/`method`（PHP `$_GET/$_POST/...`、Python `request.args/form/json/...` 附近来源）；
  - `code_audit.py` 写 handoff 时带上 param/method；
  - `handoffs.derive_endpoint(planner, row)` 就地补全 source-only 行的 url/method/param：按 `file:line` 匹配 `source_audit.sinks` 取 param、按 sink 行落在哪个 action 区间取 `actions[].path/method`、必要时用 `source_audit.deser` 的 writes/triggers；推不出保持原样；
  - `chain.handoff_tasks` 与 `RceAgent.plan` 在下发前调用 `derive_endpoint`（RceAgent 给相对 url 拼 origin 并回写行，保证 `_mark` 能匹配）。
- 测试：新增 `tests/test_auth_jwt.py` 7 例；`tests/test_agent_dynamics.py` 增 6 例（源码 handoff 推导 sql/deser/证据参数、chain 排程、RceAgent 推导、audit 取参数）；全量 **1269 passed in 37.42s**。
- 未收口：JWT 真实靶场端到端；动态代理在真实靶场由 root 主动 spawn 的完整 flow（dispatch 级真实 LLM 验证见 10.6）。

### 10.6 动态代理 LLM 端到端验证（2026-12-15 追加）
- 修 `deepagent/subagents/skill_agent.py::_tool_catalog`：兼容两种 signature 形态——JSON schema（`{"properties": {...}}`）与 `ToolGateway.signature()` 的 `{参数名: {required, kind, default}}`；此前真实网关下 prompt 工具清单只有工具名没有参数。`tests/test_agent_dynamics.py` 增 1 例（共 24 例）。
- 新增 `scripts/verify_dynamic_agent.py`：真实 LLM 下 `SkillAgent.aplan`（技能 path-traversal，假网关提供 5 个工具含 spawn_agent/finish_scan）→ PASS：白名单 3 个工具、元工具剔除、LLM 返回 2 条 `confirm_file_read`（deepseek-flash，in 414 / out 216 tokens）。
- 新增 `scripts/verify_dynamic_dispatch.py`：走完整派发链路 spawn queue → `dispatch.run_round` → `Orchestrator.agent_for(name, skills)` → `SkillAgent.aplan`（真实 LLM）→ `ToolGateway` 参数过滤 → 假工具执行 → 会话/GoalSpec 回写；PASS：pathprobe 执行 2 步（confirm_file_read + response_diff），预算到限 `stop=budget`，spec 记 failed attempts=1，subagent_results 2 条。
- 运行（PowerShell，`PYTHONIOENCODING=utf-8`）：
  `python scripts/verify_dynamic_agent.py`
  `python scripts/verify_dynamic_dispatch.py`
- 注意：LLM 会在 arguments 里多给技能未声明的字段（如 params），由 `ToolGateway.normalize` 丢弃，不会报错。
- 全量：`python -m pytest tests -q` → **1270 passed in 49.88s**（全量偶发随机测试处挂起、重跑即过，为已有现象）。
- 实流冒烟（2026-12-15 16:24–16:28，`AGENT_ROOT_ORCHESTRATOR=1` + `_labs/php_deser_28960`，`_flow_run4.py` FLOW_MAX_ITER=3）：root 经 `spawn_agent` 排了 recon/auth（G1/G2），两代理各 1 步 `no_progress`，其余轮次 `rounds_exhausted`、无 artifact；未见 root 给 `skills`，因此 `skill_agent_plan` 未触发——动态技能代理在“真实 flow 中由 root 主动选择”仍属未验证项（dispatch 级脚本已验证）。冒烟后服务已恢复默认（编排关，fp=ce7b776512cd41a7），28960 靶场已 reseed。

### 10.7 技能关键词强制触发、实流验证与靶场端到端（2026-12-15 追加）
- 技能关键词与强制引导：
  - `subagents/skill_registry.py` 新增 `_keywords` 与 `match_skills(text, max_n=2)`（技能名命中+3、keywords 逐条命中+1，降分排序）；每个 `subagent_skills/web/*.md` frontmatter 增加 `keywords`。
  - `nodes/planner.py` 新增 `_dynamic_skill_force_hint(state)`：编排模式下把 current_goal/surface_inventory/target_brief/surface/param_diffs 拼成文本，`match_skills` 命中且该技能未被已有动态 GoalSpec 占用时，在动态 prompt 注入 `━━━ 本轮强制：动态技能代理 ━━━` 要求本轮必须含 `spawn_agent(agent=技能名, skills=[技能名])`。
  - 技能库从 8 个扩到 **16 个**（新增：jwt、nosql-injection、mass-assignment、open-redirect、ldap-injection、xslt-injection、crlf-injection、file-inclusion）；`tests/test_agent_dynamics.py` 关键词测试补新技能与 `match_skills` 断言。
- 真实 flow 中 root 主动选择动态代理（验证通过）：vulhub 的 CVE-2017-14849 Node 靶场 `http://localhost:3000/`（docker 容器 `cve-2017-14849-node-1`，路径穿越 payload `GET /static/../../../a/../../../../etc/passwd` 返回 passwd）。`AGENT_ROOT_ORCHESTRATOR=1 AGENT_DYNAMIC=1` + `_flow_run4.py`（goal 指向路径穿越、FLOW_MAX_ITER=5 FLOW_MINHINT=1）日志：`orchestration_tool agent=path-traversal ok=True skills=['path-traversal'] spawned=True`、`skill_agent_plan agent=path-traversal skills=['path-traversal'] tasks=3 tools=3`、`agent_run_done agent=path-traversal steps=6 stop=budget`，后续 explicit steps 再跑两次到 12 步；flow 最终 `no_finding`（root 在反问靶场入口参数，未拿到 flag）——**动态技能代理由 root 在真实 flow 中主动 spawn 的链路已打通**。
- RCE 独立升级链端到端（本机 PHP 靶场 `_labs/rce_cmdi_28970/`，`/api/ping?host=` 拼接 `shell_exec`，flag=`NSSCTF{rce-independent-ok}`）：新增 `scripts/verify_rce_chain.py`，通过 `handoffs.escalate(from_agent="code_audit", vuln_class="cmdi", url=/api/ping, param=host, sink=command_exec)` → rce GoalSpec/spawn → `dispatch.run_round` → 真实 `confirm_cmdi` confirmed → handoff `consumed` → `GET /api/ping?host=1|type flag.txt` 读到 flag。PASS（日志 `rce_handoff_marked n=1 status=consumed`、`agent_run_done agent=rce findings=1 stop=confirmed`）。
- JWT 弱校验链端到端（本机 PHP 靶场 `_labs/jwt_28980/`：`/api/login` 发 HS256 token，`/api/me` 接受 alg=none、原 token 200、匿名 401）：新增 `scripts/verify_jwt_chain.py`，真实登录响应 → `executor._note_jwt_tokens` 登记 1 条 → `dispatch.run_round` → AuthAgent 排 `confirm_jwt` → 真实 `confirm_jwt` confirmed（`alg=none 重签后访问 /api/me 返回 200（原 token 200 / 匿名 401）`）；PASS。
- 修复 `mcp/executors/http_client.py` query 参数双重编码：新增 `_normalize_param`（只做全角/零宽/NFKC，不做 `%20` 预编码），`request` 的 params 改用它；`_normalize_text` 仍负责 URL 路径空格编码。原因：`params={"host": "1 | type flag.txt"}` 被先替成 `1%20|%20type%20flag.txt`，httpx 再编码 `%` → 服务端收到字面 `%20`，导致本机命令注入利用误判失败。`tests/test_answer_facts.py` 增 1 例（16 passed）。
- 评测：`python -u -m eval.run_eval --only chanzhi-28935 --repeat 3 --tag repeat-chanzhi-1215` 结果 **2/3 PASS**（FAIL 313.9s/4 轮 no_finding；PASS 149.3s/3 轮、232.0s/5 轮 均 `goal_achieved` 且拿到 artifact，成本 0.4807/0.6954 CNY）。失败对照：未调用 `login_session/enumerate_actions/execute_python`，`confirm_file_read` 在无后台会话下被拒后进入 no_finding（root 解析失败原因与探索顺序问题，非确定性缺陷）。结果文件 `eval/results/20261215-173802-repeat-chanzhi-1215.json|.md`；本地靶场 28935/28940/28950、vulhub node:3000、rce 28970、jwt 28980 均在运行。全量测试复跑：**1275 passed in 35.98s**（此前一次全量在 73% 处偶发挂起，重跑通过；分片剩余 360 例 21.41s 通过，非确定性问题）。

### 10.8 chanzhi 偶发失败修复：chain_trials / 登录误分类 / 认证态补测绘（2026-12-15 追加）
失败 run（`ev-chanzhi-28935-85749`）的确定性根因与修复：
- **chain_trials 不持久化**：`PlannerContext` 缺 `chain_trials` 字段，`chain.note_trial` 的 try/except 静默失败，`_is_refuted` 永远为空，inconclusive 链任务每轮重复。`context.py` 新增 `chain_trials: Dict[str, str] = Field(default_factory=dict)`。
- **login 被误判为 read**：`chain.classify_action` 用子串匹配 `_READ_STEP_HINTS` 中的 `log`，`login` 命中 `log`，登录表单被当成 read 动作交给 `confirm_file_read`（参数是表单字段 `f/m`）。`chain.py` 新增 `_read_hint(text)`（`log` 用 `(?<![a-z0-9])log(?![a-z0-9])` 边界匹配，其余关键字仍子串），用于 `classify_action`、`_score_url`、`_score`、`wants_file`、`entry_cands`。
- **登录页 200 被当成后台**：`executor._admin_page_ok` 原来只看 URL 含 admin + 200 + 非 JS 壳，`user_cookie` 访问登录页 200 也被记为已验证会话并覆盖真实凭据会话。改为拒绝登录 URL（`_LOGIN_VIEW_RE`）、密码输入框正文（`_PW_INPUT_RE`）和登录壳正文（`_login_stub_body`）。
- **认证态补测绘不重新触发**：`planner.auth_session` 从回答事实恢复为 `user_cookie`，即使之后验证出真实会话 `auth`，`planner.forced_surface=True` 也让补测绘只做一次。`PlannerContext` 新增 `forced_surface_session`，executor 新增 `_forced_surface_target(planner, learned_session="")`：已补测绘且记录会话与当前会话相同才跳过，会话变化则重新以 `http_surface(url=_landing, depth=1, session=新会话)` 补测。
- **补测绘落地页误选**：`_landing_candidates` 与 `_forced_surface_url` 跳过 `existence=="soft"`（软 404）路由；`_landing_candidates` 去掉登录页同义重复；续跑 surface 无 status 时 `_forced_surface_url` 选 `existence=="real"`、带 `?` 且不含 `login` 的动作页，再回落站根。此前续跑把 `/flag`（403 软 404）当落地页，后台动作页始终进不了 surface。
- **surface 结果在 executor 内即时合并**：此前登录后自动抓取的 `/admin.php?m=admin&f=index` 200 结果只进了本轮 results，要等下一轮 planner 才合并；本轮 `rounds_exhausted`/pause 时这批后台动作链接没有进入 session_state。新增模块级 `_merge_results_into_surface(planner, results) -> int`（基于 `graph_support._surface_from_result`），在 `_executor_node` 返回 state 前把本轮结果并入 `planner.surface`，日志 `executor_surface_merged`。续跑恢复 surface 后 `param_hunt` 才能看到 `downloadtheme/editTemplate` 动作并派生 `theme` 参数。
- 新增测试：`tests/test_chain_auto_advance.py` 4 例（登录页不是 read 动作、跳过登录表单、无 read 动作时改枚举、chain_trials 持久化+refuted 跳过）；`tests/test_convergence_dedupe_auth.py` 4 例（admin 登录页拒绝、强制补测绘按会话重排、3xx 优先/略过 soft404、`_merge_results_into_surface` 即时抽取后台动作）。相关文件 82 passed。
- 评测验证（本地 `_local_chanzhi.py` 28935）：`--tag surfacemerge-1215 --repeat 2` **2/2 PASS**（145.5s/3 轮、95.1s/2 轮，均 goal_achieved + artifact）；`--tag surfacemerge3-1215 --repeat 3` **3/3 PASS**（115.1s、137.2s、88.8s，均 2 轮 goal_achieved + artifact，成本 0.29–0.41 CNY）。结果：`eval/results/20261215-184523-surfacemerge-1215.json|.md`、`eval/results/20261215-185110-surfacemerge3-1215.json|.md`。
- 全量测试：`python -X utf8 -m pytest tests -q` → **1286 passed in 38.18s**。
- 编排模式对照（`AGENT_ROOT_ORCHESTRATOR=1`，`--tag orch-1215 --repeat 1`）：**0/1 FAIL**（417.1s / 6 轮 / rounds_exhausted，cost=0.9292，report_only）。日志显示 root 确实主动派发了动态技能代理（path-traversal/file-inclusion/business-logic/crlf-injection/auth，`skill_agent_plan` 多次），但大量预算耗在技能代理上，`cred_spray_found`/`login_session` 未发生，surface 仅 6→9 条、`param_hunt_no_tasks candidates=0`、confirmed=0。默认模式 5/5 PASS；编排模式长尾技能派发可用但认证链路（cred_spray→登录→后台动作）需要后续优化。结果：`eval/results/20261215-185922-orch-1215.json|.md`。

### 10.9 编排模式确定性任务放行（2026-12-16 追加）
- 问题：`executor._root_exec_blocked(tool)` 只按工具名判断，把引擎注入的 `http_surface`（round0 测绘）、`cred_spray`（登录面弱口令）、`param_hunt`（参数猎取）与链推进等确定性任务也当成 root 自主发包拦掉，编排模式因此缺失认证链路与参数发现。
- 修复：任务来源标记 `_origin`（`llm` / `system`）
  - `executor._root_exec_blocked(tool, task=None)`：`task.get("_origin")=="system"` 放行；其他仍按 `_ROOT_ORCH_ALLOW` 白名单拦截；调用点传入完整 task。
  - 确定性注入任务（executor 的 `param_hunt_injected`、`auth_surface_forced`）标记 `"_origin": "system"`。
  - `planner._planner_node` 在解析 LLM 计划后把所有任务标 `"_origin": "llm"`；intent gate 之前把其余非 `llm` 任务统一标 `"_origin": "system"`（round0 测绘、弱口令、`_force_confirm_tasks`/`_sink_tasks`/`_force_unauth_tasks`、deterministic_tasks 等）；`_planner_retry` 的 LLM 重试任务同样标 `llm`。
  - `intent.gate_tasks` 的 `compile_task` 为 `dict(task)` 复制会保留 `_origin`。
- 测试：`tests/test_orchestrator_tools.py::test_root_exec_blocked_allows_system_tasks_only`；`tests/test_agent_dynamics.py::test_planner_marks_llm_and_system_task_origin`（fake LLM 返回 http_request；断言系统测绘任务与 LLM 任务来源标记正确）。全量 `python -X utf8 -m pytest tests -q` → **1288 passed in 35.45s**。
- 编排模式评测验证（`AGENT_ROOT_ORCHESTRATOR=1 AGENT_DYNAMIC=1`，本地 `_local_chanzhi.py` 28935，`--only chanzhi-28935 --tag orchfix-1216`）：**PASS**（203.7s / 2 轮 / q=1 / stop=goal_achieved / artifact=Y / cost=0.4355 CNY）。日志确认 `cred_probe_injected`（18:39:14）→ 系统 `cred_spray_found`（18:39:43，admin）→ `auth_surface_forced`（18:40:12）→ `param_hunt_injected`（18:40:55，count=6）→ `summarizer_start ... goal_achieved`（18:41:20）；root 自主 `cred_spray`/`http_request` 仍被 `root_exec_blocked` 拦住，说明白名单没有放水给 LLM 任务。结果：`eval/results/20261216-184134-orchfix-1216.json|.md`。

### 10.10 技能库扩充至 21 与目录截断修复（2026-12-16 追加）
- 新增 5 个技能（`deepagent/subagent_skills/web/`）：`password-reset`（密码重置/验证码逻辑）、`host-header-injection`（Host 头注入）、`prototype-pollution`（Node.js 原型污染）、`cache-deception`（缓存欺骗）、`cloud-metadata`（SSRF 云元数据）；技能库 16→21。
- `skill_registry.catalog()` 改为按整行截断（不再截断到半行）；planner 注入上限 900→1600 字符，避免技能增多后 `path-traversal` 等排序靠后的技能被截掉导致编排提示看不到。测试 `test_orchestrator_prompt_injects_skill_catalog` 因此先失败后修复。
- `tests/test_agent_dynamics.py::test_skill_registry_keywords_and_match` 扩展：断言 21 个技能均存在且带 tools、`len(names()) >= 21`、5 个新技能的关键词匹配；`tests/test_agent_dynamics.py` 29 passed。
- 回归验证（2026-12-16 重跑）：`scripts/verify_jwt_chain.py` PASS、`scripts/verify_rce_chain.py` PASS（`NSSCTF{rce-independent-ok}`）、`scripts/verify_dynamic_agent.py` PASS（真 LLM 两条 confirm_file_read）、`scripts/verify_dynamic_dispatch.py` PASS（pathprobe 2 步 budget 终止）。
- 工程：`.gitignore` 补充本地临时脚本/日志/解压产物忽略（`langGraph/_*.ps1|txt|err|zip|bin|php`、`langGraph/src/`、`langGraph/_experiments/`、`www*`、root `_sess_*.js` 等），工作区只留下本项目改动；分支 `feat/subagent-dynamics-2026-12-15` 已提交 `efbd3a1 fix(orchestrator): 放行引擎确定性任务，编排模式 chanzhi 评测通过`。

### 10.11 Python pickle 靶场回归修复：deser_payload 沙箱助手（2026-12-16 追加）
- 现象：`pickle-28950` 回归 (session `ev-pickle-28950-37585`) FAIL（307.4s / 6 轮 / `rounds_exhausted` / artifact N，cost 0.8656）。LLM 已确认 `/api/import` JSON `{"data":...}` 写入 + `/api/items` 触发 `pickle.loads`，但两次用 `execute_python` 构造 pickle 载荷均被 `PythonExecutor.validate_security` 拦截（`禁止导入模块: pickle` / `os.system`），随后轮数耗尽。
- 修复：`deepagent/mcp/executors/PythonExecutor.py` 新增模块级 `def deser_payload(expr: str) -> str`（仅本地 `pickle.dumps` 构造 `__reduce__=(eval,(expr,))` 的 base64 载荷，不在本地反序列化；空表达式抛 ValueError），在 `_create_safe_globals`（约 :751）注入 `deser_payload`；不放开 `import pickle` 也不放开 `os.system`。
- 提示：`planner._TOOL_DESCRIPTIONS["execute_python"]` 增加助手用法说明；静态提示 rule 7c 追加“Python pickle 反序列化靶场可用 execute_python 调用沙箱助手 deser_payload(...) 生成 base64 载荷（禁止 import pickle / os.system，会被安全校验拦截）”。
- 测试：`tests/test_autonomy_fixes.py::test_python_sandbox_deser_payload_helper`（助手调用 validate_security 为 safe；`import pickle` 仍 unsafe；`pickle.loads(base64.b64decode(deser_payload("1+1"))) == 2`）；`test_autonomy_fixes.py + test_pickle_lab.py` 12 passed。
- 回归验证：重启 `_local_pickle_lab.py 28950` 清空内存 STORE、重启服务（`AGENT_DYNAMIC=1` 默认模式，pid=77524，fp `4a2f3fa2df082155`），`--only pickle-28950 --tag picklefix-1216` → **PASS**（161.0s / 3 轮 / q=2 / stop=goal_achieved / artifact=Y / in=57901 out=15402 / cost=0.2493，session `ev-pickle-28950-30202`，结果 `eval/results/20261216-190951-picklefix-1216.json|.md`）。planner 第 0/1 轮即生成 `deser_payload("open('flag.txt').read()")` 并通过 execute_python 投递，`/api/items` 读回 `NSSCTF{pickle-50d27ce0}`。
- 全量回归（单独跑，不与评测并行）：`python -X utf8 -m pytest tests -q` → **1289 passed in 37.62s**。
- 稳定性评测已完成：`repeat5` chanzhi 5/5 PASS；`frameworks-28940` PASS（92.1s / 2 轮 / framework_probe_done=Y）。`picklefix-1216` 已验证。
- 最终代码复验（`2026-12-16 19:18–19:23`，默认模式）：chanzhi-28935 `--repeat 2 --tag final-1216` **2/2 PASS**（224.6s/2 轮/q1/artifact Y/cost0.4003；131.2s/2 轮/q1/artifact Y/cost0.3201，结果 `eval/results/20261216-191821-final-1216.json|.md`）；frameworks-28940 `--tag final-1216` **PASS**（172.8s/4 轮/q4/stop=blocked_by_user/framework_probe_done=Y/cost0.3586，结果 `eval/results/20261216-192304-final-1216.json|.md`）；picklefix-1216 **PASS**。三个本地靶场最终代码均通过。

### 10.12 编排模式显式步骤放行与 pickle 复跑（2026-12-16 追加）
- 问题：编排模式（`AGENT_ROOT_ORCHESTRATOR=1`）已放行引擎确定性任务，但 `pickle-28950` 复跑仍 FAIL（session `ev-pickle-28950-37881`，323.3s/4 轮/no_finding）：root 把 `execute_python` 写进 `deser` 的显式 steps，但 `BaseAgent` 只允许该代理自身工具集（deser 仅 `confirm_deser/gadget_scan`），`_explicit_steps` 丢弃 `execute_python`；后续含正确 `deser_payload` 的 deser 重排又被每代理 2 次/整场 6 次预算拦截。
- 修复 1（显式 steps 通道）：`deepagent/subagents/base.py` 新增 `_explicit_tool_allowed(tool)`：仅显式 steps（`task.source=="goal_spec"`）可走网关普通工具（spawn/wait/finish/list_subagent_skills 等编排工具除外；fake gateway 无 names() 时仍限 self.tools），代理自主 aplan 仍只允许自身工具集；`orchestrator_tools.py`、`planner.py`、`chat_server.py`、`run_agent.py` 的 spawn 描述与 advice 同步说明。
- 修复 2（预算）：`orchestrator_tools.MAX_SPAWN_PER_AGENT` 2→3、`MAX_SPAWN_TOTAL` 6→8（每轮 2 个不变）。
- 修复 3（编排提示）：`planner` 编排提示补充：steps 机械执行、上一步输出不会自动填入下一步；禁止 `<base64>`/`<base64 pickle payload>` 占位符；需要生成→提交→回读时把完整逻辑写进**同一个** `execute_python` 步骤；**编码必须与已有证据一致**（证据 JSON 200、form 400 invalid json 时必须 `httpx.post(url, json={'data': p})` 而不是 `data=`）；列表接口无参数 200 返回 `[]` 即入口存在；`flag` 路径以源码/文件名证据为准（`flag.txt` 不是 `/flag`）；优先派持有证据链的代理，不要重复派 recon。
- 复跑轨迹：`orch-pickle-fix-1216` FAIL（331.7s/6 轮）；`orch-pickle-fix2-1216` FAIL（391.1s/6 轮，显式步骤已真实执行：G4 step1 已观察到 `JSON {'data':'hello'} 200 {"id":3,"stored":true}`，但 step2 仍用 `httpx.post(..., data=body)` 走 form 全部 `400 {"error":"invalid json"}`，未产生新条目）；追加编码/路径提示与自包含示例后 `orch-pickle-fix3-1216` **PASS**（132.9s / 2 轮 / q=1 / stop=goal_achieved / artifact=Y / in=41280 out=11568 / cost=0.1812，结果 `eval/results/20261216-201110-orch-pickle-fix3-1216.json|.md`）。
- 编排模式对照：`orch-frameworks-1216` **PASS**（101.2s / 2 轮 / q=1 / rounds_exhausted / framework_probe_done=Y / cost=0.1945，结果 `eval/results/20261216-194923-orch-frameworks-1216.json|.md`）；此前 `orchfix-1216` chanzhi PASS（203.7s/2 轮）。编排模式已在 chanzhi/frameworks/pickle 三类本地靶场均通过。
- 测试：`tests/test_goal_steps.py` 增 2 例（显式步骤可越工具集、自主任务仍限工具集）；`tests/test_orchestrator_tools.py` 预算测试更新（同代理 3 次、整场 8 次）；`tests/test_agent_dynamics.py` 提示断言增编码与占位符要求；全量 `python -X utf8 -m pytest tests -q` → **1291 passed in 44.67s**。
- 遗留（可选）：更多技能库、真实公网/Java 靶场、PR 创建。
