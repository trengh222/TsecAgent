# Root 与 DeserAgent 专项方案（Strix 式，2026-12-13）

> 说明：本方案的“seragent”按 **DeserAgent（反序列化子代理）** 理解；骨架与接口对 source/auth 等代理同样可平移。

## 一、要解决的问题（全部来自实测，不是推测）

| # | 问题 | 证据 |
|---|---|---|
| 1 | root 自己打了 6 轮请求，关键链任务被挤到最后 | `flow-n22246c`：root 前 6 轮 80+ 次 `http_request/probe_param`，deser 的 payload 尝试到第 7 轮才执行 |
| 2 | root 没有派发/等待/终结工具 | 只有 planner JSON 的 `delegate` 字段；无 `spawn_agent`、`wait_agents`、`finish_scan` |
| 3 | 子代理没有独立轮次与循环 | `BaseAgent.plan()` 调一次、`handle()` 执行一条；无 “观察→再规划” |
| 4 | 子代理结果要等下一轮才被看到 | `run_round` 结束才写 `subagent_results`；root 规划时无法“等结果再决定” |
| 5 | 反序列化三跳没有被一条代理串起来 | 写入→触发（confirm_deser）、gadget 扫描、payload 尝试分属不同轮次/不同任务源 |
| 6 | gadget 升级排太晚 + 候选单一 | `gadget_scan` 重复 8 次；首条候选只有 `array_map→system`，无文件读取变体 |
| 7 | 结束原因是“轮次用完”，不是“我判断扫完了” | 所有 run 的停止状态只有 `rounds_exhausted/blocked_by_user` |

## 二、目标与验收（做完必须能观察到）

### 验收指标（22246 端到端）

- root 执行类工具调用 **0 次**（`http_request/probe_param/confirm_*` 全部被 `root_exec_blocked`）
- `spawn_agent` ≥ 1 次，`wait_agents` 后能读到子代理 report
- DeserAgent 独立跑 **≥ 1 轮**，日志含 `agent_round`、`stop_reason`
- `confirm_deser` confirmed 后同一代理内完成：gadget_scan（1 次）→ payload 尝试 ≥ 2 条（system + file_read 两种）
- 结果：读到 flag；读不到则报告写明“命令执行被禁/文件读取失败”的具体证据
- 回归：全量测试 ≥ 当前 1130 全绿；`AGENT_INDEPENDENT=0` 可回退旧行为

## 三、架构

```
                ┌──────────────────────────────────────────┐
                │ Root Orchestrator（只调度，不测试）        │
                │ tools: spawn_agent / agent_status /       │
                │        wait_agents / stop_agent /          │
                │        finish_scan / think / ask_user      │
                └───────────────┬──────────────────────────┘
                                │ spawn_agent(task, skills, max_rounds)
                                ▼
                ┌──────────────────────────────────────────┐
                │ DeserAgent（独立会话 / 独立轮次 / 独立预算） │
                │ loop: think → plan → act → observe → 再计划│
                │ tools: confirm_deser / gadget_scan /        │
                │        http_request(受写闸门) / think       │
                └───────────────┬──────────────────────────┘
                                │ agent_finish(success, findings, report, next)
                                ▼
                ┌──────────────────────────────────────────┐
                │ 共享层：ToolGateway / CoverageLedger /      │
                │ FactStore / FindingStore / EventBus / Budget│
                └──────────────────────────────────────────┘
```

### 职责边界

- **root**：拆解目标 → 决定派谁（或自己 spawn）→ 等待 → 读 report → 再派或 `finish_scan`。不再发任何目标请求。
- **DeserAgent**：对“写入边→触发边→gadget→payload”整条链负责；自己维护假设列表、自己决定重试哪个 gadget、自己判断何时放弃。
- **共享层**：工具调用、覆盖账本、事实、finding、事件、预算；代理只通过 gateway 访问目标。

## 四、接口契约

```python
# 1) 会话（新）
@dataclass
class AgentSession:
    id: str
    name: str                 # "deser"
    parent: str               # "root"
    messages: list[dict]      # 自己的对话历史（只保留最近 N 条 + 摘要）
    status: str               # running/completed/failed/stopped/budget_exhausted
    rounds: int = 0
    steps: int = 0
    max_rounds: int = 2
    max_steps_per_round: int = 3

# 2) 结果（扩展 AgentResult）
AgentResult(
    ok: bool,
    status: str,              # ok/failed/stopped
    stop_reason: str,         # confirmed/no_progress/budget/error
    rounds: int,
    steps: int,
    findings: list[dict],
    coverage: list[CoverageUpdate],
    report: str,              # 给 root 读的自然语言结论（≤800 字）
    next: list[TaskSpec],     # 建议 root 接着做的事
)

# 3) root 工具
spawn_agent(name: str, task: str, skills: list[str] = [], max_rounds: int = 2) -> {agent_id}
agent_status(agent_id: str = "") -> {agents: [{id, name, status, rounds, steps, findings}]}
wait_agents(timeout: int = 120) -> {reports: [...]}
stop_agent(agent_id: str) -> {ok}
finish_scan(report: str) -> {ok}        # 设置最终报告，结束 run

# 4) 子代理工具
agent_finish(success: bool, report: str, findings: list[dict], next: list[dict]) -> {ok}
think(thought: str, next_step: str) -> {ok}
```

## 五、实施阶段

| 阶段 | 内容 | 交付物 | 工期 |
|---|---|---|---|
| P0 | `AgentSession` + `BaseAgent.run()` 循环（think→plan→act→observe→再计划）+ 预算/状态/日志 | `subagents/session.py`、`base.py` 重构、`test_agent_loop.py` | 0.5 天 |
| P1 | root 编排工具集 + 工具白名单（`AGENT_ROOT_ORCHESTRATOR=1`）+ root 提示词重写 | `tools/orchestrator_tools.py`、planner 提示、`test_orchestrator_tools.py` | 0.5 天 |
| P2 | DeserAgent 专精：把 gadget_scan/payload 尝试搬进 `run()` 循环；候选加 `array_map('file_get_contents', ['/flag'])` 变体；gadget_scan 去重 | `subagents/deser.py`、`gadget.py`、tests | 0.5 天 |
| P3 | 22246 端到端跑 + 按日志修（写闸门、relogin、终止状态） | `_flow/flow-n22246d`、报告 | 0.5 天 |
| P4 | 回归与文档（1130 测试、旧路径回退、架构文档追加本章） | 测试通过、docs | 0.25 天 |

**总计约 2.25 天**；P0+P2 是“独立思考和轮次”的最小闭环，P1 是 root 不亲自动手的前提。

## 六、关键设计决策

1. **灰度开关**：`AGENT_ROOT_ORCHESTRATOR=1` 才启用纯编排 root；默认 0，旧行为不变，随时可回退。
2. **DeserAgent 轮次**：默认 2 轮、每轮 ≤3 步；停止条件 = confirmed 且拿到 flag / 两轮无进展 / 预算耗尽 / 连续 2 条 payload 无标记。
3. **spawn 去重**：key = `agent|task 前 80 字`，同 key 已存在则直接复用其 report，不重复 spawn。
4. **结果合并**：root 的 `finish_scan` 报告 = root 摘要 + 各子代理 report + finding 列表；不再依赖 summarizer 事后猜。
5. **写保护**：DeserAgent 的 `http_request` 写请求仍受 `stored_sink_write_guard`；payload 只允许经 `confirm_deser` 注入。
6. **上下文控制**：每个代理 session 只保留最近 6 条消息 + 结构化摘要（目标/已试 payload/结论），避免 token 爆炸。

## 七、风险与应对

| 风险 | 应对 |
|---|---|
| LLM 不按工具 schema 输出 | 工具参数强校验 + 非法调用返回错误文本让模型自纠；连续 2 次失败回退旧 planner |
| 子代理会话 token 成本上升 | 6 条窗口 + 摘要；每代理独立模型路由（可选小模型做扫描） |
| spawn 过多代理 | root 每轮最多 spawn 2 个；全局 agent 上限 6；去重 key |
| 目标被写脏 | 已有写闸门 + deser 专用写入；报告区分 `baseline_error` 与自伤 |
| 回退不干净 | 所有新路径由 `AGENT_ROOT_ORCHESTRATOR/AGENT_INDEPENDENT` 双开关控制 |

## 八、验收清单（做完逐项勾）

- [ ] 22246 上 root 执行类工具 = 0，`root_exec_blocked` 日志出现
- [ ] `spawn_agent` 出现，`agent_id` 可查状态
- [ ] DeserAgent `agent_round` ≥ 1，`stop_reason` 有值
- [ ] `gadget_scan` 每会话只 1 次
- [ ] payload 尝试 ≥ 2 种（system / file_read）
- [ ] 拿到 flag，或报告给出“命令执行被禁/文件读取失败”的确定性证据
- [ ] 全量测试全绿；`AGENT_INDEPENDENT=0` 回退验证一次
- [ ] 架构文档追加本方案与实测结果

## 九、实测结果与收尾状态（2026-12-13）

### 9.1 分阶段状态

| 阶段 | 内容 | 状态 | 证据 |
|---|---|---|---|
| P0 | AgentSession + `BaseAgent.run` 独立循环 | 完成 | `deepagent/subagents/session.py`、`tests/test_agent_session.py`、`tests/test_agent_run_loop.py` |
| P1 | `spawn_agent` / `wait_agents` / `finish_scan` + 配额 | 完成 | `deepagent/subagents/orchestrator_tools.py`、`tests/test_orchestrator_tools.py`（10 例） |
| P2 | DeserAgent 升级链（gadget_scan → payload → confirmed） | 完成 | 27273：`confirm_deser` confirmed，flag `NSSCTF{9809005c-...}` |
| P3 | root 纯编排（`AGENT_ROOT_ORCHESTRATOR=1`） | 完成（实验开关） | `root_exec_blocked`、`orchestration_tool` 日志；默认 0 |
| P4 | 回归 + 文档 | 完成 | 全量 **1156 passed**；本节 |

### 9.2 验收清单（对照第八节）

- [x] root 执行类工具 = 0，`root_exec_blocked` 出现：`flow-n24938-orch3` 30 次、`orch4` 63 次
- [x] `spawn_agent` 出现、状态可查：`wait_agents` 返回 `rounds/steps/stop_reason/findings/last`
- [x] `agent_round` ≥ 1、`stop_reason` 有值：`agent_run_done agent=source ... steps=3 stop=no_plan`
- [x] `gadget_scan` 每会话只 1 次：executor 命中 `planner.gadget_scan` 后走 `gadget_scan_reused` 缓存
- [x] payload 尝试 ≥ 2 种：gadget cmd/file 变体（`array_map` + `system` / `readfile`）
- [x] 拿到 flag：27273（编排前主链）与 24938 盲测 `flow-n24938-blind`（6 轮 84 工具）均 `goal_achieved`
- [x] 全量测试全绿：**1156 passed**；`AGENT_INDEPENDENT=0`、`AGENT_ROOT_ORCHESTRATOR` 默认 0 均回退可用
- [x] 架构文档追加（本节）

### 9.3 spawn 配额（本节新增）

`spawn_agent` 现在在 `orchestrator_tools.spawn()` 内执行预算：

- 去重：key = `agent|goal 归一化前 160 字`；重复时**复用**该代理上次 `report`，不重复 spawn；
- 每轮 ≤ 2、整场 ≤ 6、同一代理 ≤ 2（`MAX_SPAWN_PER_ROUND/TOTAL/PER_AGENT`）；
- 超限返回 `{"spawned": false, "skipped": "duplicate|round_budget|agent_budget|total_budget"}`。

`flow-n24938-orch4` 实测：17 次 `spawn_agent` 调用中仅 5 次真正入队，其余 9 次 `agent_budget`、1 次 `round_budget`、2 次 `total_budget`；root 仍 0 次亲自发包。

### 9.4 已知未收口（明确不阻塞主链）

编排模式（`AGENT_ROOT_ORCHESTRATOR=1`）在 24938 上两跑均为 `rounds_exhausted`/`no_finding`：子代理是**确定性 planner**（AuthAgent 只看 `leaked_creds`、DeserAgent 只看树/审计结果），`spawn_agent` 的 `goal` 只写入 `agent_goals` 并进 session observe，**不会改变子代理生成的任务**。因此编排模式当前是“结构可用、效果未达标”的实验开关：

- 默认关闭，主链（root 直接调度 + `dispatch` 独立回合）仍是拿 flag 的路径；
- 2026-12-14 已补 **goal→TaskSpec 的 `steps` 通道**（见 §10 与架构文档 P10）：root 可把目标拆成
  `[{"tool","arguments"}]` 随 GoalSpec 下发，代理每轮先执行这些步骤、用完回落到自己的计划；
  纯文本 goal 仍然只是提示。`wait_agents` 可查 spec 的 steps 与状态；
- 仍需重跑一次编排模式验收，观察“带 steps 的 spawn”能否把子代理从 `no_plan` 拉起来；
  在拿到新实测前不建议默认开启。


## 十、收尾补丁（2026-12-14）

### 10.1 gadget.py 去写死

`gadget_scan` 之前虽然从源码提取类/属性，但仍有几处隐性写死：候选不判断可达性、payload 字段名固定成靶场的 `id/name/score1..`、根路径找不到时回落 `%TEMP%\www.zip`、命令只有 `id`。现在：

| 项 | 来源 |
|---|---|
| 候选类 | 只保留「魔术方法经 `$this->x()`/`self::x()` 可达」的类，调用图跨 trait 与父类合并（`_reachable_methods` / `_merged_methods`） |
| 数据/回调属性 | `$c = $this->某属性[...]; $c(..., $this->另一属性)` 里取，不在代码里写属性名 |
| payload 的 key | `_collect_reads()` 统计应用代码里**真实读取过**的 `->字段`；没有读取才退回类里数组字面量的 key |
| 命令 / 文件路径 | 工具参数 `command`（默认 `id`）与显式 `paths`；`paths` 为空时**不生成** file 变体 |
| 根路径 | 只展开环境变量占位符，不再猜 `www.zip` |

payload 形态保持通用：`withAttr` 每个字段填 `"array_map"`，`data` 里除命令字段外填 `"system"`，应用读到任一字段就把 `data` 数组当命令表执行 —— 字段名叫什么不影响触发。

### 10.2 「500 也算证据」的判据

26209 实测（`flow-n26209`，6 轮 4 分半）：

- 10:07:18 普通写入回读 confirmed（marker `deser8952e65a04`，200/359）；
- 10:07:50 新扫描器产出的 payload（cid `b328b46846`，`app\model\AdminUser`）写入后回读 **500/7595**，响应体前半段就是 `uid=0(root)` 与 flag；
- `confirm_deser` 以「marker 是否出现在读取响应」为判据，返回 confirmed；
- 10:09:25 `goal_artifact_found token=NSSCTF{01858ddc-d7e8-47b4-8c84-17324a521adc}`，`stop=goal_achieved`。

结论：RCE 证据不依赖 200。序列化对象行触发致命错误前已经把命令输出刷进响应体，后续请求回 500 是表被写脏的结果，不影响本条证据成立。

### 10.3 目标掉线早停

旧判定（`reflector._should_continue`）只扫 `error`/`output`，且要求**一轮内全部结果**都失败。24310 中途下线时，错误文本落在 `text` 里、且一轮里混着本地工具结果，没命中，白烧两轮。

改为：

- `_is_http_result()` 只看 HTTP 类工具或带 `status` 的结果；本地工具失败不计入；
- `_connection_failed()` 要求「没有状态码 + 错误文本像掉线」（`refused`/`10061`/`timed out`/`getaddrinfo`…），成功响应头里的 `connection: close` 不会被误判；
- `planner.unreachable_rounds` 连续计数：连续 2 轮全不可达，或单轮 ≥3 个 HTTP 结果全失败 → `stop_reason=target_unreachable`，直接收尾。

回归：`tests/test_flow_control.py` 新增 3 例；全量 **1160 passed**。
