# 漏洞挖掘 Agent 根因治理方案（基于《漏洞挖掘 Agent 设计规范》复盘）

日期：2026-12-05
作者：DeepAgent 维护者
对照材料：先知社区《漏洞挖掘 Agent 设计规范（完整版）》（rockmelodies，2026-08-27，https://xz.aliyun.com/news/92745）
适用范围：`langGraph/deepagent/`（当前 30 工具、8 角色相关类、单 LangGraph 主循环）

---

## 0. 一句话结论

当前项目**不缺"能跑的循环"，缺的是"把判断权从模型手里拿走"的三层工程约束**：
**枚举要确定性、裁决要对抗式、上报要有证据卡**。
本文按"运行时 → 状态隔离 → 角色与流水线 → 证据 Schema → 知识 → 评测"六层给出根因与落地改法，
并明确哪些已有、哪些要补、哪些不要做。

---

## 1. 现场事故复盘（来自本项目的真实失败）

| # | 事故 | 直接原因 | 根因层 |
|---|---|---|---|
| 1 | 26506 把 `NSSCTF{local-param-hunt-ok}` 当目标 flag（误报） | `_find_goal_artifact` 扫了 `knowledge_search` 的旧靶场召回 | 状态隔离 + 证据来源 |
| 2 | 21824 的流量事实混进 26506 | `caido_facts.py` 正则双反斜杠，`lab21824/lab26506` 都映射成 `________` | 状态隔离 |
| 3 | 24868 首跑 900 组口令全打在前台登录口 | `find_login_targets` 选中 `/index.php?m=admin&f=login`，后台是 `/admin.php?m=user&f=login` | 知识 + 确定性枚举 |
| 4 | 24868 无线索跑：已拿到 admin 会话，却不试 `downloadtheme` | 命中后没有"链→下一步任务"的确定性推进，全靠 planner 猜 | 角色流水线（链状态机） |
| 5 | 8012 上跑的其实是昨天 20:33 的旧进程 | 端口被旧 PID 占用，`taskkill` 权限被拒，多次"重启"未生效 | 运行时/进程 |
| 6 | 早答丢失（回答早于 pause 打开）→ 图干等 30 分钟 | 回答只进内存表，无回放 | 运行时/状态 |
| 7 | Cookie 含中文 → 整条请求 ascii 报错 | httpx 限制未处理 | 工具层（已修） |
| 8 | 工具函数用 `**kw` → 参数被 meta_executor 过滤空 | 签名即契约 | 工具层（已修） |

**共性**：8 条里 6 条不是"模型不聪明"，而是**系统允许了不该允许的状态**：
旧代码在跑、别人的事实在库里、证据来源不明、下一步没人排。

---

## 2. 规范给我们的四句话（本项目版转译）

1. **枚举用确定性工具**：路由/参数/登录口/字典/软404/变体编码 → 服务端代码，不是提示词。
2. **判断用模型**：价值判断（这条链值不值得走、这个响应像不像成功）留给 LLM。
3. **裁决用对抗式验证**：任何 "confirmed" 先交给独立 Refuter，默认"误报"，证伪失败才放行。
4. **上报只用证明过的结论**：L1（有 PoC）/L2（链路完整但无 PoC）才进"漏洞"章节，L3 进"疑似"，L4 进"建议"。

对照现状：
- 第 1 条：已有 `http_surface/framework_probe/param_probe/cred_spray/confirm_*`，**缺"覆盖账本"约束**（同一组合不许重复打）。
- 第 3 条：已有 `VerifierAgent`（`agents.py:310`，A/B/C/D 四轴证伪）+ 机器校验 + `vuln_refuted_downgraded`，**已落地**，不再重复造。
- 第 4 条：`confirm.py` 三态 + `finding_level` 已有，**缺统一的 Finding Schema 与报告分档门禁**。
- 第 2 条：planner 已经是判断者，但**缺 threat model 作为"什么算漏洞"的锚**。

---

## 3. 目标架构（六层）

```
┌ Layer 0 运行时契约 ─────────────────────────────────────────┐
│ serve.py(PID/健康) · code_fingerprint · /health{port,fp}     │
├ Layer 1 目标/会话状态隔离 ───────────────────────────────────┤
│ target_fingerprint · FactStore 按 (sid,target) 分区 · 来源标签 │
├ Layer 2 角色流水线 ─────────────────────────────────────────┤
│ Planner(威胁模型) → Finder(tools) → Refuter(已有) →          │
│ Synthesizer(去重定级) → Reproducer(confirm) → Reporter       │
│                ▲ Chain 状态机自动排下一步                     │
├ Layer 3 证据与 Finding Schema ──────────────────────────────┤
│ EvidenceCard · Finding{status,L1-L4,CWE,verification,poc}    │
├ Layer 4 知识 ───────────────────────────────────────────────┤
│ known-chains(带参数/编码) · login-surfaces · skills           │
├ Layer 5 评测与回归 ─────────────────────────────────────────┤
│ 无提示端到端 · 串扰/新鲜度/证据门禁 回归                       │
└─────────────────────────────────────────────────────────────┘
```

---

## 4. 逐层改法

### Layer 0 运行时契约（P0，半天）

**问题**：#5 旧进程占端口、#6 早答丢失。

**改法**
1. 新增 `deepagent/runtime_info.py`：
   ```python
   def code_fingerprint() -> str:      # deepagent/ 下 *.py 最大 mtime + 总字节数 + 文件数
   STARTED_AT = time.time()
   def identity() -> dict:             # {"port":8012,"pid":...,"started_at":...,"code_fp":"..."}
   ```
2. `chat_server` 启动日志打 `runtime_identity`；`GET /health` 返回 `identity()`。
3. 新增 `langGraph/scripts/serve.py`：`--restart` 时读 `data/server.json` 的 PID（不存在则用 `netstat -ano` 找监听者）→ 杀进程 → 等端口释放 → 启动 → 轮询 `/health` 校验 `code_fp == 本地值`，不匹配直接报错退出。**不允许 START-PROCESS 裸启**。
4. 前端/CLI 首连时比对 `/health.code_fp` 与本地，不一致横幅提示"服务端跑的是旧代码"。
5. 早答回放已有（`interaction.set_answer_lookup` + `_replay_stored`）；补一个启动自检：`data/sessions/*.answers.jsonl` 存在但无对应 run 时，日志 `orphan_answers` 告警。

**验收**：改完代码重启后 `/health.code_fp` 变化；重复 `serve.py` 不会出现双进程；`tests/test_runtime_identity.py` 通过。

### Layer 1 目标/会话状态隔离（P0，1 天）

**问题**：#1 知识召回当证据、#2 facts 串目标。

**改法**
1. `deepagent/scope.py`（或并入 `session_state.py`）：
   ```python
   def target_fingerprint(url: str) -> str:   # f"{scheme}://{host}:{port}"
   ```
2. `FactStore` 路径改为 `data/sessions/{sid}.{fp}.facts.jsonl`；`load()` 校验每条 fact 的 `target_fp`，不匹配丢弃并记 `facts_target_mismatch`。
3. `Fact` 增字段：`target_fp, port, run_id, source∈{http_surface,http_request,caido,confirm,knowledge}, captured_at, request_id`。
4. `_find_goal_artifact` 只接受 `source in {http_request, confirm_*}` 且 `target_fp` 与当前目标一致（现有排除 `knowledge_search` 的基础上加 target 校验）。
5. 知识库检索结果在提示词里显式标注 `[knowledge]`，并加一句"知识库内容不能作为目标证据"。

**验收**：`tests/test_facts_target_isolation.py`（同名 session 不同端口不共享）；回放 26506 场景：知识召回不再产生 artifact。

### Layer 2 角色流水线（P0 + P1，3–4 天）

**已有**：Planner / Executor(Finder) / Reflector+Summarizer / **Refuter(VerifierAgent)** / confirm(Reproducer) / Reporter。

**要补 4 个东西**

**(a) Chain 状态机自动推进（P0，最高优先）**
- 事故 #4 的直接修复。
- `deepagent/chain.py` 增加：
  ```python
  def next_tasks(planner, product: str) -> list[dict]:
      """链上 blocked_at 的下一步 → 确定性任务（confirm_* / enumerate_actions）。"""
  ```
  规则：
  - `blocked_at ∈ {管理员会话, session}` 且已有 `auth_session` → 返回该链 `steps[next]` 的 `param_candidates` 生成 `confirm_file_read` 任务（每个候选参数一条，最多 2 条）。
  - `blocked_at ∈ {template写入, upload}` 且已有会话 → 返回 `enumerate_actions` + `confirm_upload`。
  - 无链可推 → 返回空，planner 自由发挥。
- `executor` 在 `cred_spray_found` / `verify_session` 成功时调用 `chain.next_tasks()`，把结果写进 `planner.deterministic_tasks`，下一轮 planner **必须先执行**（`_fallback_if_no_tasks` 已有类似路径）。
- 日志：`chain_auto_advance product=chanzhi step=file_read params=['theme','path']`。

**(b) 威胁模型补全（P1，1 天）——不是从零新建，是补齐现有骨架**
- 现状：已有 LLM 版威胁模型（`PlannerContext.threat_model`，`context.py:179`；首轮产出 `planner.py:767`；归一化 `graph_support.py:165`；后续轮注入 `planner.py:439`；EP# 可解析回 URL，`test_llm_scenarios.py:56`；实跑日志 `threat_model_stored assets=4 entry_points=8`）。
- 缺的是规范要求的**完整性闭环**，补四件事：
  1. **确定性种子**：`deepagent/threat_model.py` 先从 `surface_facts` 推 `{assets, boundaries, entry_points, assumptions}`（后台/上传/DB 入口→资产；登录页→边界；EP 带 auth_required/reachable/source），再与 LLM 产出**合并**（LLM 只能补充，不能删掉确定性 EP）。
  2. **威胁清单与验证计划绑定**：每条 threat 必须有 `entry_id + precondition + impact + test_case`；init 轮每个 EP 至少 1 个 case（`planner._apply_threat_coverage` 校验，缺则补 pending case）。
  3. **门禁**：init 没有有效 `threat_model` → 不进入执行（下一轮强制补，连续 2 轮缺失则 `stop_reason="no_threat_model"`）；EP 未覆盖时 `_should_continue` 不得判 `goal_achieved`。
  4. **持久化与呈现**：写入 `session_state`（跨 run 复用/对比）；报告"测试范围/威胁模型"章节引用（assets/边界/EP/覆盖率）。
- 验收：`_normalize_threat_model` 单测 6 例（限量/去重/空值/合并种子/缺 threat 门禁/EP# 解析）；24868 类无人机提示跑里 EP 覆盖率 ≥80%。

**(c) Synthesizer（P1，1 天）**
- `deepagent/synthesizer.py`：
  - 去重键：`(vuln_type, origin+path, param)`
  - 定级：L1 有 `poc.request/response/artifact`；L2 有完整 `evidence_card` 且 refute=SURVIVED；L3 仅 suspected；L4 加固建议
  - 严重度：CWE/影响映射表（文件读取/命令执行 high，信息泄露 medium…），**与证伪票数无关**
- 在 summarizer 生成报告前调用，产出 `state.planner.findings`；报告按 L1/L2、L3、L4 三档分节。

**(d) 覆盖账本（P1，半天）**
- `metrics.fact_coverage` 已有数据；planner 增加硬约束：**已 `used` 的路由×参数组合不得再派任务**（`duplicate_task_skipped` 已有指纹去重，扩展为"同 URL+同参数"级）。
- 未测参数清单（`untried_params`）非空且链卡在 `file_read` 时，强制注入 `confirm_file_read` 候选。

**验收（Layer 2）**：本地 28935 mock（`theme=L2ZsYWc` 有 flag）加一条评测：**不给提示**，只给"蝉知门户，拿 flag"，要求 ≤6 轮、≤300s 内出现 `goal_artifact_found tool=confirm_file_read`。

### Layer 3 证据与 Finding Schema（P1，1–2 天）

按文章 §7 做 **Web 版适配**（不要照抄 file:line）：

```python
# deepagent/finding.py
class EvidenceCard(BaseModel):
    entry: dict          # {url, method, auth}  攻击者可达入口
    primitive: str       # sqli/file_read/idor/upload/weak_cred
    requests: list[dict] # 完整请求（方法/URL/参数/会话标签）
    baselines: list[dict]# 对照请求与差异（长度/摘要/状态）
    artifact: str = ""   # 读到的目标物（flag/文件头）
    reachability: dict   # {default_on, auth_required, precondition}
    refute: dict         # {verdict, votes, rebuttal}（VerifierAgent 产出）

class Finding(BaseModel):
    id: str              # SV-000123
    status: Literal["CANDIDATE","SURVIVED","CONFIRMED","REFUTED","DUPLICATE"]
    confidence: Literal["L1","L2","L3","L4"]
    severity: Literal["critical","high","medium","low","info"]
    cwe: str
    title: str
    evidence: EvidenceCard
    verification: list[dict]   # ≥1 SURVIVED 才可 status=SURVIVED
    poc: dict = {}
    fix: dict = {}
    provenance: dict           # {finder, run_id, target_fp}
```

- `confirm.py` 的返回值映射进 `EvidenceCard`（现在已有 evidence/probe/requests，补齐即可）。
- 报告门禁：`status∈{CONFIRMED,SURVIVED}` 且 `confidence∈{L1,L2}` 才进"漏洞"；其余降档。
- 测试：`tests/test_finding_schema.py`（缺 evidence 校验失败、L3 不进漏洞节）。

### Layer 4 知识（P1，1 天）

1. `known-chains.yaml` 的蝉知"主题下载"条目**升级为可执行**：
   ```yaml
   - name: 后台主题/文件下载接口参数路径穿越 → 任意文件读取
     prereq: 后台 admin 会话
     entry: /admin.php?m=ui&f=downloadtheme
     steps:
       - kind: file_read
         params: [theme, path, file, template]
         encodings: [raw, urlencode, base64, safe64]
         verify: confirm_file_read
     evidence: 响应体为文件原文；未登录为登录跳转
   ```
2. 新增 `knowledge/reference/login-surfaces.yaml`：产品 → `{front:[...], back:[...], fields:{user:[account,username], pass:[password,pass]}}`；`find_login_targets` 先查表、再回退启发式（替代现在硬编码的 chanzhi 正则）。
3. 新增技能 `chanzhi-admin-theme-read`（登录→downloadtheme→编码矩阵→confirm）与 `admin-console-enum`（后台 JS 抽控制器/动作）。
4. `param_probe` 的编码矩阵默认含 `base64/safe64`（现在有，但 planner 不知道何时用——技能里写清"看到 theme/file/path 参数先试编码"）。
5. 知识注入口径：`known_chain` 返回的条目在提示词中标注 `[known-chain:<product>] 假设，需现场验证`，且不计入"已确认"。

### Layer 5 评测与回归（P1–P2，2 天）

| 用例 | 断言 |
|---|---|
| `chanzhi-nohint`（本地 28935） | ≤6 轮、≤300s、`goal_artifact_found` 来自 `confirm_file_read` |
| `chanzhi-hint`（历史 24868 剧本） | 4 轮内完成（回归） |
| `facts-isolation` | 两个端口交替跑，互不出现对方 fact |
| `knowledge-provenance` | 知识召回不产生 artifact（已有） |
| `stale-code` | 改一行代码后 `serve.py --restart`，`/health.code_fp` 必须变化 |
| `report-gate` | L3 finding 不出现在"漏洞"章节 |

评测命令：`python -m eval.run_eval --targets eval/targets.yaml --case chanzhi-nohint`；CI 入口 `scripts/check.py`（pytest + 评测冒烟）。

---

## 5. 不要做的事（反模式，来自规范 §15 + 本项目踩坑）

1. **不要再加一个"LLM 审查员"角色**：Refuter 已存在且已带 A/B/C/D 四轴 + 机器校验；再加只会更慢更飘。
2. **不要用 JSON 流式渲染**：planner/reflector 的 JSON 只进 `thinking` 折叠区（已定）。
3. **不要让模型写事实/证据**：facts 只能由工具结果产生，模型只能引用。
4. **不要把"知识库召回"当证据**（已修，写进回归）。
5. **不要用 PowerShell 改中文静态文件**（PS5.1 GBK 会毁文件，已踩两次）。
6. **不要裸 `Start-Process` 起服务**（#5 的教训），统一走 `scripts/serve.py`。

---

## 6. 排期与验收

| 阶段 | 内容 | 工时 | 验收 |
|---|---|---|---|
| P0-1 | Layer 0 运行时契约 + serve 脚本 | 0.5d | 新鲜度自检通过 |
| P0-2 | Layer 1 目标隔离 + facts 分区 | 1d | 串扰回归通过 |
| P0-3 | Layer 2(a) 链自动推进 + 覆盖账本 | 1.5d | `chanzhi-nohint` 用例通过 |
| P1-1 | Layer 2(b)(c) ThreatModel + Synthesizer | 1.5d | 报告三档分节；L3 不进漏洞 |
| P1-2 | Layer 3 Finding Schema + 门禁 | 1.5d | schema 测试 + 报告门禁 |
| P1-3 | Layer 4 知识（login-surfaces/链参数/技能） | 1d | 登录口选择命中率 100%（两靶场） |
| P2 | Layer 5 评测矩阵 + CI 冒烟 | 2d | 6 用例全绿 |

**总目标度量**
- 无提示端到端成功率：chanzhi 2/2（28935 + 历史 24868 剧本）
- 误报：L1/L2 之外不进"漏洞"，0 例知识召回误报
- 重复劳动：同 URL×参数重复请求占比 < 10%（`metrics.tool_gap/duplicate_task_skipped` 统计）
- 环境事故：0 次"跑的是旧代码"

---

## 7. 与规范的差异说明（诚实版）

规范假设目标是源码仓库（file:line、semgrep、PoC 单测）；本项目目标是**在线 Web 靶场**，
因此：
- `source/sink` → **入口 / 危险原语（读文件、执行命令、越权数据）**；
- `flow` → **请求链**（登录 → 会话 → 触发请求），每跳带方法/URL/参数/会话；
- `Reproducer` → `confirm_*` 工具（已有三态），PoC = 可重放的请求 + 响应差异 + 目标物；
- `Fixer` → 报告里的修复建议（本项目不落地改目标代码，不建 Fixer 角色）。

---

## 七、P0 实施记录（2026-12-05 当天完成）

按本文档 P0 三项落地，全部带测试与验收证据。

### Layer 0 · 运行时契约

- `deepagent/runtime_info.py`：`STARTED_AT`、`code_fingerprint()`（进程内缓存）、`identity(port)`、`mismatch()`。
- `/health` 返回 `identity{port,pid,started_at,code_fp,python}`，`_SERVER_PORT` 由 `--port` 写入。
- `scripts/serve.py`：`--restart`（杀监听者→等端口→启动→校验指纹，退出码 2/3/4/5）、`--status`；`kill_pid` 三级回退（taskkill /F /T → psutil → taskkill）。
- 验收：
  - `python scripts/serve.py --port 8012 --status` → `local_fp == remote_fp`；
  - 改代码后 `--restart`，指纹随文件变化；重复健康检查 <0.05s；
  - 新增 `tests/test_runtime_identity.py`。
- **验收中发现并修掉一个自身 bug**：指纹最初用 `rglob("*")` 扫 `deepagent/`，会遍历 `data/chroma` 几万个文件，单次 8 秒；`/health` 是 async 端点 → 每次健康检查阻塞事件循环 8 秒，服务在 WS 连接后表现为"假死"。修复：`os.walk` 在目录层剪掉 `data/.logs/__pycache__`，指纹按进程缓存一次，`/health` 改同步端点（线程池执行）。
- 环境限制（已实测）：DSH 会话里由工具调用 fork 的 detached 子进程会随作业对象关闭而退出；在 DSH 中服务须作为后台作业启动，`serve.py --status` 仍可校验。

### Layer 1 · 目标隔离

- `deepagent/target_scope.py`：`target_fingerprint/slug/same_target/target_from_goal/is_same_or_child`。
- `caido_facts.py`：`Fact.target_fp/port/run_id/captured_at`；`FactStore` 路径 `<sid>.<目标slug>.facts.jsonl`；`add()` 拒收异目标事实；`load()` 丢弃无指纹旧事实；`set_active_session/for_session/reset_session` 按 `(sid, fp)` 键。
- `chat_server._run_agent` 启动时按 goal 计算目标指纹并 `set_active_session`。
- 新增 `tests/test_facts_target_isolation.py`（6 例）。

### Layer 2a · 链自动推进

- `chain.next_tasks(planner, product, goal)`：要求已有认证会话；链上 `file_read` → 最多 2 条 `confirm_file_read`（theme/download 路径优先）；`upload` → `enumerate_actions` + `confirm_upload`。
- `PlannerContext.deterministic_tasks`；planner 注入阶段（consent 之后）去重后前插到 `current_tasks`；executor 每轮结束时调用 `_auto_advance_chain`。
- 新增 `tests/test_chain_auto_advance.py`（5 例）。

### 回归

`python -m pytest tests -q` → **776 passed**（新增 17 例）。



## 八、P1 实施记录（2026-12-05，当天完成）

### Layer 3 · Finding Schema + 报告门禁

- 新增 `deepagent/finding.py`：
  - `EvidenceCard`：`entry{url,method,auth}` / `primitive` / `requests[]` / `baselines[]` / `artifact` / `reachability` / `refute{verdict,votes,rebuttal}` / `raw_rows`；
  - `Finding`：`id=SV-xxxxxx`、`status`（CANDIDATE/SURVIVED/CONFIRMED/REFUTED/DUPLICATE）、`confidence`（L1–L4）、`severity`、`cwe`、`title`、`evidence`、`verification[]`、`poc`、`fix`、`provenance{finder,run_id,target_fp,round}`；
  - `reportable()`：**只有 `CONFIRMED/SURVIVED` 且 `L1/L2` 才进"漏洞"节**；`has_artifact()` 用目标物正则判 L1；
  - `from_confirm()` 把 `confirm.py` 的三态映射为：confirmed+artifact→L1 CONFIRMED、confirmed 无 artifact→L2 SURVIVED、weak→L3、inconclusive→L3、refuted→L4 REFUTED；
  - `dedupe()`：同 `(类型, origin, path)` 只留最强，旧记录合并而不是丢弃。
- 新增 `deepagent/synthesizer.py`：`collect/render/counts/has_reportable/machine_facts_text`；报告提示词与兜底报告都只引用它产出的"机器判定事实"。
- 接线：`PlannerContext.findings`；`nodes/executor.py` 对**每一条** `confirm_*` 结果写 Finding（日志 `finding_recorded`）；`agents.py` 报告提示词新增「机器判定事实」段和四条硬规则（✅且 L1/L2 才算漏洞、❔进"疑似"、❌不算、L3/L4 不进漏洞节）。

### Layer 2(b) · 威胁模型补全（在现有骨架上补）

- 新增 `deepagent/threat_model.py`：
  - `seed_entry_points(surface)`：从确定性测绘结果生成入口点（过滤静态资源、按 URL 关键字标 `auth_required`），**不依赖 LLM**；
  - `merge(llm_model, seeded)`：LLM 只能补、不能删确定性入口；同 URL 复用 LLM 给的 id；
  - `coverage(model, history)`：按"是否被 http_* / confirm_* / response_diff / probe_param 访问过"计算覆盖账本；
  - `bind_cases()`：把 test_plan 用例绑到 `entry_id`（按 URL 或路径匹配）；
  - `render_report_section()`：报告"测试范围（覆盖账本）"节。
- 接线：`nodes/planner.py` 首轮存模型前先 `merge` 种子（`threat_model_seeded`）、成功 `bind_cases`（`threat_cases_bound`）、失败累加 `threat_model_failures`；`threat_hint` 末尾追加"未覆盖入口本轮必须排到（覆盖账本，不是建议）"。

### Layer 4 · 知识

- 新增 `deepagent/knowledge/reference/login-surfaces.yaml`：chanzhi（前台 `/index.php?m=user&f=login`、后台 `/admin.php?m=user&f=login`）、yzmcms、wordpress、phpmyadmin、generic 的登录口表。
- 新增 `deepagent/login_surfaces.py`（`match_product/entries_for/known_targets/merge_targets`）；`cred_spray.find_login_targets(product=...)` 先查表、再回退启发式，后台入口优先；`spray_surface` 透传 product。
- 新增技能 `chanzhi-admin-theme-read`（theme 参数 base64 读 flag、file 下载备选）、`admin-console-enum`（后台控制器枚举）。
- `chain.render_prompt()` 对 `assumption=True` 的已知链加"（假设·未验证，不计入已确认）"标记，避免 known-chain 骨架被当成已确认事实。

### 回归与验收

- 新增单测 24 例：`tests/test_finding_schema.py`（10）、`tests/test_threat_model.py`（8）、`tests/test_login_surfaces.py`（6）；`test_skill_lib.py` 的 known tools 补 `confirm_*`/`skill_get`。
- 全量：**800 passed in 37.7s**。
- 过程中修掉：`binding` 顺序导致入口点 id 漂移、`login-surfaces.yaml` 的 `zentao?` 使 YAML 解析失败、`spray_surface` 传 `product=` 打破旧测试桩（TypeError）→ 加兼容回退。
- 冒烟时发现一个会静默毁掉 P1 的问题：`synthesizer.collect` 只遍历 list，而运行态 `planner.findings` 是 dict（id→dict），导致**每条确证都进不了报告**、报告退化成“零发现”。已改为 dict/list 双支持，并用桩 planner 冒烟：confirmed+artifact → `F-9fd7c242 CONFIRMED L1 reportable=True`，`counts` 正确、`machine_facts_text` 输出 ✅ 行。
- 说明：中途两次"全量挂起"是 PowerShell 管道缓冲造成的假象（pytest 进程本身已结束/未阻塞），改为写日志文件后稳定 37s。

### 尚未覆盖（P2 待做）

1. 评测：把 `eval/` 扩成"预置漏洞靶场 + 断言"，覆盖 four-axis 对抗与覆盖账本；
2. Fixer / 权限矩阵：按工具分级（只读/改状态/执行）落地并在报告里给修复建议；
3. 威胁模型门禁的"硬失败"（连续两轮无效 → `no_threat_model`）未启用，先观察一轮误伤率；
4. 报告前端的三档分节样式（L1/L2 vs L3 vs L4 颜色）待 UI 化。

## 八·续、P1 验证记录（2026-12-05 当天完成，含验证）

### Layer 3 · Finding 与上报门禁

- 新增 `deepagent/finding.py`：`EvidenceCard`（entry/primitive/requests/baselines/artifact/
  reachability/refute）、`Finding`（id/status/confidence/severity/cwe/evidence/verification/
  poc/fix/provenance），状态 `CANDIDATE/SURVIVED/CONFIRMED/REFUTED/DUPLICATE`，置信 `L1..L4`；
  `reportable()` 仅允许 `CONFIRMED/SURVIVED` 且 `L1/L2`；`from_confirm()` 做三态→等级映射
  （confirmed+artifact→L1，confirmed 无 artifact→L2，weak/inconclusive→L3，refuted→L4）；
  `dedupe()` 同类型同路径留最强；`render_md()` 输出"已确认/疑似/已排除"三档。
- 新增 `deepagent/synthesizer.py`：`collect()` 从 planner.findings（dict/list 双支持）+
  confirmed_vulns 重建；`machine_facts_text()` 给报告提供 ✅/❔/❌ 事实清单。
- 接线：executor 对**每条** confirm 结果写 Finding（`finding_recorded`）；报告提示词强制
  "L1/L2 才进漏洞、L3 进疑似、L4 进排除"，兜底报告直接由 synthesizer 渲染。
- 验证（p1v9）：`F-09b31513 CONFIRMED L1`，报告「五、已确认漏洞」给出位置/参数/证据/
  请求细节/影响；「六、疑似风险」列模板写入等 L3；「七、未覆盖范围」列出 EP 覆盖 0.4。

### Layer 2(b) · 威胁模型补全

- 新增 `deepagent/threat_model.py`：`seed_entry_points()` 从 surface 确定性推 EP
  （过滤静态资源，admin 类 URL 标 auth_required）；`merge()` 保种子、复用 LLM 条目 id；
  `coverage()` 按 path 统计覆盖（只认 http_*/confirm_*/response_diff/probe_param/verify_session）；
  `bind_cases()` 给 test_plan 补 entry_id；`render_coverage()/render_report_section()`。
- 接线：planner 首轮 normalize 后 `threat_model_seeded` 并 `bind_cases`（`threat_cases_bound`），
  失败计 `threat_model_failures`；`threat_hint` 末尾附覆盖账本硬提示（"未覆盖入口本轮必须排到"）。
- 修复：`seed_entry_points` 原先只认绝对 URL（归一化 surface 是相对路径 → 种子恒空），
  改 `_abs()` 用 `surface["target"]` 补全；首轮无测绘事实时下一轮补种（`threat_model_seeded_late`）。
- 验证（p1v1→p1v9）：`threat_model_stored assets=4 entry_points=4/5`，EP 覆盖账本出现在报告。

### Layer 4 · 知识

- 新增 `deepagent/knowledge/reference/login-surfaces.yaml`（chanzhi/yzmcms/wordpress/
  phpmyadmin/generic 的 front/back 登录口与字段）与 `deepagent/login_surfaces.py`；
  `cred_spray.find_login_targets(product=)` 合并已知入口，`known_targets()` 把 yaml 的
  `fields` 映射成 `user_field/pass_field`（否则 spray 用 username/password，打不中 `account`）。
- 新增技能 `chanzhi-admin-theme-read`（theme/file 编码矩阵）与 `admin-console-enum`；
  `chain.render_prompt` 给 assumption 链加"假设·未验证"标注。

### 验证中修掉的四个集成缺陷

1. `login_surfaces._surface_origin` 只看 routes/forms 的绝对 URL → 相对入口拼出 `:///admin.php`；
   改优先 `surface["target"]`，无 origin 不给候选。
2. `cred_spray.spray()` 字段名固定 username/password → 从 `target["fields"]` 推导
   （`account` 等），离线验证 `found=True attempts=1`。
3. 会话 Cookie 只在内存：续跑/新图丢 adminsid → `http_client` 落盘
   `deepagent/data/cookies/<session>.cookies.json`（`_load_cookies/_save_cookies`）。
4. 链自动推进把任务留给"下一轮"，而最后一轮注入的任务没机会执行（p1v6 rounds_exhausted）→
   executor `_auto_advance_chain` 改 async **当轮立即执行**并登记 Finding；
   同时 `_file_candidates` 优先链 entry（否则从 surface 路由挑成 `editTemplate`，p1v8 全 refuted），
   上传分支不再被"模板"关键字误触发（`not has_upload_kind` 守卫）。

### 验收（本地 28935 蝉知 mock，p1v9）

- `cred_spray` 命中 `admin/12345` → `cred_spray_found`；
- 同轮 `chain_auto_advance_exec confirm_file_read` → `verdict=confirmed`；
- `finding_recorded F-09b31513 L1 CONFIRMED`；
- `goal_artifact_found round=1 token=NSSCTF{...} tool=confirm_file_read`；
- 报告 4221 字，含「五、已确认漏洞」「六、疑似」「七、未覆盖」；
- 全量测试 808 通过（含新增 chain entry/字段推导/Cookie 落盘用例）。

### 已知边界

- EP 覆盖只到 0.4（第 1 轮即命中目标物提前结束，属正常早停）；
- 威胁模型消费方仍主要是提示词，报告"测试范围"章节已渲染但未做机器校验；
- L3 的证据卡字段（flow/sanitizer）在 Web 场景下是占位，暂由 reachability 表达。


---

## 九、P2 实施记录（2026-12-05，评测矩阵 + 冒烟）

### 交付物

- `langGraph/eval/cases.py`：六个用例
  - `facts-isolation`（同 session 名、不同目标端口的事实互不可见）
  - `knowledge-provenance`（`knowledge_search` 的旧 flag 不得被当成目标物）
  - `report-gate`（只带 L3 的 findings，报告不得出现"已确认漏洞"）
  - `stale-code`（改一行代码 + `serve.py --restart`，`/health.identity.code_fp` 必变）
  - `chanzhi-nohint` / `chanzhi-hint`（真实跑：≤6/≤4 轮、≤300s、flag 必须由 confirm 拿到）
- `langGraph/eval/run_cases.py`：`--case all|fast|slow|<name>`、`--json`；失败退出码 1。
- `langGraph/scripts/check.py`：`pytest tests` + `eval.run_cases --case fast`；`--slow` 跑全量六用例。
- `langGraph/tests/test_eval_cases.py`：把纯函数用例接进 pytest（三条）。

### 实测（2026-12-05 晚）

- `fast`：**3/3 PASS**（facts-isolation / knowledge-provenance / report-gate）。
- `stale-code`：**PASS 29.4s**，指纹 `ec31d868dc8e6f7a` → `abcddf811c1bdad7`（8013 端口，结束自动 taskkill）。
- `chanzhi-hint`：**PASS 110.9s**，`rounds=1`、`flag_in_report=True`、`by_confirm=confirm_file_read`、`stop=goal_achieved`。
- `chanzhi-nohint`：当前**不稳定**——2026-12-05 22:50 这轮 52.7s 内模型用 `http_request` 直接读到 flag
  （`by_confirm=False`），且 planner 把 `total_rounds` 设成 1，第 1 轮后被判 `rounds_exhausted`。
  这暴露的是"模型自己定轮数上限"的鲁棒性问题（计划把 `total_rounds` 下限钳到 2），不是环境故障；
  fast 档不跑它，`--slow` 才跑。

### 实现中修掉的问题

1. `_run_agent` 复用固定 session 名 → 上一轮的 `session_state`（round/total）被带进来，第二轮就 `rounds_exhausted`；
   改为 `session-<时间戳>`（用例之间完全隔离）。
2. `Fact` 断言前必须 `save()`（`add()` 只进内存）。
3. `finding.from_confirm(result, round_no=..., target_fp=..., run_id=...)` 是 keyword-only。
4. `scripts/serve.py` 默认就是"启动"，`--restart` 才杀旧进程；用例里拼 `--start` 会报错。

### 已知限界

- `chanzhi-nohint` 是"无提示上限 6 轮"的对抗用例：模型若在前两轮选不到 `confirm_file_read(theme)`，
  到第 6 轮也会以 `rounds_exhausted` 结束；它是**指标**（成功率/轮数），不是每次必须绿的 CI 门。
  `scripts/check.py` 的 fast 档不跑它，`--slow` 才跑。
- `tests/test_http_cookie_persist.py` 在全量套件里偶发 `WinError 10053`（本地测试 HTTP 服务线程竞争），
  单跑稳定通过；不涉及产品逻辑，已在测试文件注释说明。

---

## 十、P3 实施记录（2026-12-05，红蓝裁决）

### 设计

`confirm_*` 只做"正向确认"；一条 finding 在被写进报告前，还要过一次**红蓝对抗**：

| 检查 | 问题 | 命中后的处理 |
|---|---|---|
| red | 同一请求再打一次，现在还 confirmed 吗？ | 明确 `refuted` → REFUTED / L4；blocked/inconclusive/error（会话过期、登录页、抖动）→ **不改档**，记 INCONCLUSIVE |
| decoy | 把目标参数换成诱饵值（`/__rb_decoy__`）还 confirmed 吗？ | 仍 confirmed → SURVIVED / L2（值不敏感，不能声称"特定值读特定文件"，但仍可上报） |
| anon | 去掉会话还 confirmed 吗？ | 仍 confirmed 且证据声称需要会话 → SURVIVED / L2（未授权访问，不算越权） |

只有"明确 refuted"才降 L4；环境类结果不否证已有证据——这是 P1 验收时踩过的坑
（红队重放撞上登录页，把真 flag 的 finding 误降成 L4，报告漏洞节变空）。

### 实现

- `deepagent/redblue.py`：`adjudicate(finding, tool=, arguments=, run_tool=)`、`DECOY`、`CONFIRM_TOOLS`；
  裁决票写回 `finding.verification[]` 与 `finding.provenance["redblue"]`，理由追加到 `finding.fix`。
- `deepagent/nodes/executor.py`：在 `finding_recorded` 之前，对 `reportable()` 的 finding 调裁决；
  `_rb_run_tool` 用同一个 `meta_executor` 重放工具——注意必须拆 `{"success", "output"}`，
  否则 `verdict` 读不到（实测导致红队"永远失败"）。
- 不新增 HTTP 实现：编码矩阵/Cookie/预检都复用 confirm 工具本身。

### 测试与验证

- `tests/test_redblue.py` 7 例：红队明确 refuted→L4、红队 inconclusive→保持、decoy→L2、anon→L2、
  全过→保持 L1、非 confirm 工具不变、`_rb_run_tool` 拆包。
- 端到端（本地 28935，`eval.run_cases --case chanzhi-hint`）：
  - 迭代 1：`redblue_adjudicated reason=red_failed` → L4（红队拿到的是 `{"success","output"}` 包装，verdict 空）→ 修拆包；
  - 迭代 2：`reason=decoy_confirmed` → 初版降 L3（mock 对任意 theme 值都返回 flag）→ 改为 L2；
  - 迭代 3：`redblue_adjudicated reason=decoy_confirmed`、`finding_recorded confidence=L2 status=SURVIVED`、
    `goal_artifact_found`、用例 **PASS 110.9s**。
- 边界：本地 mock 对任意 `theme` 值返回同一 flag，decoy 必命中；真实目标上 decoy 通常 refuted，
  会保留 L1。两种结果都不影响"flag 是否找到"的判定（artifact 来自工具输出）。

---

## 十一、P3.1 实施记录（2026-12-06，两套对抗票合并）

### 背景
P3 上线后存在一个裂缝：VerifierAgent 的 LLM 证伪票（A/B/C/D 四轴）写在
`vuln["refute"]`，redblue 的重放票写在 `finding.verification`，两者互不知情。
一条 finding 可能"LLM 判 REFUTED、重放判 SURVIVED"却仍按 L1 进报告。

### 合并规则
`finding.combined_verdict()` 统一裁决两类票：

| 票集合 | 合并结论 | status / confidence |
|---|---|---|
| 任一票 REFUTED（LLM 或重放） | REFUTED | REFUTED / L4，不可上报 |
| LLM + 重放都存在且全 SURVIVED | SURVIVED | 保持（有 artifact 才 L1） |
| 缺一方票 / 任一 INCONCLUSIVE / 重放 WEAK | WEAK | SURVIVED / 最多 L2，仍可上报 |

- `reportable()` 直接拒绝合并结论为 REFUTED 的 finding；
- `apply_bundle()` 在 finding 入账前归一 status/confidence；
- 报告渲染加一行「对抗验证：LLM 证伪: SURVIVED · 重放: red=✓ decoy=✓ → **SURVIVED**」。

### 接线
- `deepagent/nodes/executor.py`：redblue 之后，对仍可上报的 finding 调
  `VerifierAgent.evaluate(cand, [{"tool","result"}])`，把票写入
  `verification[]`（`kind=llm_refute`），再 `apply_bundle`。
  环境变量 `LLM_REFUTE_ON_FINDING=0` 可关（离线/调试）；无 verifier 时记
  `llm_refute_skipped` 并按 WEAK 处理（最多 L2，不伪称 L1）。
- `deepagent/redblue.py`：所有重放票带 `kind=replay`；原有 REFUTED/WEAK 路径不变。
- `deepagent/finding.py`：新增 `KIND_LLM_REFUTE/KIND_REPLAY`、`combined_verdict`、
  `add_llm_verdict`、`apply_bundle`、`render_verification`、`to_verifier_vuln`。

### 验证
- 新增 `tests/test_verification_bundle.py` 8 例（任一 REFUTED 降级、全 SURVIVED 保 L1、
  缺票降 L2、INCONCLUSIVE 降 L2、redblue 票带 kind、渲染、证伪者读原始回读优先）。
- 全量 **826 passed**（31.3s）。
- `eval.run_cases --case chanzhi-hint` 跑了四次，前三次各暴露一个接线问题，第四次全绿：
  1. 指纹 `2f2953bc0b772b66`：PASS 122.6s，`llm_refute_verdict verdict=REFUTED` → L4。
     原因：喂给证伪者的是带红蓝 WEAK 结论的 finding JSON，证伪者顺着"WEAK"判死；
     改为 `to_verifier_vuln(..., result=原始工具输出)`，证伪者只读原始回读。
  2. 指纹 `059897f3bd1111b1`：PASS 140.2s，**没有 llm_refute 日志**。原因：flag 由
     `chain_auto_advance_exec`（链自动推进的当轮立即执行）拿到，该路径直接
     `from_confirm` 入账，绕过了 `_adjudicate_finding`；改为两条产生 finding 的路径
     统一走 `_adjudicate_finding` + `_record_finding`（同 id 强结论覆盖弱结论）。
  3. 指纹 `bdc370e53a4f2c21`：PASS 85.9s，证伪者对真 flag 仍误判 REFUTED（只看到半截
     响应摘要）；加安全阀：原始输出含 artifact 时把 LLM 的 REFUTED 降为 INCONCLUSIVE
     （`llm_refute_overridden_by_artifact`），合并 WEAK → L2。
  4. 指纹 `3488b2710a442f03`：PASS 111.8s（`rounds=1`），报告
     `eval-hint-1796539112.report.md`（4875 字）含「## 五、已确认漏洞」与
     「对抗验证备注：该 finding 被标记为 WEAK（LLM 证伪: INCONCLUSIVE · 重放: decoy=weak）」，
     `by_confirm=True`、artifact 正确。

### 边界
- 证伪票每次多 3 次模型调用，只对可上报 finding 触发（通常 0–2 条）。
- 证伪者只看到单个工具响应摘要，响应很长或被截断时可能误判真证据；安全阀把
  REFUTED 降为 INCONCLUSIVE，代价是该条最多 L2（不伪称 L1）。
- 重放票依赖目标在线；目标抖动记 INCONCLUSIVE，合并为 WEAK。
- L1 的严格条件是"合并 SURVIVED + artifact + 两类票齐"，缺任何一项都只到 L2。


## 十二、缺口补齐（2026-12-06，1-4 项）

| # | 缺口 | 实现 | 证据 |
|---|---|---|---|
| 1 | 链状态不随执行推进 | `deepagent/chain.py: advance_by_session()`（身份类卡点命中即清 `blocked_at` 并推进 next）；`executor` cred_spray 命中后 `auth_session_optimistic` + `chain_advanced_by_credentials`；planner 在 `chains_applied` 前再推进一次 | v5 会话 `chain-1.next="推进：后台模板编辑写入"`；`tests/test_chain_advance_session.py` 4 例 |
| 2 | 无威胁模型照样开测 | `deepagent/threat_model.py: gate_stop_reason()`；planner 更新轮补种失败累加 `threat_model_failures`，≥2 → `stop_reason="no_threat_model"`；reflector 直接 summarize；文案「威胁模型缺失（拒绝开测）」 | `tests/test_no_threat_model_gate.py` 5 例 |
| 3 | 覆盖账本没接进 planner | 新模块 `deepagent/coverage_ledger.py`（`route_param_key/should_skip/note_task/render_hint/untried_from_history`，`_LIMIT=3`，只约束重试型工具）；executor 跳过并计 `skipped_coverage`；planner 提示行 + `untried_params` 供链推进 | `tests/test_coverage_ledger.py` 6 例 |
| 4 | 报告无三档、门禁字段不可见 | `synthesizer.machine_facts_text()` 追加证据/前提/payload 行；`done.findings` 下发；`main.js: renderFindings` 三档条带 + `app.css .findings-strip` | 前端语法检查通过；详情待前端截图验收 |

**回归**：`python -m pytest tests -q` → **840 passed in 34.13s**（忽略已知 Cookie 落盘 flake 文件）。

**未闭环**：①链推进后"同一轮自动 confirm 拿 flag"只验证到状态推进，未在盲跑里复现（v5 预算 2 轮耗尽）；②`no_threat_model` 与覆盖跳过均只有单测，没有端到端构造；③第 4 项 UI 未截图。


## 十四、能力补齐：情况汇报（2026-12-06）

**问题**：用户问"现在有什么进展/还剩什么/下一步/卡在哪"时，旧路径把它当普通追问，
让模型对着事实卡自由发挥——小场景（刚开跑）和大场景（几十轮、多漏洞）答案形态不一，
容易漏掉"未完成/阻塞"，也容易把计划里已执行的用例又说成"待做"。

**做法（确定性优先）**：新增 `progress` 意图，回答不经过模型，直接读落盘数据拼固定五段。

1. **分类**（`deepagent/session_chat.py:progress_question`）：
   - 强词：进展/进度/跑到哪/还剩/卡在/阻塞/在做什么/完成多少/跑完没/还有哪些没… → 直接 progress；
   - 弱词：状态/下一步/接下来/还差/缺什么 → 必须带疑问语气（`？/什么/哪/多少/没/吗/呢/怎么`）；
   - 顺序：新目标 > 重扫 > **progress** > 报告 > 继续 > 普通追问。这样"把报告发我"仍走 report，
     "还有哪些目录"（问已发现事实）仍走 chat。
2. **取证**（`progress_brief`）：会话状态（目标/停止原因/链）、事件流（任务次数/轮次/工具成败/
   确证次数/最近一轮小结/未答问题）、计划用例、报告是否存在。事件流由 `event_log` 逐事件落盘，
   **运行中也能读到最新进度**，不是等结束后再总结。
3. **渲染**（`render_progress`）：固定五段——当前进展 / 已完成 / 未完成 / 下一步 / 关键阻塞，
   每段最多 5 条；空段给明确文案（"最近一轮没有待执行任务"/"当前没有阻塞"），末尾标注数据来源。
   大场景靠"每段截断"保持一致，小场景靠同一模板避免"什么都还没有"式空话。
4. **接口**：`chat_server._answer_progress` 发 `start{mode:"progress"}` → `done{mode:"progress", summary, progress}`，
   前端把 `mode=progress` 渲染成普通 agent 气泡并标"情况汇报"，不走报告卡，可继续追问。
5. **测试**（`tests/test_session_chat.py`，+5 例，文件共 30 例；全量 **846 passed**）：
   分类命中（进展/进度/还剩/下一步/卡住/还有哪些没）、分类不误伤（"还有哪些目录"→answer、
   "继续测"→continue、"把报告发我"→report）、brief 读事件与状态（轮次/工具失败/确证/待执行/阻塞/next）、
   无数据文案、结束态与 artifact 去重（`done` 后无运行事件 → 已结束；报告里重复 token 只留一个）。
6. **端到端证据**（服务日志 + WS 探针 `_probe_progress.py`，会话 `flow1206181721`）：
   - `现在有什么进展？` → `mode=progress`，`【当前进展】已结束（goal_achieved）…`
   - `还有哪些接口可以利用` → `mode=chat`
   - `把报告发我` → `mode=report`（5395 字）
   探针 `RESULT PASS`（3/3）。

**边界**：进度来自事件/状态快照，若某轮尚未落 `progress` 事件，只能显示到"已开始、等待首个回合"；
计划的细粒度用例状态以 planner 最近一次 `test_plan` 为准，可能与实际执行有少量滞后——
因此"未完成"只列最近一轮 `tasks` 里真实待执行项，不用计划用例充数。

## 十五、Strix 方案：会话状态机与「重定向误判」问题（2026-12-06）

> 本文档是总方案。此前对话里口头列的 Strix 借鉴项，实际落盘的是：结构化证据
> `deepagent/evidence.py`、预算 `deepagent/budget.py`、报告数据附录 `deepagent/report_md.py`、
> 覆盖账本五态 `deepagent/coverage_ledger.py` 扩展（含 8 例测试 `tests/test_strix_p0.py`）。
> 本节补记其后暴露的「登录→会话」问题与修复方案；已于 2026-12-07 实现（见 §十六）。

### 15.1 现象（跑测 `strixp0c`，2026-12-06）

目标为本地蝉知 mock（`http://127.0.0.1:28935/`），goal 里已明确给出
「后台口令 admin/12345、后台接口 `/admin.php?m=ui&f=downloadtheme`、参数 theme 用 base64」，
但 agent 仍未取得后台会话，报告写成「管理员口令可用于登录」，却被 302 挡在后台外。

### 15.2 证据（`deepagent/data/sessions/strixp0c.events.jsonl`）

| 事件 | `tool_end.brief` | 含义 |
|---|---|---|
| `GET /admin.php` | `status=301, len=0, final_url=/admin.php` | 未登录被重定向 |
| `POST /index.php?m=user&f=login` | `status=200, len=267, final_url=...login` | 落点仍是登录页（登录被拒/字段不对） |
| `GET /admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc=` | `status=302, len=0` | 后台仍视为未登录 |
| `cred_spray` | 空 brief | 命中与会话可用性不可见 |

工具的 `brief` 只有 `status/len/final_url/elapsed`，**没有**：重定向链与 `Location`、`Set-Cookie`、
落点身份（是后台首页还是登录页自身）。`POST 登录 → 200` 因此看起来像成功。

### 15.3 根因（四层，从表到里）

1. **工具契约丢字段**：`http_request` 把 302 链折叠成最后一跳，不返回 `redirect_chain`、
   `set_cookies`、`landing.is_login_page`；判定所需证据在工具出口就没了。
2. **“命中”≠“已登录”**：`cred_spray` 的 hit 只代表口令在某个入口被接受，返回的 cookie
   可能是前台 `frontsid`；后续 `_post_auth_probe` 拿它打后台 → 302。
3. **登录口未区分**：蝉知前台 `/index.php?m=user&f=login`（frontsid）与后台
   `/admin.php?m=user&f=login`（adminsid）字段相同、语义不同；goal 文字引导了前台入口，
   `find_login_targets` 又倾向首个可 POST 表单，于是打错口。
4. **Caido 与事实层没有“认证态”**：直连 httpx 不经过 Caido；`caido_facts` 的 auth parser
   依赖已入库流量，且 facts 只记 `status/len/digest`，不记 `set_cookie` 变化与 `location`。
   Caido 是流量仓库，不是会话状态机——“看得见”不等于“看得懂”。

### 15.4 本质

缺一个**身份状态机**：

```
登录请求 → 是否收到 Set-Cookie？→ Cookie 是否被后续请求接受？
→ 落点是否为受保护页（而非登录页/302 回登录）→ 才叫 authenticated
```

现有链路把这条判断交给了模型“读响应猜”，而工具输出恰好不提供判定字段。

### 15.5 修复方案（按性价比排序）

| 优先级 | 改动 | 验收 |
|---|---|---|
| P0-1 | `http_request` 返回 `redirect_chain[{status,location}]`、`set_cookies[名字]`、`landing{is_login_page, same_as_login}`；brief 直接给 `login_ok=false, reason=redirected_to_login` | 同一请求 brief 能看出“POST→302→登录页” |
| P0-2 | 新工具 `login_session(login_url, user, pass, session, verify_url)`：POST → 跟 302 → 比对 cookie jar 前后 → 用受保护页验证 → `{ok, session, cookie_names, landing}`；`cred_spray` 命中后调用它，而不是把 hit 当已登录 | 日志 `login_session ok=true` 后才允许 `post_auth_probe` |
| P1 | `verify_session` 正证据：后台索引页 200 且含后台菜单/管理标记才算通过；301/302/登录页一律否 | `/admin.php` 不再用 301/403 反向确认 |
| P1 | facts 增 `auth` 事实（cookie 名、受保护页 200、登录页指纹），直连请求也镜像入库 | planner 能引用 `auth` 事实而非猜 |
| P2 | `login_surfaces` / `find_login_targets` 后台入口优先；凭据已知时确定性先打后台登录 | 盲跑先 POST `admin.php?m=user&f=login` |
| P2 | 浏览器只做“可选 JS 渲染器”（按单页调用），不接管全部请求 | 仅用于 JS/反爬页面 |

### 15.6 报告口径同步

口令命中只能进「疑似/前提」，**会话验证通过且受保护页可读**才算「已确认」；
禁止把“admin/12345 可登录”写成“已确认漏洞”。

### 15.7 当前状态

- 本节记录问题与方案；实现与验证见 §十六（2026-12-07）。
- 复现材料：`deepagent/data/sessions/strixp0c.events.jsonl`、
  `deepagent/data/sessions/strixp0c.report.md`、截图 `langGraph/_flow/strixp0/report.png`。

## 十六、Strix 方案实施记录：登录会话状态机（2026-12-07）

按 §15.5 的顺序落地 P0-1 → P0-2 → P1 → P2，全部带单测。

### 16.1 P0-1 工具契约补字段（`deepagent/mcp/executors/http_client.py`）
- `request()` 新增：`redirect_chain[]`（status + location，最多 6 跳）、`set_cookies[]`（只回 Cookie 名，值不回传）、
  `landing{is_login_page,title,final_status}`、`login_ok`、`login_reason`。
- 判定：POST 且落点不是登录页 → `login_ok=True`；落点是登录页 → `login_reason="landing_is_login_page"`；
  非 POST → `"not_login_request"`。原始证据（raw JSON）里一并保存链与 Cookie 名。
- 前端工具卡 brief 增加 `redirects`（如 `301→/admin.php?...`）与 `set_cookies`。
- 测试 `tests/test_http_redirect_contract.py` 4 例。

### 16.2 P0-2 新增登录会话状态机（`deepagent/session_login.py`）
- `login(client, login_url, user, password, session, verify_url, user_field, pass_field)`：
  ①GET 登录页自动识别字段（account/username…）；②POST（不跟随）拿原始 3xx + Set-Cookie；
  ③对比登录前后 Cookie 名；④回访受保护页；三步都成立才 `ok=True`。
- 失败原因可读：`landing_is_login_page / no_set_cookie / session_not_verified / missing_input / error`。
- 接入：`chat_server`/`run_agent` 注册 `login_session` 工具（显式参数，避免 MetaExecutor 签名过滤）；
  `cred_spray.spray_surface` 命中后必调它，payload 增 `login_session/login_ok/login_reason`，
  失败记 `cred_spray_login_rejected`——命中口令不再等于“已取得会话”。
- 测试 `tests/test_session_login.py` 4 例。

### 16.3 P1 verify_session 正证据（`deepagent/semantics.py`）
- 通过条件收紧为：200 + 非登录页 + **正文含后台标记**（管理/后台/退出/菜单/dashboard/logout）；
  不通过返回 `reason`（login_page / no_admin_marker / login_redirect / status_xxx）与 `evidence`。
- 测试 `tests/test_verify_session_positive.py` 3 例。

### 16.4 P1 auth 事实以标记为证据（`deepagent/caido_facts.py`）
- `_auth_facts` 的 `admin_page_open` 从“路径像后台 + 200”改为“200 + 后台标记 + 非登录页”，
  避免把后台路径的空白页/跳转壳页当已登录；Set-Cookie 仍落 `auth_cookie` 事实。
- 测试 `tests/test_auth_fact.py` 3 例（后台页→事实、普通 200→无、Set-Cookie→cookie 事实）。

### 16.5 P2 登录口顺序
- `login_surfaces.known_targets` 已按 back→front 排序，`merge_targets` 已知入口优先；
  本次未改代码，仅确认行为（后台口先打）。

### 16.6 实测证据（本地蝉知 mock）
`_probe_login_flow.py`（直接走 `spray_surface`，不经过 LLM）：

```
found: True
login_ok: True reason:
login_session: {"ok": true, "reason": "", "cookie_names": ["adminsid"],
  "redirect_chain": [{"status": 301, "location": "/admin.php?m=admin&f=index"}],
  "verify": {"ok": true, "status": 200,
             "evidence": "回访 http://127.0.0.1:28935/admin.php?m=admin&f=index → 200 / 547B（会话有效）"}}
```

- 对比：改造前只凭“POST 301”就写“命中”，后台页实际打不开（strixp0c 报告）。
- 服务已用新代码重启：8012，`code_fp=01db4b7978720d7b`。

### 16.7 边界
- `login_session` 会再 POST 一次（1 次额外请求）用于取证；命中前 `spray` 自己的回访仍保留。
- “后台标记”是启发式：纯英文后台若既无中文也无 dashboard/logout 字样可能误判未登录；
  此时 `reason=no_admin_marker` 可读，报告不会写“口令可用”。
- 未做：浏览器渲染兜底（JS 站点仍需可选浏览器）；Step 4 的“直连镜像”复用既有 `flow_from_result`，未新增字段。

## 十七、报告门禁字段与 SARIF/CSV 导出（2026-12-07）

对应 2026-12-07 「Strix 九项」盘点里尚未实现的两项：#1 Finding 门禁字段、
#2 SARIF/CSV 导出。两项都在输出层，不改扫描/利用路径。

### 17.1 #1 Finding 门禁字段（`deepagent/finding.py`、`deepagent/evidence.py`）

新增字段：
- `Finding.poc_script_code`：可直接执行的 curl 复现命令（不含密钥，提示用已有会话）；
- `Finding.assumptions`：结论成立前提（如“需要有效登录会话”）；
- `Finding.exchange_ids`：证据条目编号，`evidence.build()` 现在给每条证据发
  `exchange_id=EV-<sha1(method|url|round|ts)[:10]>`，finding 直接引用。

门禁（`gate_missing` / `ensure_gate` / `apply_gate`）：
- 入账前先 `ensure_gate` 尽量补：poc 由 entry/requests 生成 curl；assumptions
  由 `reachability.precondition` 推导；exchange_ids 从证据卡取；
- 补不出的 L1/L2 → 降 `CANDIDATE/L3`，`verification` 追加
  `{"engine":"report_gate","verdict":"DOWNGRADED","missing":[...]}`，
  日志 `finding_gate_incomplete`；
- 证据卡 `requests` 为空但 `entry.url` 存在时，按 entry 补一条请求记录（避免
  工具只给证据文本、没给 rows 的路径被误降档）；
- 漏洞节渲染新增「复现命令 / 成立前提 / 证据编号」三行。

### 17.2 #2 SARIF 2.1.0 / CSV（`deepagent/report_export.py`）

- `to_sarif(findings, target=...)`：ruleId 优先 CWE，level 按 severity
  （critical/high→error，medium→warning），locations=目标 URL，
  properties 带 status/confidence/reportable/param/assumptions/poc/exchangeIds，
  `partialFingerprints.tsecFindingId` 用于去重。
- `to_csv_flat(findings)`：一行一条，列含 reportable/url/param/assumptions/
  poc_script_code/exchange_ids，供漏洞管理平台导入。
- 会话落盘：`session_state.remember_run(findings=...)` 新增 `_trim_findings`，
  把 finding 摘要（含三个门禁字段）写入 `<sid>.session.json`。
- REST（只读）：`GET /api/sessions/<sid>/report.sarif`、
  `GET /api/sessions/<sid>/report.csv`。

### 17.3 测试与验证

- `tests/test_finding_gate.py` 5 例：字段自动补齐、外部 evidence_struct 复用、
  缺 exchange 降档、旧路径 from_vuln_dict、render_md 三行；
- `tests/test_report_export.py` 6 例：SARIF 结构/等级映射、CSV 表头与行、
  空输入、remember_run 落盘 findings、路由注册；
- 全量 `pytest tests`：**881 passed**（新增 11 例）；
- 真实跑测（本地蝉知 mock，flow-p12）验证：报告漏洞节含复现命令/前提/证据编号，
  done.findings 仍为 reportable=true（门禁未误伤正常结论），
  `GET /api/sessions/<sid>/report.sarif` 返回 200 且 results 非空。

### 17.4 边界

- `poc_script_code` 是“同会话请求模板”，不自动带入 Cookie 值（避免报告泄密）；
- exchange_ids 只关联到证据条目，不等价于 Caido 流量 id（外部流量仍靠
  `evidence.response` 原文对照）；
- SARIF 的 `ruleId` 在无 CWE 映射时用 `SEC-<TYPE>`，GitHub 侧显示为自定义规则。

## 十九、P0 推理地基（2026-12-07）

**目标**：让 agent 每轮"有明确的验证靶子、读压缩后的状态、看结构化观测"，而不是重读原始 JSON。

| 项 | 实现 | 文件 |
|---|---|---|
| P0-1 假设账本 | `Hypothesis`（claim/test/expected_signal/status/evidence/note），按 id 合并、同 claim 去重；planner 每轮只带"开放 ≤5 + 已否证 ≤6"；任务未绑定假设时记 `hypothesis_gate_missing` | `deepagent/hypothesis.py`、`nodes/planner.py` |
| P0-2 滚动状态卡 | `state_brief.build()` 确定性生成（目标/轮次/工具数/目标物/已确认/开放假设/已否证/阻塞/下一手），≤1800 字符，作为 T0 段注入 planner | `deepagent/state_brief.py`、`nodes/planner.py` |
| P0-3 观测层 | 每个工具结果压成 `changed/signal/implication` 三行（目标物/命令执行/源码泄露/认证跳转/拒绝/异常/404 七类信号），保留最近 40 条 | `deepagent/observation.py`、`nodes/executor.py` |

**LLM 必填不靠谱时的兜底**：`hypothesis.from_reflection()` 从 `confirmed_vuln/next_direction/blocker_updates` 推导条目，保证账本不会因模型漏字段而空转。

**实测（本地 28935，盲跑）**：
- planner 提示词：15,585 → 13,983 字符（预算 14,000，自动挤掉 `ctf_payloads/domain/cwe_patterns`）；首轮 10,767；
- `reflector_hypothesis_updated open=1 total=3`；
- `hypothesis_gate_missing` 在第 1 轮触发一次（任务未绑定假设，软门禁只记录不阻塞）；
- 报告正常生成，`goal_achieved`。

**已知未闭环**：状态卡目前"加法"注入（未把 surface/chains 原文降档替换，降幅有限）；假设绑定仍是软校验（是否升硬门禁需再跑一轮观察误伤）；`state_brief` 优先用反思器版本、未启用时用确定性版本。

**测试**：`tests/test_p0_reasoning.py` 11 例；全量 **903 passed**。

**补充（同日复跑）**：知识绑定/同输出/威胁模型三段在状态卡存在时降为 T1，实测 planner 原始段 15,994 → 13,921 字符（预算 14,000）；假设账本跨轮累积到 `open=2 total=6`。仍未达到 ≤10k 目标，原因在 surface_facts/skeleton 等 T0 原文段，下一步按“状态卡替换原文”继续压。

**第二步（状态卡替换原文）**：`surface_facts` 在卡存在时重渲染为 1200 字符短版并降为 T1；`surface_skeleton` 降 T5，`asset_panel/chain_notes/facts` 降 T2；卡存在时提示词预算收紧为 `min(默认, 10500)`。实测长篇段 `15,577 → 10,395` 字符（预算 10,500，自动丢弃 `asset_panel/skill_payloads/kb_payloads/ctf_payloads/domain/surface_skeleton/cwe_patterns`），e2e 仍 `goal_achieved`，全量 903 passed。

**代价/风险**：预算收紧后手册类补充段（产品 payload、CVE 模式）在段多时会整段丢弃；首轮 `bootstrap` 若与种子段叠加可能被截断。后续可按"命中场景才注入对应 payload 段"替代全量塞入。

## 二十、三处实战修复：停止原因 / 登录态回放 / 报表入参（2026-12-08）

**背景**：25092 实测（6 轮/54 工具/351.7s）已经拿到 `/www.zip` 源码泄露和 `/api/users` 明文口令、`/api/login` 登录成功，但随后没有再用会话回放 `/api/update`、`/api/list`，最终 `stop=goal_achieved` 且 `artifact` 为空；报表里同工具多行共用第一份入参。

1. **停止原因**（`nodes/reflector.py`）：轮数耗尽分支的“confirmed_vulns → goal_achieved”增加 `goal_artifact.token` 条件；无目标物时落 `no_finding/blocked`，不再假成功。
2. **登录态回放**（`nodes/executor.py`）：`_post_auth_probe` 之后调用 `_replay_auth_surface`——从 endpoint facts 取最多 6 个 URL，用新建的会话重放，结果回到本轮 results 并入账 facts；`_pick_replay_urls` 负责去重/限定。解决“未登录探测→看到登录页→判入口不存在”。
3. **报表入参**（`_flow_run4.py`）：参数映射由 `(round, tool)` 改为 `(round, desc)`，取不到再退回 tool，避免同工具多行共享第一份参数。

**测试**：新增 `test_login_replay_and_stop.py`（stop 2、入参 1、pick 2）与 `test_auth_surface_replay.py`（helper 2）；全量 **910 passed**。

**新发现（待修）**：同日 v2 复跑在 API-only 目标上 2 轮就触发 `no_threat_model` 收尾（15:34），还没到登录/回放环节——威胁模型门禁应对“零 surface”豁免，或降级成软提示。

**补充（同日）**：v2 复跑暴露 
o_threat_model 对 API-only 目标过严（零 route/form，2 轮即停）。已改为软门禁：只要存在测试计划/已知链/技术栈，就只记软提示、不累计失败、不写 stop_reason；新增 material 参数与两例测试，全量 **912 passed**。

## 二十一、自主性修复：源码审计 / 提问事实核对 / 沙箱放行（2026-12-08）

针对 24041 自主跑测（无任何线索）暴露的三个卡点，做了三项修复：

1. **Python 沙箱放行源码审计**（`deepagent/mcp/executors/PythonExecutor.py`）
   - 白名单加 `zipfile/io/pathlib/codecs`，`_ALLOWED_PATHS` 增加 `%TEMP%`；
   - 线上实测：此前 18 次 `安全验证失败: 禁止导入模块 zipfile/io`，修复后不再出现（仅剩语法错误被拦）。
2. **提问前先核对事实**（`deepagent/graph_support.py`）
   - `_fact_satisfies_blocker`：facts 里已有 `.zip`/源码、或已拿到凭据时，不再问用户要；
   - `_blocker_self_serviceable`：只对 generic 类（源码/测绘/构造/重放）跳过提问，`param/credential` 照旧问；
   - 线上日志：`fallback_question_skipped_self_service`、`fallback_question_skipped_by_facts` 按预期触发。
3. **源码审计助手 + 提示**（`deepagent/source_audit.py`、planner `source_audit_hint`）
   - `source_audit(path)` 一次返回：框架版本、控制器公开动作（含 `auth=False` 未鉴权标注）、路由行、unserialize/命令执行等 sink 及行号片段；
   - 沙箱注入 `source_audit`/`source_snippet`，execute_python 工具描述里可见；
   - planner 在 facts 出现 `.zip` 时注入 T0 提示，要求用 `source_audit` 而非手写解压/正则。

**验证**：`tests/test_autonomy_fixes.py` 6 例通过（沙箱放行、事实核对、source_audit 输出、未鉴权动作识别）；聚焦回归 26 例通过。
**24041 复跑**：n24041c 中 generic 提问已被跳过，但 agent 未调用 `source_audit`，重复 3 次 credential 提问后 `blocked_by_user`；随后靶场下线（全部 node4 实例 TCP 拒绝），n24041d 无法完成。待靶场恢复后按 `source_audit` 提示复跑验证到 flag。

## 二十、P0 核心循环：意图编译 + DVM 证据复核（2026-12-08 晚）

**目标**：把"执行任务"从"做了什么"升级为"验证了什么假设、证据是否成立"。

1. **意图编译** `deepagent/intent.py`
   - `TaskSpec`：hypothesis / purpose / observation / expected / preconditions；
   - 弱假设（"探测攻击面""尝试获取""继续"等复述型）自动替换为按工具的默认假设与成功判据；
   - executor 在任务执行前 `compile_task()`，结果 task 里带 `intent`，供反思/报告追溯。

2. **DVM 证据复核** `deepagent/verifier.py`
   - confirm_* 返回 `confirmed` 时，executor `_dvm_probe()` 用证据 URL **独立重发一次只读请求**，
     按响应内容（flag 特征、/etc/passwd、uid=、登录页、空响应、SQLi 长度差）判 accept/refute/unknown；
   - refute → 结论降级 INCONCLUSIVE（`dvm_refuted`），accept 才入库 confirmed_vulns（`dvm_accepted`）；
   - evidence 结构（method/url/status/excerpt）随结果保存，供报告"证据与复现"。
   - 兼容两条结果路径：meta_executor 包装（`output`）与自动推进拆包结果（无 `output`）。

3. **测试**：`tests/test_intent_verifier.py` 12 例（编译/弱假设替换/文件读取判据/SQLi 判据/DVM 探针 accept + refute）；
   全量回归见当轮日志。

**验证**：本地 28935 线索跑两次，agent 均直接走 `verify_session/enumerate_actions` 捷径、未调用 confirm_*，
DVM 未被实跑触发；因此本轮以单测（含 FakeMeta 走 `_dvm_probe` 真实分支）为证据，标"代码完成、实跑待触发"。
**遗留**：①用"必须 confirm 才能出漏洞"的实验目标触发实跑；②compile 目前是确定性默认值，LLM 编译（Reflector 出假设 → 编译任务）未做；
③planner 提示词里的假设绑定仍来自 P0 的 hypothesis 账本，未与 intent 合并。

## 二十三、链推进去产品化与 Strix 借鉴（2026-12-09）

**背景**：`chain.next_tasks` 与 `executor._post_auth_probe` 里写死过 `/admin.php?m=ui&f=downloadtheme`、`theme`/`file` 参数、`/flag` 取值和"蝉知"分支，还各有一份重复定义（Python 后定义覆盖先定义，改错一份不生效）。目标：删重复、去产品化、按 Strix 思路改进推进。

**1）删重复**：`chain.advance_by_session` 由 2 份收敛为 1；`executor._post_auth_probe` / `_adjudicate_finding_sync` 各留 1 份（删掉后定义的第二份）。

**2）去产品化（通用推导层）**：
- `classify_action(url, params, method)`：仅用通用词汇（download/read/upload/exec…）把动作分成 read/upload/exec/write；
- `surface_actions(planner)`：从 `surface.routes` + `surface.forms` 推导动作清单（去重）；
- `probe_values(goal)`：取值优先用目标里显式路径（如"读取 /data/config.php"），其次目标含 flag 时 `/flag`，最后 `/etc/passwd` 一类通用路径；
- `next_tasks`：候选顺序 = 链 entry（文本里可抠出的路径）→ surface 动作 → `_file_candidates` 兜底；参数 = URL 查询参数 → 表单字段 → `planner.untried_params` → 链文本里的通用参数名 → `file`；
- `_post_auth_probe`：凭据命中后只从 surface read 动作里选，不再有产品分支；
- `_skill_ctx` 的占位取值也不再写死 `/flag`。
- 测试：`test_chain_auto_file_first.py`/`test_chain_auto_advance.py` 改用通用夹具（`/module/download?file=`），并加"chain.py 不得出现目标写死字面量"的回归测试。

**3）Strix 借鉴（已落地部分）**：
- **能力清单驱动推进**：`render_advance_hint()` 把 surface 动作按 read→upload 排序成"候选边"，带参数与建议工具，注入 planner 的 `chain_view_hint`——模型每轮都能看到"下一跳能打哪里"，而不是自己猜；
- **负证据记忆**：`note_trial()/ _is_refuted()` 把 confirm_* 结论写进 `planner.chain_trials`（最近 80 条），`next_tasks` 跳过已 refuted 的 `(url,param,value)`，避免同一组合反复烧轮次；
- **证据门禁**：保留 `normalize_chain` 的"have 必须有可追溯证据"（无证据降级 unknown），推进只认响应证据；漏洞结论仍由 DVM 独立复核；
- **未做（诚实）**：①Strix 式独立验证子代理（隔离上下文/权限）；②DAG 分支的期望值规划（目前单链 + 候选排序）；③exec/命令类动作缺对应 confirm 工具；④多身份（普通用户/管理员）并行验证。

**测试**：新增 `tests/test_chain_advance_ranked.py` 4 例；链相关 27 passed；`test_p0_reasoning/test_convergence_dedupe_auth/test_auth_surface_replay/test_autonomy_fixes/test_strix_p0` 63 passed；全量见当轮日志。

**原则（开发约定）**：不为任何单个靶场写死路径、参数、取值或产品名；动作/参数/取值一律从 `surface` + `goal` 推导；同一逻辑只允许一份实现。

## 二十四、注入类漏洞方向补齐（2026-12-09）

### 现状缺口
方向矩阵此前只有 文件读取/注入类(SQLi)/越权/上传/弱口令 有 `confirm_*` 三态工具；命令注入、模板注入、XSS、开放重定向 只有 `probe_param`/`http_fuzz` 的差异探测，没有"已确认/已排除/证据不足"的判定，报告也无法把这类结果写成可复核结论。

### 本次补齐
- `deepagent/confirm.py`：抽 `_inject_probe`（打标记 → 看响应是否带标记/解码）为一次性生成 4 个工具：
  - `confirm_cmdi(url,param,session)`: 标记 `NSSM<6hex>`，测 `;echo M`、`|echo M`、`$(echo M)`、反引号；响应含标记才 CONFIRMED，只 200 变化 → INCONCLUSIVE，回显过滤 → REFUTED。
  - `confirm_ssti(url,param,session)`: 随机数乘积当标记（`{{a*b}}`/`${a*b}`/`#{a*b}`），出现乘积才确认。
  - `confirm_xss(url,param,session)`: `<svg onload=alert(M)>` 原样出现才确认；被转义/编码 → REFUTED。
  - `confirm_redirect(url,param,session)`: 跳到外域且 Location/正文含标记才确认；内部跳转 → REFUTED。
- 注册：`run_agent` 工具表 4 个 `_inject_tool(...)`；planner 工具描述补口径（"页面有变化≠漏洞"）；`intent.DEFAULTS` 补默认假设；`metrics` 计入 HTTP/PROBE 工具集。
- 测试：`tests/test_confirm_injection.py` 4 例（标记命中/无标记、乘积、原样与转义、外域与内跳）全绿；全量 **941 passed**（标准 ignore 3 个依赖 mcp 的用例）。
- 验证：服务重启后 fp `393d87c5781f5af8`；`flow-inject2` 在 28935 上跑一轮，观察 planner 是否会用新工具。

### 已知边界
- 只做"回显型"验证；盲注/时间型（sleep/延时）、存储型 XSS、重定向链组合 未做。
- 命令注入探测会向目标发 `echo` 片段，只允许在授权目标上使用；报告仍要求 L1/L2 才进"已确认"。

## 二十六、登录链三修：会话校验候选 / 泄露凭据自动登记 / 目标物硬校验（2026-12-09）

### 1) 会话校验的后台首页候选（修"登录成功却判未登录"）
`semantics._ADMIN_CANDIDATES` 从 5 条 chanzhi 路径扩展为 16 条通用后台首页（`/admin/index`、`/admin/home`、`/admin/dashboard`、`/admin/user/index`、`/index/index`…）。只描述路径形状，不认目标；实测 29924 `verify_session` 由 404 变 `verified=true url=/admin/index`。

### 2) 泄露凭据自动登记（修"随机口令靶场打不动"）
`executor._harvest_credentials(results, planner)`：任意工具结果里出现 `username/user/account` + `password/passwd/pwd` 的 JSON 字段即登记到 `planner.leaked_creds`（去重、上限 20），并把 `http_status_map` 记下（登录后回放用）。planner 提示词新增【泄露凭据】段。实测 29924：`cred_leak_recorded added=1` → 下一轮用该口令 `POST /api/login` → `登陆成功!` → `verify_session verified=true`。

### 3) 登录后回放（401/403 接口）
`_post_auth_probe` 增加：登录拿到会话后，回放登录前 401/403 的 URL（≤8 个，GET+session），按状态码变化判活，日志 `post_auth_replay`。本靶场无 401/403 预置接口，未触发，机制待有该形状目标时验证。

### 4) goal_achieved 必须带机读目标物
`_goal_achieved_safe` 开头硬校验 `planner.goal_artifact.token`；没有目标物一律返回 False（修 29924 曾出现的"goal_achieved 但 artifact 为空"误报）。测试同步更新。

### 验证
- 新增 `tests/test_cred_harvest.py` 3 例、`tests/test_verify_session_candidates.py` 2 例；全量 **964 passed**。
- 29924 复跑：6 轮 / 36 工具 / `rounds_exhausted`，登录链已通；`/api/update` 反序列化载荷仍未构造（下一步）。

## 二十七、源码 sink → 利用任务（通用，不认目标）（2026-12-09）

- `planner._top_sinks/_render_sink_hint/_sink_tasks`：从 `planner.source_audit` 取 sink（按 unserialize > command_exec > eval > include > file_read > extract 排序），在链视图注入【源码 sink】提示（file:line + 下一步动作），并在首次发现时强制排一个 `execute_python` 任务：`source_snippet(path,file,line)` 读上下文，要求确认控制参数后构造 payload 并用 `http.post` 写入入口、再请求触发点；`sink_attempts` 防止重复排。
- 测试 `tests/test_source_sink_tasks.py` 3 例；全量 **967 passed**。
- 边界：payload 构造仍由模型完成（沙箱提供 source_snippet 与 http.*），服务端只保证"一定去读 sink 并尝试利用"，不内置针对某框架的 POP 链。

## 二十八、web_search 工具接入（2026-12-11）

- 新增 `deepagent/websearch.py`：统一的 `search(query, max_results)`，按
  `TAVILY_API_KEY` → `SERPER_API_KEY` → Bing HTML → 百度 HTML → DuckDuckGo HTML 顺序回退；
  返回 `{success, provider, results:[{title,url,snippet}], error?}`，全部网络异常都收敛成结构化错误。
- 注册为工具 `web_search`（`run_agent.py`，描述进 `planner._TOOL_DESCRIPTIONS`）：
  用于 CVE / 框架利用方式 / 报错含义 / 默认口令等公开资料检索，不参与漏洞判定。
- 实现要点：Bing/百度用正则解析结果页（容忍结构变动，解析空即降级）；DDG 结果链接
  `//duckduckgo.com/l/?uddg=` 会还原真实 URL；日志用 stdlib logger 的 %s 格式。
- 测试：`tests/test_web_search.py` 5 例 + `tests/test_web_search_bing.py` 3 例（离线 fixture）；
  全量 **995 passed**；实测 `search("thinkphp 6.0.3 unserialize pop chain")` 走 Bing 返回 3 条真实结果。
- 目标侧硬编码清理（同日）：`capability/graph_support/planner/chat_server/observation/response_diff`
  中的 `www.zip`、`NSSCTF{`、`downloadtheme` 等目标/赛事字面量已改为通用判据（扩展名正则、通用 flag 格式）。

## 二十九、提示/检索层改造：检索指令替代 payload 常驻注入（2026-12-11）

### 改动
- 新增 `_inject_payloads()`（`planner.py`）：`PLANNER_INJECT_PAYLOADS` 默认关；
  关闭时 `kb_hint`/`skill_hint`/`ctf_hint`/`scenario_payload_hint` 不再拼进提示词，
  由模型用 `knowledge_search` / `skill_get` / `web_search` 按需检索。
- 新增 `_retrieval_directive(state)`：从证据键（tech / 最近 error / 首个入口）生成
  【检索指令】小段（T0）：给出 1–2 条建议查询与工具名，强调"查到的结论写入 assumptions"。
  只在有证据键时出现，空则不加。
- 预算：payload 段移除后 hint 预算不变（14000/10500），空间让给 observations/coverage。

### 位置
- `planner.py`：`_inject_payloads`、`_retrieval_directive`；parts 列表新增 `("retrieval_directive", _retr_hint, T0)`。
- 默认行为变化：`PLANNER_INJECT_PAYLOADS=1` 可回退旧行为（payload 常驻）。

### 测试
- `tests/test_retrieval_hint.py` 4 例：证据键→指令、空证据不输出、开关默认关/可开；
- 全量 **999 passed**；服务 fp `ffeb85b79aced896`。

### 验收（进行中）
- 目标 `node4.anna.nssnode.cn:23831`：/ 404（软 404）、/admin 302、/www.zip 200。
- 观察项：`planner_hint_sizes` 中 `kb_payloads/skill_payloads/ctf_payloads` 长度应为 0；
  日志出现 `retrieval_directive` 尺寸；对比每轮 prompt 字符数与首次有效动作轮次。
