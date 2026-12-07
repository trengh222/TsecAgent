# TsecAgent 改造方案：确定性攻击面 + 基础测试矩阵 + 利用链 + 卡点提问

> 目标变更：不再要求"一步打穿靶场"，把交付物从「漏洞报告」改成「攻击面地图 + 已做基础测试 + 可执行的利用链 + 卡点提问」。
> 代码基线：`langGraph/deepagent/`（graph.py 4073 行、chat_server.py 2460 行、agents.py 1008 行），git HEAD 03f3110 + 未提交的 prescan 改动。

---

## 一、为什么要改：20353 实测暴露的 6 个断点

| # | 现象 | 根因（代码位置） | 后果 |
|---|------|------------------|------|
| 1 | 计划 9 轮只跑 3 轮就收尾，A02/A04 全 pending | `graph.py:1119` `_CONVERGE_NO_FINDING_ROUNDS = 3`；`graph.py:1261` `_maybe_converge_rounds()` 连续 3 轮 `no_finding` 就把 `total_rounds` 压到当前轮 | 覆盖度远不够，报告却写"3 轮与计划一致" |
| 2 | 253 条目录"命中"全是首页兜底页 | dirsearch/ffuf 车道无可靠存在性判据；agent 用 `len=` 判断，动态首页长度会变 | 攻击面被假路径稀释，Planner 在假入口上空转 |
| 3 | 认证面只试了一次 `admin/admin` | 没有系统化的"登录/注册/后台/会员中心"基线测试 | 注册开放却没走"注册→登录→会员中心"；后台模块 deny 无跟进 |
| 4 | 拿不出利用链，只有"疑似风险 4 条" | `ReporterAgent` 六节固定模板（`agents.py:808-906`）没有链结构；`PlannerContext.chain_notes` 只是自由文本（≤16 条） | 用户看到的是清单，不是"从哪进、缺什么、下一步" |
| 5 | 卡住时不会问人，只会继续烧轮次或收敛 | 全仓无 ask_user 机制（grep 确认）；`blockers` 只在内部循环 | 缺凭据/缺授权/缺业务信息时无人可问，只能判 no_finding |
| 6 | 场景识别形同虚设 | `graph.py:853` `_scenario_hits()` 只对 goal + 入口 url/params + 上轮任务描述做 regex，最多 2 个，且不回写结构化场景 | 有登录框就只测 SQLi，不会同时覆盖弱口令/验证码/CSRF/注册/枚举 |

另有环境问题（非本次重点）：`execute_shell` 报 `[WinError 5] 拒绝访问`、Chroma 缺 `onnxruntime`（用户已说先不管）、HTTP SDK 健康检查 `probe_proxy` 未导入。

---

## 二、目标架构（数据流）

```
prescan seeds ─┐
首页/表单 HTML ─┼─► surface.py（确定性）─► AttackSurface{tech, baseline, routes, forms, scenarios}
JS 端点/线索  ─┘                              │
                                              ├─► baseline.py → 基础测试任务（确定性生成，不经 LLM）
                                              │        └─► executor 执行 → 结果回填 test_plan
                                              └─► chain.py（known-chains + surface + 已确认/资产）
                                                       └─► ChainGraph{nodes, edges, paths, blocked_at}
Planner ◄── surface 摘要 + chain 摘要 + baseline 待办 + 开放问题
   │
   └─► user_questions（≤2/轮）──WS question──► 前端问题卡 ──answer──► 下一轮/下一次运行
                                                                            │
Reflector ─► confirmed/suspected/blockers ─► chain 更新 ◄───────────────────┘
   │
   └─► 覆盖度收敛：plan 全 done + baseline 全 done → 收尾；否则 blocked_by_user → 收尾并列出问题
Summarizer ─► 新六节报告（攻击面/矩阵/链/卡点）
```

原则：
1. **事实确定、解释由 LLM（v2，见附录 C）**：路径/表单/参数/软404 基线等事实由服务端确定性产出；场景标签与利用链由 LLM 基于这些事实总结，规则仅在 LLM 缺失/引用不实时代替（详见 C.1–C.4），避免既编造入口又僵化分类。
2. **链是结构化的**：不是一段自然语言，而是节点/边/状态，报告和提示词都从同一份数据渲染。
3. **问人是有边界的**：只在"确定性触发"或"Planner 明确声明"时提问，每题必须带 `why` 和 `unblocks`，且有数量上限。
4. **不承诺打穿**：所有链节点只有 `have / missing / unknown` 三态；没有证据不写"已利用"。

---

## 三、模块 1：`surface.py`（新增，确定性攻击面提取）

**位置**：`langGraph/deepagent/surface.py`（约 420 行）

### 3.1 入口

```python
def build_surface(*, goal: str, scan_seeds: list[dict],
                  inventory: str = "", homepage_html: str = "") -> dict:
    """把 prescan 种子 + inventory + 首页 HTML 归一成可规划的攻击面。"""
```

### 3.2 输出结构

```python
{
  "origins": ["http://node4.anna.nssnode.cn:20353"],
  "tech": {"product": "chanzhi", "version": "7.7", "server": "nginx/1.14.2",
           "language": "PHP/5.6.40", "raw": ["generator=chanzhi7.7", ...]},
  "baseline": {"samples": [{"status": 200, "size": 21655, "sha": "ff74..."}],
               "stable": True, "ambiguous": False},
  "routes": [{
      "url": "/index.php?m=user&f=login", "method": "GET", "status": 200, "size": 9513,
      "source": "inventory|dirsearch|js|katana|form",
      "soft404": False, "existence": "real|soft|unknown",
      "params": ["m", "f"], "fields": ["account", "password", "referer"],
      "scenario": ["登录/认证", "后台管理"], "auth_required": None
  }],
  "forms": [{"page": "/admin.php?m=user&f=login", "action": "/admin.php?m=user&f=login",
             "method": "POST", "fields": ["account", "password", "referer"],
             "scenario": ["登录/认证"]}],
  "scenarios": [{"name": "登录/认证", "routes": ["/admin.php?m=user&f=login"],
                 "evidence": ["表单含 password 字段", "下发 adminsid"]}],
  "stats": {"routes": 297, "real": 2, "soft": 253, "forms": 3}
}
```

### 3.3 关键实现点

- **解析 prescan 种子**（kind 与 desc 格式以 `prescan_20353b.json` 为 fixture 开发）：
  - `directory`：`/robots.txt [200] len=0` → `_DIR_RE` 提取 path/status/size；`soft404` 直接取种子字段（m00001 工作已加）。
  - `endpoint`：JS/katana 端点，query 拆分 `params`。
  - `inventory`：desc 里提取 `<form action method>`、`<input name>`、登录/注册页、`generator=`、`Server`、`X-Powered-By`、可达入口列表。
  - `tech`/`target-info`/`port`/`subdomain`：并入 `tech` 与 `origins`，不占路由。
- **存在性判定（修复断点 2）**：`existence` 只认响应体哈希：
  ```
  采样首页 3 次 → baseline_set = {sha256(body)}
  exists(route): status != 200 → 直接判 real（重定向/403 也可能真实）
                 sha(body) in baseline_set → soft
                 size == baseline size 但 sha 不同 → unknown（动态页，必须回抓确认）
  ```
  不再用 `len` 作唯一依据；`soft` 路由仍保留在 surface 里，但 `chain` 与 baseline 只把 `real/unknown` 当入口。
- **场景标签（修复断点 6）**：复用 `graph.py:116` `_load_scenarios()` 的 14 条 regex，但匹配对象扩展为 `path + " " + " ".join(fields) + " " + goal`；再加字段启发式：
  - `password`+`account` → 登录/认证；`password2`/`realname`/`email` → 注册流程；
  - `file`/`upload`/`filename` → 文件上传；`id`/`uid` → API/越权；
  - `q`/`keyword`/`search` → 搜索/查询；`url`/`redirect`/`callback` → SSRF/URL跳转；
  - `path`/`file`/`include`/`tpl` → 文件下载/读取 或 文件包含（看是否带扩展名参数）。
  每条路由最多 3 个场景，按命中证据数排序。
- **提示词摘要** `surface_summary_text(surface, max_chars=3000)`：
  - 只列 `real/unknown` 路由与表单（soft 只给计数："另有 253 条目录命中与首页同哈希，已判软404，仅保留清单不展开"）；
  - 按场景分组：`【登录/认证】EP3 /admin.php?m=user&f=login POST fields=account,password`。
- **不做网络请求**：纯解析（首页 HTML 由 prescan inventory 或一次额外 GET 提供），单测可完全离线。

### 3.4 与 prescan 的接口

- 不新增车道；`_run_prescan` 输出不变。
- `_planner_node` 首轮调用：
  ```python
  surface = state.planner.surface or build_surface(goal=..., scan_seeds=state.planner.scan_seeds,
                                                   inventory=state.planner.surface_inventory)
  state.planner.surface = surface
  ```
  缓存在 `PlannerContext.surface`（新增字段），后续轮只更新 `existence` 与场景。

---

## 四、模块 2：场景矩阵 + 基础测试（`baseline.py` + `baseline-probes.yaml`）

**位置**：`deepagent/knowledge/reference/scenario-playbook/baseline-probes.yaml`（数据）、`deepagent/baseline.py`（约 260 行）。

### 4.1 YAML 结构

```yaml
probes:
  - id: B-LOGIN-1
    scenario: 登录/认证
    title: 登录页/表单基线
    when: {route_regex: "login|signin|m=user&f=login", field_any: [password]}
    tool: http_request
    arguments: {method: GET, url: "{base}"}
    risk: safe                 # safe | auth | harmful
    expect: {status_in: [200], contains_any: ["password", "captcha", "csrf", "rand"]}
    signal: "表单字段 / CSRF token / 验证码 / Set-Cookie 属性"
  - id: B-LOGIN-2
    scenario: 登录/认证
    title: 空凭据与错误凭据基线（判断是否存在账号锁定/验证码阈值）
    tool: http_request
    arguments: {method: POST, url: "{base}", data: {account: "", password: ""}}
    risk: safe
    expect: {status_in: [200, 302, 401, 403]}
    signal: "空提交响应 vs 错误凭据响应差异、锁定提示、重定向目标"
  - id: B-REG-1
    scenario: 注册流程
    title: 注册页可达性与必填字段
    ...
  - id: B-ADMIN-1
    scenario: 后台管理
    title: 后台入口与未授权模块探测（只 GET，不提交）
    ...
  - id: B-UPLOAD-1
    scenario: 文件上传
    title: 上传表单存在性 + 允许类型提示
    risk: safe                 # 只 GET 页面/OPTIONS；实际上传要 harmful 授权
    ...
  - id: B-FILE-1
    scenario: 文件下载/读取
    title: 对已知文件参数做无害路径探测（/robots.txt、/nonexistent）
    risk: safe
    ...
  - id: B-SEARCH-1
    scenario: 搜索/查询
    title: 反射标记 XSS + 错误型 SQLi 两个基线 payload
    risk: safe                 # 只发无副作用 payload
    ...
  - id: B-API-1
    scenario: API 接口
    title: OPTIONS/未授权 GET，记录鉴权响应
    ...
```

覆盖全部 14 个场景（登录/认证、API、上传、搜索、支付、密码重置、注册、评论、个人中心、文件下载/读取、短信验证码、后台管理、SSRF/URL跳转、文件包含），每个场景 1–4 条，总计约 30 条。标记 `harmful` 的只有：真实上传可执行文件、>5 次口令爆破、写/删操作、支付下单——这些必须先拿到用户答案。

### 4.2 生成与评估（都不经过 LLM）

```python
def build_baseline_tasks(surface, done_ids, *, max_tasks=12) -> list[dict]:
    """按 surface.scenarios 匹配 when，生成 executor 可直接跑的任务。"""

def evaluate_probe(probe, result) -> dict:
    """确定性判定 pass/fail/inconclusive + 证据摘录（正则/状态码/长度）。"""
```

任务描述统一前缀 `[基础测试 B-LOGIN-1]`，arguments 里只放确定性参数，不允许多轮改写。

### 4.3 接入方式（关键：服务端强制，不靠 Planner 自觉）

- `_planner_node` 生成 tasks 后做一次**后处理**：若 `round <= 1` 且仍有 `baseline_todo`，把前 N 条（≤6）作为任务前置插入；Planner 的 JSON 里只给 `baseline_todo` 清单用于理由说明。
- 执行结果在 `_reflector_node` 里先走 `evaluate_probe()`，把 pass/fail/inconclusive 写回：
  - `planner.baseline["results"][probe_id]`；
  - `test_plan` 对应方向补/改 case 状态（done/failed），避免 Planner 再手写重复用例。
- 覆盖度收敛（见模块 5）依赖 `baseline_pending == 0`。

### 4.4 与现有工具的关系

全部复用现有工具：`http_request`、`http_fuzz`、`http_surface`、`filter_profile`、`browser_*`（验证码/JS 渲染）、`execute_python`（需要算哈希/对比时）。不新增 MCP 工具，避免 executor 分道改动。

---

## 五、模块 3：`chain.py`（利用链图）

**位置**：`deepagent/chain.py`（约 240 行）。数据来自 `knowledge/known_chains.py:lookup(product, version)`（已有 `known-chains.yaml`，chanzhi 已有 4 条链：后台模板编辑 RCE / 微信原始ID穿越 / 附件上传绕过 / 会员弱口令越权）。

### 5.1 结构

```python
{
  "nodes": {
    "pos:unauth":     {"label": "未认证访问", "kind": "position", "status": "have"},
    "pos:member":     {"label": "会员会话", "kind": "position", "status": "unknown"},
    "pos:admin":      {"label": "后台 admin 会话", "kind": "position", "status": "missing"},
    "vuln:upload":    {"label": "会员上传绕过", "kind": "primitive", "status": "unknown"},
    "sink:rce":       {"label": "命令执行", "kind": "sink", "status": "missing"}
  },
  "edges": [
    {"src": "pos:member", "dst": "vuln:upload", "via": "会员中心上传接口",
     "prereq": "已注册并登录", "confidence": "medium", "source": "known-chains:chanzhi#附件上传"}
  ],
  "paths": [
    {"id": "A", "steps": ["pos:unauth", "pos:member", "vuln:upload", "sink:rce"],
     "blocked_at": "pos:member", "status": "blocked",
     "next": "注册普通账号并登录会员中心，再测上传后缀/内容类型"}
  ]
}
```

### 5.2 构建规则（确定性）

1. **起点**：surface 里 `existence != soft` 的未认证入口（登录/注册/搜索/文件参数/API）。
2. **已知链**：`lookup(product, version)` 返回的每条链拆成 `prereq → entry → sink` 三段，`prereq` 里的 "后台 admin 会话" 映射到 `pos:admin` 节点。
3. **现场证据**：`confirmed_vulns` 把对应 sink 置 `have`；`assets`（credential/cookie/file-read-primitive）置对应节点 `have`；`blockers` 落到边上。
4. **路径搜索**：DFS 深度 ≤4，从 `pos:unauth` 到 `sink:*`；`blocked_at` = 路径上第一个 `missing` 节点；`next` 由节点类型模板化（缺会话→"注册/登录/弱口令"，缺凭据→"读配置/问用户"，缺参数→"对 EP 加参数测试"）。
5. **状态只升不降**：`have > unknown > missing`，由证据更新，LLM 不能直接改（只允许在 JSON 里给 `chain_updates` 建议，服务端校验证据）。

### 5.3 两个渲染器

- `render_chain_prompt(chain, max_chars=1200)`：只给 Planner 看"当前主攻链 + 卡点 + 下一步建议"，避免每条链全量进提示词。
- `render_chain_md(chain, max_paths=4)`：给报告用，格式：
  ```
  链 A：注册会员 → 会员中心上传绕过 → webshell
    状态：卡在「注册会员」（缺少可注册/可登录验证）
    下一步：POST 注册页 account/realname/email/password1；成功后登录会员中心找上传入口
  链 B：后台 admin → 微信设置原始ID路径穿越 → 模板写 → RCE
    状态：卡在「后台 admin 会话」（无凭据）
    下一步：后台弱口令小字典（≤5 次）；或问用户是否有账号
  ```

---

## 六、模块 4：`ask_user`（卡点提问）

### 6.1 状态字段（`context.py:21` PlannerContext 追加）

```python
# ── 卡点提问（服务端与 Planner 共用）─────────────────────────
# 每项: {"id":"Q1","question":"…","options":[…],"why":"…","unblocks":["chain:B#step2"],
#        "asked_round":3,"status":"open|answered|skipped","answer":"…"}
user_questions: List[Dict[str, Any]] = Field(default_factory=list)
# 每项: {"id":"Q1","answer":"…","round":4}
user_answers: List[Dict[str, Any]] = Field(default_factory=list)
# 停止原因：coverage_complete | blocked_by_user | rounds_exhausted | goal_achieved
stop_reason: str = ""
# 结构化攻击面与链（见模块 1/3）
surface: Dict[str, Any] = Field(default_factory=dict)
baseline: Dict[str, Any] = Field(default_factory=dict)
chain: Dict[str, Any] = Field(default_factory=dict)
```

### 6.2 问题来源（两类，优先级从高到低）

| 触发 | 例子 | 实现 |
|------|------|------|
| 确定性触发 | `harmful` 探针待授权；验证码阈值已到；需要邮箱收验证码；缺凭据但链上只差这一环 | `baseline.py` / `chain.py` 返回 `question` 对象，服务端直接登记 |
| Planner 声明 | "目标是否允许注册账号？" "是否有后台账号可提供？" | Planner JSON 新增 `user_questions` 字段（≤2/轮），服务端做去重/限额/字段校验 |

**硬性约束**（写进 Planner prompt 与服务端校验）：
- 必须带 `why`（为什么卡住）和 `unblocks`（回答后能推进哪条链/哪个探针）；
- 每轮 ≤2 条、整轮 ≤6 条，按 question 归一化去重；
- 只问"人知道的"：凭据、授权、业务意图、外部信息（邮箱/源码/内网地址）、验证码；**不问**模型自己能测的东西；
- 不索要第三方凭据；不请求攻击非目标资产。

### 6.3 运行链路

1. `_planner_node` 末尾：`_register_questions(state, raw_questions)` → 归一化、去重、限额，`logger.info("user_question_raised", ids=...)`。
2. `chat_server._run_agent`（`chat_server.py:2064` 流循环内，`node_name == "planner"` 分支）：取新增问题 → 发
   ```json
   {"type":"question","round":3,"questions":[{...}]}
   ```
   并缓存进 `_session_events`（刷新回放）。
3. 前端 `chat.html` 新增 `case 'question'`：渲染问题卡；按钮/输入框提交
   ```json
   {"type":"answer","question_id":"Q1","answer":"没有后台账号，但可以注册"}
   ```
4. `chat_server` 接收循环（`chat_server.py:562` steer 分支旁）新增 `answer` 分支：
   - 运行中：`agent.graph.answers.append({...})`（graph 新增 `self.answers: list`，与 `steering` 同机制）；
   - 空闲：写入 `_pending_answers[session_id]`，下一次 goal 前拼进 enriched goal（`_build_goal_with_memory`）。
5. Planner 提示词注入：
   ```
   ━━━ 待用户确认（open）━━━
   · Q1 是否有后台账号？ why=链B卡在admin会话 status=open
   ━━━ 用户已回答 ━━━
   · Q1 → 没有，但可以注册（第4轮）
   ```
   已回答的问题对应的 `blocked_at` 节点允许尝试下一跳；open 的仍禁止重复问。
6. 结束条件（配合模块 5）：若剩余未完成用例/探针**全部**依赖 open 问题 → `stop_reason="blocked_by_user"`，`should_continue=False`，报告列出"待您确认清单"；用户回答后在同一 thread 重新发起 goal（checkpoint 已有状态）继续。

### 6.4 UI（`chat.html`）

- 新增问题卡样式：标题「需要你确认（N）」，每条：问题、`why` 灰字、`unblocks` 标签、选项按钮（若有）+ 自由输入；提交后变「已答」并显示答案。
- `done` 事件带 `pending_questions`：若任务因卡点结束，在完成卡片下方显示「仍待确认：…」提示条。
- 运行中回答走 `answer` 消息（不打断任务）；空闲时回答直接触发一次"继续"（前端发 goal："继续，用户已回答 Q1: …"）。

---

## 七、模块 5：收敛与轮数（覆盖度驱动）

替换 `graph.py:1261` `_maybe_converge_rounds()` 的判定：

```python
def _coverage_state(planner) -> dict:
    cases = [c for d in (planner.test_plan or {}).get("directions", []) for c in d.get("cases", [])]
    return {
        "plan_pending": sum(1 for c in cases if c.get("status") == "pending"),
        "baseline_pending": len(planner.baseline.get("todo", [])),
        "blocked": sum(1 for c in cases if c.get("status") == "blocked"),
        "open_questions": sum(1 for q in planner.user_questions if q.get("status") == "open"),
    }
```

停止规则（按顺序）：
1. `plan_pending == 0 and baseline_pending == 0` → `stop_reason="coverage_complete"`，正常收尾；
2. `plan_pending > 0` 但全部 case 状态 `blocked` 且 `open_questions > 0` 且 `round >= 2` → `blocked_by_user`，收尾并列出问题；
3. 轮数跑满 → `rounds_exhausted`；
4. 连续 `no_finding` 只用于**方向级 pivot**（`_ZERO_GAIN_ROUNDS` / `force_pivot` 逻辑保留），不再单独决定全局收尾；`_CONVERGE_NO_FINDING_ROUNDS` 降级为"覆盖度已完成后可提前 1 轮"的辅助条件。

同时删除/改写 `graph.py:1119`、`1121` 的全局语义注释，日志新增 `stop_reason`（`graph.py:2868` 附近）。

---

## 八、模块 6：报告重构（`agents.py:797` `ReporterAgent.generate_report`）

新六节（`agents.py:808-906` prompt + `build_fallback_report` 同步改）：

1. **结论摘要**：能否利用、需要什么前提、本次为何停止（`stop_reason`）。
2. **确定性攻击面**：产品/版本/中间件、端口、真实可达入口（排除软404，给出计数）、表单清单、真实路径 vs 软404 统计。
3. **基础测试矩阵**：表格 `场景 | 探针 | 结果(pass/fail/inconclusive) | 关键证据`；未执行项标注原因（待授权/待回答/预算）。
4. **已确认问题**：沿用现有 confirmed 证据格式（proof_brief + 复现要点）。
5. **利用链**：`render_chain_md(chain)` 原样嵌入；每条链给"当前卡点 + 下一步动作"。
6. **待确认问题与下一步**：open 问题列表（问题/为什么/回答后能推进什么）、建议用户提供的材料、未覆盖范围、修复建议（合并原第五节）。

硬性规则：
- 无证据不写"已利用/已 getshell"，只能写"链候选 + 卡点"；
- 必须写停止原因与覆盖度（`plan 完成 x/y，baseline 完成 x/y`）；
- 报告长度上限沿用（≤6000 字左右），软404 只给计数不给清单。

---

## 九、提示词改动（`graph.py` Planner）

### 9.1 JSON 模板新增字段（`graph.py:1788` `_JSON_TEMPLATE`）

```json
"surface_notes": "对攻击面地图的取舍说明（一句话）",
"chain_updates": [{"path_id": "A", "node": "pos:member", "status": "have|unknown|missing", "evidence": "证据原文"}],
"user_questions": [{"question": "...", "options": ["..."], "why": "...", "unblocks": ["chain:A"]}],
"baseline_todo": ["B-LOGIN-2", "B-REG-1"]
```

### 9.2 注入段落（`_planner_node`，`graph.py:1452` 场景段之后）

- `surface_hint` 升级为 `surface_summary_text(surface)`（替代现有 `surface_inventory[:4000]` 的裸文本）；
- 新增 `chain_hint`：`render_chain_prompt(chain)`；
- 新增 `baseline_hint`：`〔基础测试待办〕B-LOGIN-2 / B-REG-1 …（服务端会自动排入本轮任务，你只需在执行后修订计划）`；
- 新增 `question_hint`：open 问题 + 已回答问题（见 6.3）；
- `scenario_hint` 从"最多 2 个 regex 命中"改为"surface.scenarios 全量（≤6 个），每个给 1 行 angles 摘要 + 关联手册 payload 片段（总 ≤2000 字符）"。

### 9.3 场景识别升级（`graph.py:853`）

```python
def _scenario_hits(goal, surface_or_entries, task_desc) -> list[tuple]:
    # 1) 优先用 surface.scenarios（已带证据）
    # 2) 兼容旧调用：对 goal + entry_points 做 regex
    # 3) 返回全部命中（不再 max 2），按证据数排序，调用方截断
```

`scenarios.yaml` 每条追加字段（向后兼容）：

```yaml
surface_rules:
  path_regex: "login|signin|m=user&f=login"
  field_any: [password]
  auth_hint: false
probes: [B-LOGIN-1, B-LOGIN-2, B-LOGIN-3]
```

---

## 十、文件级改动清单

| 文件 | 位置/函数 | 改动 | 预估行数 |
|------|-----------|------|----------|
| `deepagent/surface.py` | 新增 | 攻击面提取 + 存在性判定 + 场景标签 + 摘要渲染 | ~420 |
| `deepagent/baseline.py` | 新增 | YAML 加载、任务生成、确定性评估、授权门控 | ~260 |
| `deepagent/chain.py` | 新增 | ChainGraph 构建/渲染/路径搜索 | ~240 |
| `knowledge/reference/scenario-playbook/baseline-probes.yaml` | 新增 | 14 场景 ~30 条基础探针 | ~300 |
| `knowledge/reference/scenario-playbook/scenarios.yaml` | 每条 | 加 `surface_rules` / `probes` | +80 |
| `deepagent/context.py` | `PlannerContext` | 加 `surface/baseline/chain/user_questions/user_answers/stop_reason` | +30 |
| `deepagent/graph.py` | `_scenario_hits`/`_planner_node` | surface+chain+baseline+question 注入；baseline 任务强制前置；问题登记 | ~+120 |
| `deepagent/graph.py` | `_maybe_converge_rounds`(1261) | 覆盖度驱动停止 + `stop_reason` | ~+50 |
| `deepagent/graph.py` | `_reflector_node`(2508) | 调 `evaluate_probe`、更新 chain、合并问题 | ~+60 |
| `deepagent/graph.py` | `_summarizer_node`(2987) | 把 surface/chain/questions 传给 Reporter | ~+15 |
| `deepagent/agents.py` | `ReporterAgent`(797/808/908) | 六节重写 + fallback 重写 | ~+120 |
| `deepagent/chat_server.py` | `answer` 分支(562 旁) | 答案注入（运行中/空闲） | ~+40 |
| `deepagent/chat_server.py` | `_run_agent`(2064/2122) | `question` 事件；`done` 带 stop_reason/chain/questions | ~+40 |
| `deepagent/chat_server.py` | `_extract_attack_state`(2171) | 记忆里加 open questions + chain 摘要 | ~+20 |
| `deepagent/chat.html` | `case` 分发(989) | `question` 卡片 + 提交 answer + 已答状态 + done 待确认条 | ~+150 |
| `live_client.py` | 事件打印 | 打印问题；`--answers answers.json` 自动应答 | ~+30 |
| `tests/test_surface.py` | 新增 | 用 `prescan_20353b.json` 做 fixture | ~180 |
| `tests/test_baseline.py` | 新增 | 矩阵完整性/确定性评估/风险门控 | ~160 |
| `tests/test_chain.py` | 新增 | chanzhi 三链、blocked_at、渲染 | ~140 |
| `tests/test_ask_user.py` | 新增 | 去重/限额/answer 注入/blocked 停止 | ~150 |
| `tests/test_convergence.py` | 新增/改 | 覆盖度停止 vs 旧 no_finding | ~120 |

---

## 十一、测试与验收

### 11.1 单测（离线，全部不打真实目标）

- `test_surface.py`：`prescan_20353b.json` → `stats.real == 2..3`、`stats.soft >= 250`、forms 3 个、scenarios 含 登录/认证+注册流程+后台管理+搜索/查询；`surface_summary_text` ≤3000 字符且不含 253 条清单。
- `test_baseline.py`：14 场景全覆盖；同一 surface 两次生成任务一致；`risk=harmful` 未授权时不生成；`evaluate_probe` 对 5 个固定响应判定正确。
- `test_chain.py`：`lookup("chanzhi","7.7")` + 无凭据 → 3 条路径，`blocked_at` 正确；给一个 `credential` 资产 → admin 路径前移；渲染 markdown 含"卡点/下一步"。
- `test_ask_user.py`：重复问题去重；>2 条/轮被截断；answer 写回 state；全 blocked → `stop_reason=blocked_by_user`。
- `test_convergence.py`：plan 全 done + baseline 全 done → 停；plan pending 且无问题 → 不停（即使 3 轮 no_finding）；blocked 且 round≥2 → 停并给问题。
- 回归：`pytest tests -q` 保持 270+ 全绿（现有 `test_prescan_*` 不受影响）。

### 11.2 集成（本地假靶场，扩展 `langGraph/_mock_lab.py`）

假靶场加：登录页（弱口令 admin/admin）、开放注册、后台（需 session）、上传页、软404 回退。断言：
- 预扫后 surface 识别 4 个场景、real 路由 ≥4；
- baseline 任务在前 2 轮被强制跑掉；
- 报告含 3 条链（注册链/后台链/文件读取链），每条有卡点；
- 至少 1 个 `question` 事件，用户回答后下一轮链状态推进。

### 11.3 真实靶场验收（20353 或新靶场）

- 一次运行 ≤12 分钟，停止原因 ∈ {coverage_complete, blocked_by_user}，不能是"3 轮 no_finding"；
- 报告六节齐全，链 A/B/C 至少 2 条，每条给"下一步动作"；
- 软404 不再产生假目录结论（真实路径只剩 robots/data 级别）；
- 无授权时**不得**出现破坏性动作（注册/爆破/上传需先问）。

---

## 十二、分阶段实施

### P0（2–3 天）：确定性攻击面 + 停止规则 + 报告骨架
1. `context.py` 新字段；`surface.py` + 单测（fixture 用 20353 JSON）；
2. `_scenario_hits` 升级 + `_planner_node` 注入 `surface_hint`；
3. `_maybe_converge_rounds` 改覆盖度驱动 + `stop_reason`；
4. `ReporterAgent` 六节骨架（链先渲染 `chain_notes` + known-chains 占位）；
5. 验收：20353 重跑，报告出现"攻击面/矩阵占位/停止原因"，不再 3 轮早停。

### P1（2–3 天）：基础测试矩阵 + 利用链 + 提问闭环
1. `baseline-probes.yaml` + `baseline.py` + planner 强制前置 + `evaluate_probe`；
2. `chain.py` + 报告嵌入 + planner `chain_hint`；
3. `user_questions`/`answer`：state → WS → 前端问题卡 → 注入；
4. 验收：假靶场 e2e，问题能提、能答、链能推进。

### P2（2 天）：打磨与记忆
1. 跨运行延续：`_extract_attack_state` 存 open questions + chain 摘要；同 thread 继续；
2. `live_client.py` 应答支持；报告质量调优（长度/覆盖度）；
3. 文档更新（README/`RUN_REPORT.md` 口径）。

---

## 十三、风险与取舍

| 风险 | 处理 |
|------|------|
| 提示词膨胀（surface+chain+baseline ≈ 5k 字符） | 三个 hint 都设硬上限（3000/1200/400），soft404 只给计数；实测 20353 提示词 41.5k，距 80k 预算仍有余量 |
| 模型无视 baseline 任务 | 服务端在 planner 之后强制前置（round≤1），不依赖模型自觉 |
| 误报链（把"可能"写成"已利用"） | 节点三态 + 只用证据升级；报告禁用"已 getshell"措辞 |
| 提问打扰用户 | 每题必带 why/unblocks；≤2/轮、≤6/次；只有确定性触发或 Planner 声明才发 |
| 破坏性动作 | `risk=harmful` 默认不执行，必须 answers 里明确 yes；注册/爆破/上传前先问 |
| 软404 判据 | 用首页 sha 集合，长度只做 `unknown` 提示，必须回抓确认 |
| 破坏现有测试 | 新增字段全部默认空；不改 prescan 输出格式；`scenarios.yaml` 新字段可选 |

---

## 附录 A：WS 协议新增

```jsonc
// server → client
{"type":"question","round":3,"questions":[
  {"id":"Q1","question":"是否有可用的后台管理员账号？","options":["有","没有","不确定"],
   "why":"链B卡在 admin 会话","unblocks":["chain:B#step2"],"status":"open"}]}

// client → server
{"type":"answer","question_id":"Q1","answer":"没有，但可以注册普通账号"}

// done 事件新增字段
{"type":"done","summary":"…","key_findings":[...],"final_report":"…",
 "stop_reason":"blocked_by_user","chain":{...},"pending_questions":[...],
 "surface_stats":{"routes":297,"real":2,"soft":253,"forms":3}}
```

## 附录 B：Planner 提示词新增段落（示例）

```
━━━ 确定性攻击面（surface.py 规则引擎产出，勿改写）━━━
产品：蝉知 7.7 / PHP 5.6.40 / nginx 1.14.2；端口：22
真实可达（2）：/robots.txt(200,0) /data/(200,0)
软404（253）：与首页 sha 相同，已判假，仅保留清单，不据此规划
【登录/认证】EP3 /admin.php?m=user&f=login POST fields=account,password,referer
【注册流程】EP5 /index.php?m=user&f=register GET fields=account,realname,email,password1
【后台管理】EP3（同上）+ /index.php?m=admin&f=deny（未授权模块拒绝页）
【文件下载/读取】EP7 /index.php?m=download&f=... params=file

━━━ 利用链（chain.py，状态由证据决定，不得臆造 have）━━━
链 B：admin会话 → 微信原始ID穿越 → 模板写 → RCE   [卡在: admin会话 missing]
  下一步：后台弱口令≤5次 / 问用户是否有账号
链 A：注册会员 → 会员中心上传绕过 → webshell       [卡在: 会员会话 unknown]
  下一步：先完成注册基线 B-REG-1..3

━━━ 基础测试待办（服务端本轮自动排入）━━━
B-LOGIN-1, B-LOGIN-2, B-REG-1, B-ADMIN-1
（执行后按 evaluate_probe 结果修订 test_plan，不要重复生成同用例）

━━━ 用户问题 ━━━
open: Q1 是否有后台账号？(why=链B卡点)
answered: Q0 是否允许注册测试账号 → 允许
```

---

## 附录 C：v2 修订（LLM 主导场景标签与利用链，规则只做事实与兜底）

> 依据 m00764：「场景标签和利用链可以交给 llm 自己总结，匹配对象仅作兜底」。本附录覆盖 §三（surface）、§五（chain）、§九.1/§九.3 的实现优先级；§四（baseline 探针）、§六（ask_user）、§七（停止规则）、§八（报告）保留。

### C.1 分工重划

| 层 | 产出 | 谁做 | 依据 |
|---|---|---|---|
| 事实层 | 路由/表单/参数/技术栈/软404 基线/证据原文 | 服务端（确定性） | prescan 种子 + `http_surface`（`mcp/executors/http_client.py:392-520`，已实现）+ `surface_inventory` |
| 解释层 | 场景标签（是什么场景、哪些入口/字段/角度）、利用链（节点/前提/卡点/下一步） | LLM（Planner，结构化 JSON） | 事实层 + secknowledge 方法论 |
| 校验层 | 引用可追溯、节点三态、限额 | 服务端 | 防编造 |
| 兜底层 | LLM 缺失/非法时用 `_scenario_hits`（regex + scenarios.yaml）与 known_chains 生成 | 服务端 | 保证不空转 |

### C.2 事实层：不新增 420 行 `surface.py`

- 直接复用 `http_surface`：已返回 `title/generator/server/powered_by/cookies/entries/modules/verified_entries/grammar/soft_404/soft_404_note/params/forms/evidence/raw_ref`；首轮 `graph.py:1852` 已强制注入调用。
- 新增 `deepagent/surface_facts.py`（~150 行）：把 `http_surface` 结果 + prescan seeds（directory/endpoint/js-info/inventory/tech/target-info）+ `surface_inventory` 归一为 `planner.surface`，**不打场景标签**：
  ```python
  {"origins": [...], "tech": {"product","version","server","language","raw": [...]},
   "routes": [{"url","method","status","size","soft404","existence","source","params","fields"}],
   "forms": [{"page","action","method","fields"}],
   "evidence": [{"id","kind","ref"}],
   "stats": {"routes","real","soft","forms"}}
  ```
- 存在性判据：`http_surface` 两条随机 probe + 首页 3 次 sha 集合；`existence ∈ real|soft|unknown`，`len` 只作 unknown 提示，不再作唯一依据（修断点 2）。

### C.3 LLM 场景识别协议

- 新增 `scenario_recog_hint`（首轮注入，~3.2K 字符，位置在 `graph.py:1452` 场景段）：
  1. `secknowledge-skill/SKILL.md`「场景导航索引」节选（Web 方法论 6 行 + 漏洞篇目映射，非全文）；
  2. `web-surface-mapping.md` 第 0–2 步（路由语法族 / 名字表 / 404 语义）；
  3. `web-auth-surface.md` 第 1–2 步（认证入口枚举 / 验证码三实验）——仅当 surface 有登录/后台/注册入口时注入；
  4. `web-engagement-strategy.md` 第 0–3 节（三行简报 / 先画像 / 公开链 / 前提缺口变任务）。
  现有 `_scenario_hint` 的固定 angles 保留作 checklist，不再作为「场景识别结论」。
- Planner JSON 新增：
  ```json
  "scenarios": [{"name": "登录/认证", "status": "observed|hypothesis",
      "entries": ["EP3", "/admin.php?m=user&f=login"],
      "evidence": ["form fields=account,password,referer", "Set-Cookie adminsid"],
      "angles": ["弱口令", "验证码复用", "SQLi"], "confidence": "high|medium|low"}],
  "chain_updates": [{"id": "B", "steps": [{"node": "pos:admin", "kind": "position",
      "state": "missing", "evidence": "EP3 登录页存在但无凭据"}],
      "blocked_at": "pos:admin", "next": "后台弱口令≤5次或问用户账号"}]
  ```
- 服务端校验 `_apply_scenarios`（~120 行）：
  - `entries` 必须解析到 `planner.surface.routes` 或 `evidence.id`，悬空引用 → 整条场景降 `hypothesis` + 日志 `scenario_unverified`；
  - `angles` 与 scenarios.yaml 同名场景合并（规则只补不覆盖）；
  - `name` 不在 14 个标准场景内 → `novel=true`，报告单列「自定义场景」；
  - `status=observed` 要求 ≥1 条证据；`source` 由服务端写（llm/fallback），LLM 不可自报。
- 兜底：scenarios 为空或校验后 0 条 → `_scenario_hits`（`graph.py:853`）用目标 + surface 路由 + 表单字段 regex 命中，`source=fallback`；打点 `scenario_stats{llm,fallback,unverified}`。

### C.4 利用链：LLM 提链，服务端校验 + 合并

- `chain.py` 缩减至 ~180 行，职责改为：
  1. `normalize_llm_chain(raw, surface, confirmed, assets)`：`have` 必须对应 confirmed_vuln 或 asset（否则降 unknown）；`missing` 必须写明缺的前提；`evidence` 必须可追溯到 EP/证据 id/known_chain 名称；
  2. `merge_known(chains, product, version)`：与 `known_chains.lookup()` 按 entry/sink 对齐，补 `source=known-chain:<name>`，避免重复造链；
  3. `render_prompt/render_md`：只渲染主攻链 + 卡点 + next（≤1200 字符）。
- fallback 建链（仅当 LLM 未产出）：known_chains 拆 `prereq→entry→sink` + surface 的 `real` 入口 → 路径；`source=fallback`。
- 每轮最多 2 条 `chain_updates`；确认漏洞后由 Reflector 证据升级 `have`（沿用 `graph.py:2820` 的 confirmed 门槛）。

### C.5 停止规则（覆盖度优先，不再 3 轮硬收敛）

- `coverage_complete`：test_plan 无 pending/failed 且 baseline 探针全 done 且每条链 `blocked_at/reached` 已记录；
- `blocked_by_user`：存在 open 用户问题且无 pending 高价值任务；
- `rounds_exhausted`；`goal_achieved` 仅在 confirmed 达目标时；
- `_maybe_converge_rounds`（`graph.py:1261`）改为 `unproductive_streak>=5` 时只做 rounds_adjust **建议**，不再压 `total_rounds`；`_CONVERGE_NO_FINDING_ROUNDS` 保留为「换链提示」，不终止。

### C.6 工作量变化

- 新增：`surface_facts.py` ~150、`chain.py` ~180、`_apply_scenarios` ~120、`scenario_recog_hint` ~60、prompt 文本 ~150；删除原 surface.py 420 与 chain 建图 240。P0 由 2–3 天缩到 ~1.5 天，P1 不变。

### C.7 验收（增量）

- 20353 重跑：`scenario_stats.source=llm ≥ 4` 个场景、`fallback ≤ 1`；链 ≥2 条且每条有 `blocked_at` + `next`；0 确认时报告不得把 hypothesis 写成 confirmed。
- 单测：LLM 场景悬空引用 → 降 hypothesis；LLM chain `have` 无证据 → 降 unknown；LLM 缺失 → fallback 正常产出；`http_surface` 297 路由 fixture 归一化正确。

### C.8 全面 skill 结论（回答「有没有全面的 skill 帮 LLM 做场景识别」）

- 已有：`deepagent/knowledge/reference/secknowledge-skill`（v2.2.0，SKILL.md 256 行 + `references/` 51 篇）本身就是全面安全测试 skill：场景导航索引 → L1-L4 方法论（`testing-methodology.md`）→ 攻击面/认证面测绘（`web-surface-mapping.md`、`web-auth-surface.md`）→ 参与策略与链式推演（`web-engagement-strategy.md`）→ 产品情报（`web-product-intel.md`）→ 过滤器（`web-filter-bypass.md`）+ 12 篇漏洞手册；另有 `scenario-playbook`（14 场景 angles）、`ctf-web`（进阶 exploit）。
- 现状问题：这些方法论只被当 payload 来源注入（`_pick_skill_files` 取块；`_fetch_surface_hint` 首轮只给 3 块 surface-mapping），认知框架没有完整进 Planner 提示词。
- 接入原则：方法论（怎么想）首轮/每轮注入；payload（怎么打）按需块注入；不新建 skill、不复制手册正文，只加导航 + 引用纪律（UNABLE TO CITE）。

### C.9 P0 实施记录（2026-11-26，已完成并实测）

- 新增：`deepagent/surface_facts.py`（攻击面事实归一）、`deepagent/chain.py`（链校验/合并/known-chain 补全/兜底/渲染）、`tests/test_surface_facts.py`、`tests/test_chain.py`、`tests/test_llm_scenarios.py`。
- 改动：`context.py`（surface/scenarios/scenario_stats/chains/stop_reason/user_questions/user_answers）、`graph.py`（`_apply_llm_scenarios`、`_scenario_recognition_hint`、`_render_scenarios_view`、`_coverage_stop_reason`、停止原因、`surface_facts_hint`/`chain_view_hint`、JSON 契约 scenarios/chain_updates）、`agents.py`（报告八节 + 兜底报告四段）。
- 停止规则：`_maybe_converge_rounds` 不再压 `total_rounds`（只记 `rounds_converge_suppressed`）；`_should_continue` 用覆盖度/轮数/目标三种原因；`_summarizer_node` 兜底写 `stop_reason`。
- 单测：`python -m pytest tests -q` → **289 passed**（新增 19 个用例；`test_cost_control` 两个收敛断言改为 v2 语义）。
- 实测 22293 两次：
  - 第一次（6 轮）：`rounds_converge_suppressed` 两次（不再 3 轮截断）、`scenarios_applied llm=5`、`chains=3`、报告 5994 字含攻击面/场景/链/卡点八节、`stop_reason=rounds_exhausted`。
  - 第二次（4 轮，修链日志与入口解析后）：`chains_applied accepted=2 rejected=0 total=4` 每轮正常；`scenarios` 累积 8 个均 LLM；报告 5612 字，四条链全部给出 `blocked_at` + `next` + 「需甲方提供/配合」；越权面新增"注册 qa01x7 → 登录 → profile 13318B"证据链。
- 遗留：交互式提问（WS question/answer + 前端问题卡）属 P1，当前卡点只写进报告与链；基础测试矩阵（baseline-probes）亦在 P1。

### C.10 P1 实施记录（2026-11-26，进行中）

**P1a 卡点提问**
- 数据：`PlannerContext.user_questions/user_answers`；问题字段 `{id: Q#, question, needed_for, status, source: llm|fallback, options, chain_id}`；限额每轮 ≤2、全程 ≤6。
- graph.py：`_apply_llm_questions`（校验+去重+合并已回答）、`_fallback_questions`（LLM 不提问时按链 `blocked_at` 兜底生成，source=fallback）、`_render_questions_view` 注入 Planner 提示词；`_coverage_stop_reason` 在有待回答问题或 blocked 场景时返回 `blocked_by_user`；`_should_continue` 轮数耗尽时同样优先 `blocked_by_user`。
- chat_server.py：planner 节点对新增问题发 `{"type":"question"}`；`answer` 消息在运行中注入 steering（`answer_ack`），空闲时保存（`answer_saved`）；新任务把历史回答拼进 goal；progress/done 带 `questions`/`stop_reason`。
- chat.html：问题卡（编号/问题/needed_for/选项/输入框）+ `submitAnswer` + 回答回执。
- 实测：liveq22293 第 5 轮发出 Q1 且回答注入成功（`answer_injected`）；liveq22293c 全程无提问（q=0）→ 因此补了 fallback 提问。

**P1b 基础测试矩阵**
- `deepagent/baseline_probes.py`：14 个场景 × 2–3 条必测基线（登录/后台/注册/上传/搜索/支付/重置/评论/个人中心/下载/验证码/SSRF/文件包含/API）；`render_hint` 每轮按已识别场景注入 Planner，`stats` 记 scenarios/with_matrix。
- 测试：`tests/test_baseline_probes.py` 6 例；全量 `python -m pytest tests -q` → **304 passed**。
- 离线验证（本地最小站点 127.0.0.1:28801，4 轮）：`baseline_matrix_hint chars=538 scenarios=4 with_matrix=4`，结束 `stop_reason=blocked_by_user`（4341 字报告）。
- 在线探针（liveq22293d，22293 在第 3 轮后下线）：首轮即由链卡点兜底生成 Q1（`questions_fallback added=1`），回答注入成功；因目标下线又生成 Q2，最终 `blocked_by_user`。

### C.11 P1.5 实施记录（2026-11-26 晚，已完成并端到端验收）

**A. 空闲态回答自动续跑（answer → resume）**
- 数据：`chat_server.py` 新增 `_QUESTION_META`（Q# → {question, reason, next_step, needed_for, chain, node, round}）、`_SESSION_GOALS`（会话原目标）、`_SESSION_STOP`（上次停止原因）；`answer` 分支空闲时调 `_build_resume_goal()` 拼「继续上次被卡点打断的测试任务」目标（原目标 + 停止原因中文 + 卡点问题 + reason + 用户回答 + next_step + 四条要求），以 `_resume=True` 走正常任务启动；意图分流 `_intent` 不再被知识查询分类劫持；done 事件写回 `_SESSION_STOP`。
- 前端：`chat.html` 在 `answer_ack.resumed=true` 时提示「回答已收到，正在用它自动续跑上次卡住的任务」。
- 语义：运行中回答仍走 steering 注入（`answer_ack`）；只有任务已结束（服务端空闲）才自动续跑，避免"打断正在跑的轮次"。

**B. 报告与问题带 reason / next_step / answer**
- `graph.py`：`_apply_llm_questions` 与 `_fallback_questions` 给缺失字段补默认值（reason = 缺的前提是用户侧前提、服务端无法自证；next_step = 拿到回答后重放卡点节点请求、把响应差异记入证据），前端卡片与报告不再出现空白的「原因/回答后」。
- `agents.py`：报告提示词第四节要求逐条写「原因 / 回答后 / 已回答并据此继续」；`build_fallback_report` 的卡点清单同样带三行。
- 测试：`tests/test_ask_user.py` 增补默认值用例与兜底报告断言。

**C. 目标物机器实证 `planner.goal_artifact`（修复"读到 flag 仍报 blocked_by_user"）**
- 背景：本地 28935 实测，`http_request` 已返回 `NSSCTF{local-param-hunt-ok}`，但 reflector 判 `no_finding`、`confirmed_vulns` 为空，轮数耗尽分支把 `stop_reason` 写成 `blocked_by_user`，报告无战果。
- 判据：`graph.py` 新增 `_GOAL_ARTIFACT_RE = r"(?i)\b(flag|[a-z0-9_]{2,16}ctf)[\{]([^{}\s\"'<>]{4,120})[\}]"` + `_find_goal_artifact(results, round)`；**只扫工具输出类字段**（output/output_preview/stdout/body/raw/response/result/data/content/text/logs），不扫 arguments/task，避免把 payload 或任务描述里的 flag 形态串误判成战果；占位（`NSSCTF{...}`、`flag{...}`、`xxxx`）与纯符号载荷一律跳过。
- 接线：reflector 节点每轮扫描并写 `state.planner.goal_artifact = {token, tool, url, round, excerpt}` + `chain_notes` 记一条；`_should_continue` 最前面判定 `goal_artifact.token` → `stop_reason=goal_achieved` 立即 summarize（优先于轮数耗尽/覆盖度/阻塞分支）。
- 报告：`agents.py` 提示词注入「目标物已获取（工具输出机器实证，最高优先级）」，要求结论第一句写"已拿到目标物 <原文>"、第四节该链节点标 have、第五节列一条[已确认]未授权读取；兜底报告新增「## 目标物」段（已获取/来源/原文片段/目标已达成）。
- 前端：done 事件带 `goal_artifact`，`chat.html` 在结果气泡上方高亮「🎯 已拿到目标物：<token>」。

**D. 本地 28935 对话式验收（三次跑，最后一次 PASS）**
- 靶场 `_local_chanzhi.py`（127.0.0.1:28935，flag=`NSSCTF{local-param-hunt-ok}`，admin/12345 → `adminsid=VALID`，`theme=safe64 去 = 填充` 的 `L2ZsYWc` 读取 /flag）；客户端 `_resume28935.py`（阶段一不回答只校验 reason/next_step，done 后 sleep 3s 空闲回答，阶段二校验 `answer_ack.resumed`/新 start/flag/stop_reason/报告/artifact）。
- 第 1 次（resume28935）：续跑成立（`answer_ack resumed=True` + 新 start），但回答里写 `theme=L2ZsYWc=`（带等号填充）命中"请选择要下载的主题"提示页，未读到 flag → 修正回答文本。
- 第 2 次（resume28935b）：PASS，`stop_reason=blocked_by_user`（当时尚无 goal_artifact），报告 4934 字，事件里 `http_request` 返回 `NSSCTF{local-param-hunt-ok}`。
- 第 3 次（resume28935c，加 goal_artifact 后）：PASS exit 0 —— `resumed_ack=True starts=2 dones=2`、`stop_reason=goal_achieved`、`goal_artifact=NSSCTF{local-param-hunt-ok}`、报告 4976 字且第一节即"已拿到目标物…停止原因：目标达成"、第四节 chain-1 状态"已达成"、第五节列[已确认]未授权读取、Q1 仍带原因/回答后。
- 单测：新增 `tests/test_goal_artifact.py` 9 例（识别/占位排除/嵌套原文/参数不算/收尾判定/兜底报告/提示词），全量 `python -m pytest tests -q` → **321 passed**。

**E. 尚未覆盖**
- 真实靶场（22293/25131 等）当前不可达，C.11 的验收全部在本地 mock 上完成；线上复验待靶场恢复。
- `goal_artifact` 只认 flag 形态；凭证/webshell 等其它"实物"暂不纳入实证。

### C.12 graph.py 结构重构（拆分，纯搬运不改行为）

**问题**：`deepagent/graph.py` 单文件 4964 行 / 237214 字符，其中模块级函数 65 个（占 L95–L1878）、类 `DeepAgentGraph` 44 个方法（L1901–4964），最大方法 `_planner_node` 单函数 767 行 / 49873 字符；字符串字面量合计 49825 字符（占 21%）。单文件导致定位、评审与并发修改都困难。

**做法**：`_split_graph.py` 用 AST 行号把原文件按"常量表 + 模块级函数"与"按节点分组的方法"切块重排，方法体原样粘贴（保留原缩进，不做 dedent），生成五个模块后 `graph.py` 只剩装配：

| 文件 | 行数 | 内容 |
|---|---|---|
| `deepagent/graph.py` | 138 | import、`from .graph_support import *`、四个 mixin 导入、`class DeepAgentGraph(PlannerMixin, ExecutorMixin, ReflectorMixin, SkillsMixin)` 仅含 `__init__`/`_build_graph`/`run` |
| `deepagent/graph_support.py` | 2039 | 原 L29–L1898：全部常量表 + 65 个模块级函数，末尾用 `__all__`（132 个名字，含下划线私有名）重新导出 |
| `deepagent/nodes/planner.py` | 1276 | `class PlannerMixin`：`_planner_node`、测试计划合成/补丁、焦点决策、轮次记录、提示词 hint 等 15 个方法 |
| `deepagent/nodes/reflector.py` | 1077 | `class ReflectorMixin`：`_reflector_node`、`_should_continue`、反思生成、证据/源码情报提取、知识库沉淀、会话上下文、压缩与总结，含 5 个类级正则常量 |
| `deepagent/nodes/skills.py` | 412 | `class SkillsMixin`：技能/CTF 载荷读取与目录文本拼装 13 个方法 |
| `deepagent/nodes/executor.py` | 326 | `class ExecutorMixin`：`_executor_node`、`_topo_sort_tasks` |

合计 5269 行，最大单文件 2039 行、最大方法文件 1276 行（拆分前最大值 4964）。

**保持可测性的关键**：mixin 方法解析的是**本模块**全局名，`import *` 只做拷贝，因此对 `graph_support._llm_invoke_with_retry`、`_SECKNOWLEDGE_DIR`、`_skill_referenced_files` 这三个**测试需要打桩**的名字，生成脚本把它们改写成模块属性引用（`graph_support.xxx`）并在每个节点模块头 `from .. import graph_support`，使 `monkeypatch` 打 `deepagent.graph_support` 能真正生效；其余名字仍走 `import *`，行为不变。方法体内的函数级相对导入同步上跳一级（`from .mcp...` → `from ..mcp...`）。

**验证**：
- `_verify_split.py`（symtable 逐模块校验 global 引用可解析 + 与拆分前导出基线比对 + 类方法清点）：`baseline exports: 167 lost: 0`、`class methods expected: 44 missing: []` → `RESULT: PASS`；
- 全量 `python -m pytest tests -q` → **322 passed**（拆分后仅需把 4 个测试文件的打桩/常量路径从 `deepagent.graph` 迁到 `deepagent.graph_support`，实现代码零逻辑修改）；
- 端到端回归（同一 mock 与客户端，新端口 8012）：`resume28935e` PASS exit 0 —— 空闲态回答 → `answer_ack resumed=True` + 新任务 → `stop_reason=goal_achieved`、`goal_artifact=NSSCTF{local-param-hunt-ok}`、报告 4411 字，与拆分前 `resume28935c` 行为一致。

**后续（提示词瘦身，本次未做）**：拆分只解决"文件太长"，不解决"提示词太多"。实测 planner 单轮 `prompt_chars=25777~27095`（`in_tok≈12.4k`，`cache_hit≈5.2k`），其中静态前缀约 7.8k 字符（20 条规划原则 3310、工具清单约 1.5k、`_JSON_TEMPLATE` 3039）、动态 hints 约 14k 字符。可压缩点：①`_JSON_TEMPLATE` 按 `plan_mode` 只注入所需片段（update 轮只需补丁示例），预计每轮省 1.5–2k 字符；②给 hint 总预算（如 8k）按优先级裁剪；③合并重复规则（第 9/10/12 条都讲参数名与 PowerShell 陷阱，7/7b/7c 同属组合利用）。


### C.13 提示词瘦身：hint 预算 + 模式化注入（P1.6）

**问题**：`_planner_node` 单轮 `prompt_chars=25777~27095`（`in_tok≈12.4k`、`cache_hit≈5.2k`）。静态前缀只 7.8k，其余是 30 余段 hint 无条件拼接、三段「模式要求」全量注入、以及 3.0k 的 JSON 示例模板。

**做法**（都在 `deepagent/nodes/planner.py`）：

| 改动 | 实现 | 效果 |
|---|---|---|
| hint 六档 + 预算装配 | `_HINT_TIER_T0..T5`（浮点，越小越先保）+ `_assemble_hint_block(parts, budget)`：输出顺序＝传入顺序，裁剪顺序＝档位由大到小；首个放不下的段若还剩 >400 字符则截断保留（`…（提示已按预算截断）`），否则丢弃 | hint 段 8.6k~10.9k → 7.7k~8.0k（budget=8000） |
| 预算可调 | `_planner_hint_budget()` 读 `PLANNER_HINT_BUDGET`（默认 8000，`0` 关闭裁剪） | 可按靶场调 |
| 模式要求只注入当前模式 | `_MODE_REQ = {"init"\|"update"\|"final"}` + `_mode_req` 选择 | 每轮省约 650 字符 |
| JSON 模板按模式删整行 | `_filter_json_template(template, plan_mode)`：init 删 `"test_plan_patch":` 示例，update/final 删 `"test_plan":` 与 `"threat_model":` 示例（行尾都有逗号，删整行不破坏示例 JSON） | 每轮省 170~425 字符 |

档位分配（信息不可替代性）：T0 战况/卡点/链/基线（永不裁）；T1 确定性事实（测绘清单、威胁模型、资产面板、链进度、场景表）；T2 次要事实（测绘骨架、下一跳、场景 payload）；T3 首轮方法论 `bootstrap` 与场景识别协议；T4 skill 块级手册；T5 知识库/CTF/域手册片段（模型可自行 `execute_shell` 读取）。

**量测**：

| 配置 | init | update | final |
|---|---|---|---|
| 瘦身前（预算关闭 + 模板不分模式） | 21617 | 21645 | 21345 |
| 瘦身后（budget=8000 + 模板按模式） | 20321（-6%） | 20093（-7%） | 19793（-7%） |

量测脚本 `_measure_prompt.py`（桩 LLM 截获提示词，离线可复现，不受共享日志里其它会话干扰）。真实端到端（8012）planner `prompt_chars` 从 `25777~27095` 降到 `20718~24973`（`resume28935f`）/ `20848~23781`（`resume28935g`），`cache_hit` 仍 3.8k~6.4k。

**行为验证**：`python -m pytest tests -q` → **333 passed**；端到端 `resume28935f`、`resume28935g` 均 `PASS exit 0`（空闲态回答 → `answer_ack resumed=True` + 新任务 → 读到 `NSSCTF{local-param-hunt-ok}` → `stop_reason=goal_achieved` → 报告含 flag）。

**教训**：`bootstrap`（首轮方法论，2305 字符，仅 round 0）最初放在最低档，`resume28935f` 的续跑首轮因此出现 `planner_invalid_output reason=空任务列表` 并退化为「模板兜底」任务；把它提到 T3（先于手册片段）+ 事实档前移后，`resume28935g` 的续跑首轮直接排出 `known_chain` + 带 Cookie 的核心请求，不再退化。**"只在早轮出现的方法论"必须排在"可随时自取的手册"之前**。

**后续（未做）**：①压缩 JSON 模板正文（示例值占约 0.8k，字段名可保留）；②合并重复规划原则（9/10/12 都在讲参数名与 PowerShell 陷阱，7/7b/7c 同属组合利用）。


---

*文档版本：2026-11-26 v2.3（附录 C 依据 m00764、m00964 修订），基于 20353 实测（3 轮收敛、293 种子、0 确认漏洞、软404 253 条）与代码基线 graph.py 4073 行；C.9 为 P0 实施与 22293 验收记录，C.10 为 P1（卡点提问 + 基础测试矩阵），C.11 为 P1.5（空闲态续跑 + 报告卡点字段 + 目标物机器实证 + 本地 28935 端到端验收），C.12 为 graph.py 结构重构（4964 行拆为 6 个模块，322 passed + 端到端 PASS），C.13 为提示词瘦身（hint 六档预算 + 模式化注入，333 passed + 两轮端到端 PASS）。*
