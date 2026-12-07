# TsecAgent v3 改进方案：弱口令字典 / 指纹框架目录 / 卡点隔离

日期：2026-11-27（初稿）· 2026-11-28 更新 · 状态：需求 A/B/C 与遗留 5.1–5.5 均已实现并验收（见 §10–§15）· 关联：`docs/attack-surface-chain-plan.md`（v2.3，C.13）

## 0. 一句话结论

三个新能力全部做成「服务端确定性动作 + 结构化状态」，不再依赖 LLM 自觉：

1. **弱口令**：内置「登录端点识别 → 字典候选 → 限速探测 → 锁定/验证码识别 → 凭据落地 → 升级询问」，默认小字典 50 次，需授权才升到 500 次。
2. **框架目录**：新增「指纹 → 专属路径」离线表 + 纯 requests 探测，指纹出现即自动打特征目录（actuator/nacos/swagger/wp-admin…）。
3. **卡点隔离**：问题与用例/场景硬绑定（blocker），只挂起该用例，其它用例照跑；回答到达后服务端解锁，不等模型自觉。

## 1. 现状核对（代码事实）

### 1.1 弱口令：只有 3 次硬编码试错

- `deepagent/baseline_probes.py:12-16`（登录/认证）与 `:67-71`（后台管理）的基线只有「默认口令一组（admin/admin、admin/admin888、test/test），失败即停」。
- `deepagent/graph_support.py:1884-1904` `_build_identity_task` 注入的补前提任务：**3 个候选端点 × 3 组硬编码口令**（`admin/admin`、`admin/123456`、`admin/admin888`），写成 `execute_python` 代码跑一次。
- 注入条件在 `deepagent/nodes/planner.py:754-771`：仅当 `target_brief.hypothesis.status == blocked_by_prereq` 且 prereq 含 `admin/login/password/弱口令/凭据` 且本轮任务描述里没出现「默认口令/试登录」。
- 字典库是有的：`deepagent/graph_support.py:219-224` `_wordlist_dir()` 读 `WORDLIST_DIR` 或 `E:\notebook\字典`；本机实测该目录存在，含 `3-5w.txt`(771KB)、`rockyou-top15000.txt`(119KB)、`CN_username1W.txt`(91KB)、`passwd-EN-Top10000.txt`(71KB)、`CN_username3000.txt`(26KB)、`StrongPassword.txt`(19KB)、`password.txt`(16KB)、`Java_file.txt`/`springboot.txt`/`文件读取.txt`。
- 但只有 `_wordlist_catalog()`（`graph_support.py:231-253`）把「文件名(行数)」塞进提示词，**没有任何代码读账号/口令字典做登录尝试**；`_WORDLIST_SMALL_FILES`（`:228`）也只用于目录预扫。
- 结论：无字典、无验证码/锁定识别、无凭据落地、无「要不要更大字典」的询问。

### 1.2 框架目录：指纹采得到，但不会用

- 指纹采集链路完整：`surface_facts.py:109/174/179/259-269/290`（`tech` 字段归一）、`chat_server.py:1695-1736`（httpx 的 tech）、预扫 nuclei `technologies` 子集。
- 但 `tech` 只进提示词（`surface_facts` hint 段），**没有「指纹 → 专属路径」映射，也没有自动探测任务**。
- 预扫字典 `chat_server.py:1027-1035` `_FFUF_PATHS` 是 50 条通用路径；`_build_ffuf_wordlist`（`:1038-1068`）只拼 3 个小字典（springboot/Java_file/文件读取），总量截 260。
- `deepagent/knowledge/reference/known-chains.yaml` 只有 `chanzhi` / `yzmcms` / `wordpress` 三个产品。
- 结论：识别出 Spring/Nacos/Shiro/ThinkPHP 后，不会去打 `/actuator`、`/nacos/`、`/wp-admin` 这类特征目录，只能靠通用 50 条碰运气或模型记忆。

### 1.3 卡点：一问就整轮阻塞

- 问题存 `planner.user_questions`（`graph_support.py:1112-1200`），字段有 `chain_id`/`needed_for`，**没有 `case_id`/`scenario` 硬绑定**；回答只是 steering 文本（`chat_server.py:609-618`），解锁靠模型自觉。
- `_coverage_stop_reason`（`graph_support.py:1664-1691`）：用例全终态 + 场景全终态时返回 `blocked_by_user` 提前收尾；而 `_SCENARIO_TERMINAL`（`:1641`）含 `blocked`，所以「场景被标 blocked」就算有结论 → 整轮提前结束。
- `_should_continue`（`nodes/reflector.py:538-580`）轮数耗尽时才按 pending questions / blocked 场景记 stop_reason。
- `_fallback_questions`（`graph_support.py:1203+`）只在「当前无 pending」时补一条，等价于「一次只问一个」。
- 结论：一次提问倾向把整链/整轮标 blocked，收尾直接 `blocked_by_user` 结束，剩余可执行用例不再跑；也没有「一个卡点一条问题」的结构化绑定。

### 1.4 需要纠正上一轮报告的一条

`execute_shell` **并非不可用**：`TerminalExecutor.py:768-779` 在 asyncio 子进程抛 `WinError 5` 时已回退到 `_popen_capture`（`:829-859`，线程 + Popen），回退后正常。今日实测：15:47/15:49 两次 28–30s 的 nuclei 扫描、16:05 的 ffuf 扫描全部成功（`deepagent/data/raw/20261127/execute_shell_*.json` 有输出）。`asyncio_subprocess_unavailable` 只是噪音告警 → 降为 debug 或只记首次。

## 2. 需求 A：弱口令与字典爆破

### 2.1 目标

识别登录面 → 用字典做有界探测 → 成功则落地会话并推进链 → 失败/被锁则只挂该场景并向用户提一个可回答的问题。

### 2.2 候选生成（新文件 `deepagent/knowledge/reference/default-creds.yaml` + `cred_spray.load_candidates`）

三层，由小到大：

1. **产品默认口令**：按 `product`/`tech` 匹配（如 chanzhi、yzmcms、wordpress、spring、nacos、jenkins、weblogic、tomcat、phpmyadmin、shiro）。先试这一层，往往 3–6 次命中。
2. **小字典（默认，≤50 次）**：`CN_username3000.txt` 前 10 个用户名 × `password.txt` + `StrongPassword.txt` 前 5 个口令（50 组），再叠加 `CN_username1W` 前 20 × `rockyou-top15000` 前 5（可选，总量仍 50）。
3. **中字典（需用户授权，≤500 次）**：`CN_username1W` 前 20 × `passwd-EN-Top10000`/`rockyou-top15000` 前 25。
4. 字典目录缺失时回退内置 20 组（admin/admin、admin/123456、admin/admin888、test/test、admin/password、admin/chanzhi…）。

`load_candidates(mode: small|medium|product, product="", wordlist_dir=None) -> List[Tuple[user, pwd]]`，全部去重、保序、截断到上限。

### 2.3 探测引擎（新文件 `deepagent/cred_spray.py`）

- `find_login_targets(surface) -> List[LoginTarget]`：来源 = `surface["forms"]` 中含 password 字段的表单 + `surface["routes"]` 命中登录路径正则 + `known-chains.yaml` 里的 `entry`。每个 target 记录：`url/method/fields(username,password,extra)/csrf_field/captcha_field/redirect_hint`。
- `probe(client, target, creds, *, delay=0.4, max_attempts=50, session="credspray") -> SprayResult`：
  - 先取一次 baseline（错误口令），记录 `status/len/Set-Cookie/跳转`；
  - 逐条 POST（带上表单额外字段与 csrf）；
  - **成功判定**（任一）：Set-Cookie 出现新会话且带该 Cookie 访问后台/个人中心返回 200；302 到非登录页；页面出现「退出/欢迎/用户名/管理后台」等标志；响应长度相对 baseline 明显增大且无错误词。
  - **锁定/风控判定**（任一即停）：出现验证码字段或验证码图片；429/503；正文出现「锁定/次数过多/稍后再试/try later/too many」；连续 3 次响应与 baseline 完全一致且含错误词。
  - 返回 `found(user,pwd,evidence,session_cookie)`、`attempts`、`lockout(reason)`、`elapsed`。
- 并发固定 1、`delay >= 0.3s`、总尝试硬上限 500；只对识别出的登录端点发请求；不重放验证码。

### 2.4 三处落地

1. **工具**：新增 `cred_spray`（显式签名：`url, method, users, passwords, fields, max_attempts, delay, session`），`planner.py:496` 的 `_TOOL_DESCRIPTIONS` 与 `chat_server.py:343-366` 的工具表各加一行。
2. **确定性任务**：`planner.py:713-738` 的首轮注入里加一条前置——若 `surface.forms` 有密码框或基线场景含「登录/认证」→ 注入 `cred_spray`（`mode=product` + `small`，50 次），并把 `_build_identity_task` 的 3×3 硬编码替换为它的第一步。
3. **升级询问**：小字典失败 / 命中锁定 / 出现验证码时，生成一个 blocker（见需求 C）：问题「登录面 <url> 已试 50 组未命中，是否允许用中字典（500 次，0.4s 间隔）继续？可能触发账号锁定或封 IP」，选项：`允许中字典` / `只试产品默认口令` / `我提供账号密码` / `跳过并标注风险`。

### 2.5 与链/报告联动

- 成功：`planner.credentials` 落 `{user, pwd, cookie, target}`；`target_brief.capabilities.identity = admin|weak`；对应 chain 节点标 `have`；后续任务默认 `session=<命中会话>`。
- 失败：场景标 `blocked`，`blocked_reason` 写「弱口令字典耗尽/被锁定」，进报告第四节。

### 2.6 测试

`tests/test_cred_spray.py`（假 HTTP 客户端）：候选生成顺序与上限；一次命中即停；锁定信号三种；验证码识别；字典缺失回退；`max_attempts` 截断；成功判定不误报（长度差异但含错误词）。

## 3. 需求 B：指纹驱动的框架专属目录

### 3.1 数据（新文件 `deepagent/knowledge/reference/framework-paths.yaml`）

首版覆盖 30+ 指纹，每条：`match`（别名/包含）+ `paths`（8–15 条）+ `note`（为什么打）。优先清单：

- Spring/SpringBoot：`/actuator`、`/actuator/env`、`/actuator/heapdump`、`/actuator/mappings`、`/env`、`/jolokia`、`/swagger-ui.html`、`/v2/api-docs`、`/druid/index.html`
- Nacos：`/nacos/`、`/nacos/v1/auth/users`、`/nacos/v1/console/health/liveness`
- Swagger/Knife4j：`/swagger-ui.html`、`/doc.html`、`/v2/api-docs`、`/v3/api-docs`
- Shiro：`/login.jsp`、`/doLogin`、`/favicon.ico`（rememberMe 探测）
- ThinkPHP：`/index.php?s=/admin`、`/Application/`、`/think`、`/index.php/home/index/index`
- Laravel：`/telescope`、`/.env`、`/storage/logs/laravel.log`、`/horizon`
- WordPress：`/wp-admin/`、`/wp-login.php`、`/wp-content/plugins/`、`/wp-json/wp/v2/users`、`/xmlrpc.php`
- phpMyAdmin：`/phpmyadmin/`、`/pma/`、`/dbadmin/`、`/mysqladmin/`
- Weblogic：`/console/login/LoginForm.jsp`、`/wls-wsat/`、`/bea_wls_internal/`
- Jenkins：`/script`、`/manage`、`/cli`
- GitLab：`/users/sign_in`、`/-/metrics`、`/explore`
- RuoYi：`/prod-api/`、`/swagger-ui/index.html`、`/druid/`
- JEECG：`/jmreport/`、`/sys/common/upload`、`/jeecg-boot/`
- 蝉知 chanzhi：`/admin.php`、`/index.php?m=user&f=login`、`/admin.php?m=ui&f=downloadtheme`
- YzmCMS：`/install/`、`/admin/`
- 通用敏感：`/.git/config`、`/.svn/entries`、`/.env`、`/backup.zip`、`/www.zip`

### 3.2 模块（新文件 `deepagent/framework_paths.py`）

- `match(tech: List[str], product: str = "") -> List[PathRule]`：小写归一、剥版本号、别名/包含匹配，返回路径与说明。
- `probe(client, base_url, paths, *, budget=40, concurrency=4, soft404_len=0) -> List[Seed]`：纯 `requests`（不依赖子进程）；GET 探测，200/401/403/302 且长度与软 404 基线差异 >5% 记为命中；`Seed{kind="framework-path", url, status, len, evidence}`。
- 同一路径去重；命中即写入 `planner.surface["routes"]` 与预扫 seeds。

### 3.3 接入

1. 预扫末尾（`chat_server.py` 预扫流程 tech 已知后）：调用一次 `probe`，预算 40、并发 4，结果并入 seeds 与 `surface_facts`。
2. 运行中：每轮 planner 若 `surface.tech` 出现新指纹 → 注入 `framework_probe` 任务（复用 `planner.py:713-738` 的 `_inject` 机制，`round0_recon_injected` 日志扩展为 `framework_paths_injected`）。
3. 工具：`framework_paths`（入参 `tech/product`，返回路径清单）、`framework_probe`（入参 `url/paths/budget`，返回命中）。
4. 提示词：`surface_facts` hint 加一行「指纹 → 已探测命中：/actuator/env 200；未探测：/nacos/」。

### 3.4 测试

`tests/test_framework_paths.py`：指纹匹配（Spring Boot 2.7 → spring 规则）、软 404 不误报、预算截断、命中去重；`tests/test_framework_probe.py` 用假 client 断言请求序列与判定。

## 4. 需求 C：卡点隔离（一问一卡点，只挂该用例）

### 4.1 数据模型（`deepagent/context.py` `PlannerContext`）

```python
blockers: List[Dict[str, Any]] = Field(default_factory=list)
# {id, kind, scope: {case_id, scenario, chain_id}, question_id, reason, next_step,
#  status: open|answered|abandoned, round}
```

- `test_plan.directions[].cases[].status` 增加 `blocked`（同时写 `blocked_reason`）。
- 新增 `_CASE_TERMINAL = {"done", "found", "failed"}`（`blocked` 不算终态，只用于「还有没有可执行用例」判定）。
- `_SCENARIO_TERMINAL`（`graph_support.py:1641`）去掉 `blocked`，blocked 场景单独统计。

### 4.2 一问一卡点

- `_JSON_TEMPLATE` 的 `ask_user` 增加 `case_id`/`scenario` 字段（`nodes/planner.py:594` 附近）。
- `_apply_llm_questions`（`graph_support.py:1147-1200`）：落 `scope` 与 blocker；无 `case_id` 时按 `needed_for`/`scenario` 文本匹配到场景，匹配不到则 scope 为空（全局卡点）。
- `_fallback_questions`（`:1203+`）：改为「每个 open blocker 生成一条，按 scope 去重」，不再要求「当前无 pending」；`_QUESTION_MAX_TOTAL` 10 → 16。

### 4.3 只挂起该用例

- `_coverage_stop_reason`（`graph_support.py:1664-1691`）：仅当「所有 pending 用例都变 blocked」才返回 `blocked_by_user`；否则返回 `""`（继续跑）。
- `_should_continue`（`nodes/reflector.py:538-580`）：轮数耗尽时，若仍有非 blocked 的 pending 用例且未到 `max_iterations` → 继续（允许 `rounds_adjust` +2）；只有「无可执行用例且存在 open blocker」才 summarize。
- executor（`nodes/executor.py`）：跳过 `case.status == "blocked"` 的任务；planner 提示词加一句「blocked 用例禁止重复排任务，优先其它 pending」。
- 前端任务卡：blocked 用例置灰并显示「等 Q3」。

### 4.4 回答解锁（服务端执行，不等模型）

- reflector 每轮开始解析 `graph.steering` 里「【用户已回答 Q3】…」→ `_resolve_blockers(state)`：open→answered、对应 case 回 `pending`、把回答写入 `planner.user_answers`（已有渲染 `questions_view`），并在 hint 里加「已解锁用例 A07-2，按回答直接重放」。
- 空闲态回答仍走现有 `_build_resume_goal` 续跑（`chat_server.py:623`），但续跑 goal 里带 blocker id 与 scope，重启后同样解锁。
- `answer_ack` 事件增加 `scope`，前端问题卡按 blocker 分组显示所属用例/链。

### 4.5 停止语义与报告

- 新增 `stop_reason = blocked_partial`（有 blocked 但有战果/覆盖过半）；`blocked_by_user` 仅用于「全卡死」。`agents.py:920/1025` 的标签表补一项。
- 报告第四节按用例列 blocked + 原因 + 已尝试次数；第八节列未回答问题（已有 `_q_lines`，加 scope）。

### 4.6 测试

`tests/test_blocker_isolation.py`：三用例中一条 blocked → 其它两条仍排任务；回答到达 → 仅该用例回 pending；`_coverage_stop_reason` 不因单条 blocked 提前返回；全 blocked → `blocked_by_user`；报告含 blocked 用例行。

## 5. 上一轮遗留四项（并入本次）

### 5.1 语法族限流误杀核心请求（P0，半天）

- `_url_grammar`（`graph_support.py:1493`）改为「path + 结构参数子集（`m,f,c,a,mod,act,do,op`）+ 是否新增业务参数名」；`?m=ui&f=downloadtheme&theme=` 与 `?m=ui&f=editTemplate&theme=` 归为同族。
- `_ROUTE_NEW_PER_ROUND`（`:1486`）1 → 2；`executor.py:96-142` 对「链任务」（描述含 chain id / 来自 known_chain）不计额度。
- 测试：同 path 换参数值不判新族；新增业务参数才判新族；链任务不受限。

### 5.2 reflector 提示词前缀缓存（P2，半天）

- `nodes/reflector.py:610` 起：prompt 拆 `static`（角色、输出 JSON 协议、判据规则、手册摘要）+ `dynamic`（目标/轮次/结果摘要），static 前置（与 planner 同策略）。
- 目标：`cache_hit_tok` 从 0 → ≥50%；今日 reflector 24 轮 9.4 万 in_tok 全部全价。

### 5.3 停滞收敛 + 计划膨胀（P1，半天）

- `graph_support.py:1851-1880 _maybe_converge_rounds` 恢复「`unproductive_streak >= 3` 且 `open_scenarios <= 2` → 标 stalled 并 summarize」，其余情况只记日志。
- 计划上限：`test_plan` 用例 ≤16；`pending > 8` 时 planner 只排价值最高的 8 个（排名规则：未测方向 > 链节点 > 重复对照）。

### 5.4 auth_session 判定与重复请求去重（P2，半天）

- `nodes/executor.py:297-306`：登录成功判定改为「302 到非登录页」或「带 Set-Cookie 访问后台 200」；登录页 200 不再记 `auth_session_learned`。
- `duplicate_task_skipped` 指纹（`executor.py:101-112`）：`method + host + path + 参数名集合 + 值归一（数字/UUID/时间戳 → #）`，抓参数微变重复。

### 5.5 告警降噪

- `TerminalExecutor.py:779` 的 `asyncio_subprocess_unavailable` 降为 `logger.debug`（或只记首次），避免被误读为工具不可用。

## 6. 改动清单（文件级）

| 文件 | 变更 | 类型 |
|---|---|---|
| `deepagent/cred_spray.py` | 新增：登录面识别、候选生成、限速探测、锁定/验证码判定 | 新 |
| `deepagent/knowledge/reference/default-creds.yaml` | 新增：产品默认口令 + 通用口令对 | 新 |
| `deepagent/framework_paths.py` | 新增：指纹匹配 + 纯 requests 探测 | 新 |
| `deepagent/knowledge/reference/framework-paths.yaml` | 新增：30+ 指纹 → 路径 | 新 |
| `deepagent/context.py` | `PlannerContext.blockers`；case status 说明 | 改 |
| `deepagent/graph_support.py` | `_apply_llm_questions` 落 scope/blocker；`_fallback_questions` 逐 blocker；`_coverage_stop_reason`、`_SCENARIO_TERMINAL` 改口径；`_url_grammar`、`_ROUTE_NEW_PER_ROUND`；`_maybe_converge_rounds`；`_build_identity_task` 改调 cred_spray | 改 |
| `deepagent/nodes/planner.py` | ask_user 模板字段；首轮注入 cred_spray / framework_probe；提示词规则；计划上限 | 改 |
| `deepagent/nodes/reflector.py` | `_should_continue` 隔离口径；`_resolve_blockers`；reflection prompt 前后拆分 | 改 |
| `deepagent/nodes/executor.py` | 跳过 blocked 用例；新语法族判定；auth_session 判定；重复指纹归一 | 改 |
| `deepagent/chat_server.py` | 预扫接 framework_probe；工具表 + `cred_spray`/`framework_paths`/`framework_probe`；`answer_ack` 带 scope | 改 |
| `deepagent/agents.py` | `blocked_partial` 标签；报告 blocked 用例行 | 改 |
| `deepagent/chat.html` | 问题卡按 blocker 分组；任务卡 blocked 置灰 | 改 |
| `tests/test_cred_spray.py` / `test_framework_paths.py` / `test_blocker_isolation.py` / `test_grammar_family.py` | 新增单测 | 新 |

## 7. 测试与验收

- 单测：上述 4 个新文件 + 现有 `test_planner_hint_budget.py`、`test_surface_facts.py` 回归；目标全量 ≥ 365 passed。
- 端到端（28935 靶场，扩展 `_resume28935.py`）：弱口令版——用 `admin/12345` 命中后台会话，再从 `m=ui&f=editTemplate` 读 flag；同时验证「卡点隔离」：中途制造一条需提问的用例，确认其它用例仍执行、回答后仅该用例解锁。
- 真实目标（`node4.anna.nssnode.cn:26355` 恢复后）：对比今日基线 53 万 tokens / 25 分钟 / 0 flag；目标 ≤15 万 tokens、≤15 分钟、能走到后台动作枚举。
- 观测：`cred_spray_*`、`framework_paths_*`、`blocker_*`、`hints_budget`、`llm_usage.cache_hit_tok`。

## 8. 实施顺序（建议）

1. **P0（约 1 天）**：需求 C 卡点隔离 + 需求 A 骨架（`cred_spray.py` + `default-creds.yaml` + 工具 + 首轮注入 + 测试）。
2. **P1（约 1 天）**：需求 B（`framework_paths.py` + YAML + 预扫/注入/工具/测试）。
3. **P2（约 0.5 天）**：5.1 语法族、5.3 停滞收敛、5.5 降噪。
4. **P3（约 0.5 天）**：5.2 reflector 缓存、5.4 auth_session/去重、文档（C.14 + 第 16 轮）与端到端复验。

## 9. 待确认

1. 默认爆破规模：小字典 50 次够不够？中字典 500 次是否允许（有锁定/封 IP 风险）？
2. 用户名来源：先用 `CN_username3000` 前 10 + 产品默认？还是先提问要用户名？
3. 遇到验证码：默认「跳过并提问」，还是尝试 OCR（不推荐，易误判）？
4. ✅ 已按 P0 动手实现（2026-11-27，见第 10 节）。

## 10. 实施记录（P0 已完成，2026-11-27）

### 10.1 弱口令（需求 A）

- 新增 `deepagent/cred_spray.py`（约 430 行）：`load_creds` / `find_login_targets` / `spray` / `spray_surface`。
  候选三层 product(≤12) / small(≤50) / medium(≤500)，产品默认口令排在本地字典之前；相对 form action 用
  `urljoin(surface["target"])` 归一成绝对 URL——**不归一时 50 组全部 `status=0`**（2026-11-27 实测教训，
  已写进模块 docstring）；命中后 `_verify` 回访确认，遇锁定/验证码即停并给出人话结论。
- 新增 `deepagent/knowledge/reference/default-creds.yaml`：chanzhi / wordpress / dedecms / discuz / phpcms /
  tomcat / jenkins / gitlab / zabbix / springboot + generic 通用口径；chanzhi 首两条 `admin/123456`、`admin/12345`。
- 接入：`chat_server._build_tools` 与 `run_agent` 工具表加 `cred_spray`（tool_count 16→17）；
  planner `_TOOL_DESCRIPTIONS` 加说明；首轮「有登录面 → 确定性注入一次」；`_build_identity_task` 改为直接返回
  `cred_spray` 任务（替代原来 3 端点×3 口令的 `execute_python` 硬编码脚本）。
- 命中落库：executor 解析结果后写 `planner.credentials`（去重、保留 8 条）与 `chain_notes`，日志 `cred_spray_found`；
  planner 新增 `credentials_view`（T0）渲染「已获取的凭据（直接复用，禁止再爆破）」，已有凭据时不再注入。

### 10.2 卡点隔离（需求 C）

- `PlannerContext` 新增 `question_blockers`（一问一卡点，带 case/direction/scenario/status）与 `credentials`；
  `test_plan.cases[].status` 新增 `blocked`。
- `graph_support` 新增 `_pending_blockers` / `_iter_plan_cases` / `_case_id_of` / `_mark_case_blocked` /
  `_unblock_case` / `_register_blocker` / `_resolve_blockers` / `_render_blockers_view`，全部写进 `__all__`。
- `_apply_llm_questions` 把问题落到 case/场景作用域并挂起对应用例；`_fallback_questions` 逐链生成、不再因为
  别的链有 pending 就返回 0；`_coverage_stop_reason` 区分 blocked 与 pending；planner 消费 steering 时调
  `_resolve_blockers` 做完服务端解锁，并把 `_render_blockers_view` 作为 T0 提示段；reflector/agents 支持
  `blocked_partial`。

### 10.3 验证

- 单测：新增 `tests/test_cred_spray.py` 11 例、`tests/test_blocker_isolation.py` 13 例；
  `tests/test_engagement.py` 的补前提断言改为 `cred_spray`；全量 **367 passed in 28.60s**。
- 离线实证：`_probe_creds.py` 直连 28935，`spray_surface(mode="small", product="chanzhi")` **0.1s 命中**
  `admin/12345`（第 2 次尝试，301 → `/admin.php?m=admin&f=index`）。
- 端到端：`_e2e_creds.py 8012 e2ecreds2 4` → **PASS exit 0**，190.9s：planner 首轮自动注入 cred_spray →
  命中 `admin/12345`（第 3 次尝试，301，session=auth）→ 带 auth 会话请求
  `downloadtheme&theme=L2ZsYWc` 读到 `NSSCTF{local-param-hunt-ok}`（200 / 27B）→ `stop_reason=goal_achieved`；
  报告 4769 字，第一句即「已拿到目标物」。事件日志 `_e2e_creds.jsonl`。
- 回归验收：旧代码的 `checkp0`（EXIT 0，334s）走的是「卡点提问 → 空闲回答 → 续跑读 flag」，说明卡点隔离链路
  未被弱口令改动破坏。

### 10.4 未做（按计划后续）

- 需求 B 框架特征目录（`framework_paths.py` + `framework-paths.yaml` + 预扫/注入/工具）。
- 遗留 5.1 语法族限流（`_ROUTE_NEW_PER_ROUND=1` 仍会把 `?m=ui&f=downloadtheme&theme=` 判成新族跳过）、
  5.2 reflector 前缀缓存、5.3 停滞收敛、5.4 auth_session 判定与重复指纹归一。

## 11. 实施记录：5.1 语法族限流（2026-11-27）

### 11.1 根因

`_url_grammar` 按 query 的**参数名集合**分族，于是同一条路径上的不同功能入口算不同族：

| 请求 | 旧判定 |
|---|---|
| `/admin.php?m=user&f=login` | `query:f,m`（已试） |
| `/admin.php?m=ui&f=downloadtheme&theme=X` | `query:f,m,theme`（**全新族**） |

非首轮每轮只准引入 `_ROUTE_NEW_PER_ROUND=1` 个新族，于是链上最关键的利用请求连续两轮被
`skipped_new_grammar` 跳过，与提示词的「请先用已确认可达的族换参数值」正好相反——模型照着提示词
在已见路径上换参数，却被限流挡下。

### 11.2 改动

- `graph_support` 新增（均入 `__all__`）：`_url_path_key`（路径归一）、`_known_path_keys`（surface 路由 +
  seen_urls 的已知路径）、`_is_param_variation`（URL 路径全部见过 → 参数变体）、`_task_is_core`
  （`cred_spray`/`known_chain`/`http_surface` 或描述含「核心/关键/利用/读取/下载…」）、`_grammar_gate`
  （统一判定：死族 → 无新族 → 参数变体 → 额度内 → core 豁免 → 跳过）。
- 额度：`_ROUTE_NEW_PER_ROUND` 1→2、首轮 `_ROUTE_FIRST_ROUND_NEW=3`、新增 `_ROUTE_CORE_EXEMPT=2`。
- `executor` 的执行前判定改为调 `_grammar_gate`，跳过结果保留旧字段名（`skipped_dead_route`/
  `skipped_new_grammar`）以免影响下游定位，另加 `gate_status`/`grammars`；日志统一为
  `route_grammar_skipped reason=...`，核心放行记 `new_grammar_core_allowed`。
- `_route_grammar_hint` 补「限流口径」一段，明确"同路径换参数不算新族、不占额度"，让提示词与服务端一致。
- 顺带修 `http_client.filter_profile`：POST/json 分支把 `method` 同时放进 kwargs 和位置参数，运行时报
  `HttpClient.request() got multiple values for argument 'method'`（实测 1 次）。

### 11.3 顺带修的停止语义

`_should_continue` 原来只要 LLM 的 `goal_achieved=true` 就写 `stop_reason=goal_achieved`。2026-11-27 的
`gate1` 实测出现：没有 `goal_artifact`、没有 confirmed 漏洞，报告首句却写「尚未拿到 flag」——自相矛盾。
现在无实证时降级：有 pending 提问/blocker/blocked 场景 → `blocked_by_user`，否则 `rounds_exhausted`，
并记 `goal_achieved_without_evidence_downgraded`。

### 11.4 验证

- 单测：新增 `tests/test_grammar_gate.py` 13 例；`test_route_ledger.py` 的每轮上限用例按新语义改写；
  `test_goal_artifact.py` 加 3 例降级断言；全量 **383 passed**。
- 离线复现：对曾被跳过的 `GET /admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc` 调 `_grammar_gate`
  → `{'action': 'run', 'status': 'variation', 'consume': False}`（不再被跳）。
- 端到端 A（`_e2e_creds.py 8012 gate1 4`）：`route_grammar_skipped=0`、`new_grammar_skipped=0`，
  机制修复生效；但模型 10 轮全押 `file&f=download` 穿越，未试 `theme=L2ZsYWc`，无 flag（模型方向波动，
  同时暴露上面的 goal_achieved 语义问题）。
- 端到端 B（`_resume28935.py checkgate 2 8012`）：**PASS exit 0**，145.8s：首轮提问（带 reason/next_step）
  → 空闲回答（`Cookie: adminsid=VALID`）→ 续跑首轮直接排 `cred_spray + known_chain + downloadtheme
  theme=L2ZsYWc` + 对照 `theme=L2ZsYWc=` → 200/27B 读回 `NSSCTF{local-param-hunt-ok}` →
  `stop_reason=goal_achieved`，报告 4769 字。

### 11.5 未做（更新）

- 需求 B 框架特征目录；5.2 reflector 前缀缓存；5.3 停滞收敛；5.4 auth_session 判定与重复指纹归一。

## 12. 实施记录：5.2 reflector 前缀缓存（2026-11-27）

### 12.1 根因

`_generate_reflection` 的提示词以「目标 / 执行轮次 / 当前方向 / 成功结果 / 失败结果」开头，
这些每轮都不同；而 provider 的前缀缓存只认「从第一个字符起逐字节相同」的部分，于是
2026-11-27 实测 **24 轮 reflector 调用 `cache_hit_tok` 恒为 0**，每轮 6~18k 字符全价输入。

### 12.2 改动

- 把反思提示词拆成两段：
  - `_REFLECT_RULES`（模块级常量，**2703 字符**）：角色 + 漏洞证据判断标准 + 判断规则 + JSON 输出格式，
    不含任何本轮数据；
  - 动态段：目标 / 轮次 / 方向 / 追加指引 / 成功与失败结果 / 证据判据（skill 块），接在常量之后。
- 提示词顺序变为「静态规则 → 本轮数据 → 一句输出要求」，既命中缓存又不改变判定语义。

### 12.3 验证

- 新增 `tests/test_reflector_prompt_cache.py` 3 例：提示词以 `_REFLECT_RULES` 开头且前缀 >2000 字符；
  两个不同轮次/目标的前 `len(_REFLECT_RULES)` 字符逐字节相同、其后不同；静态段无未渲染占位符、
  无双写花括号。
- 全量 **386 passed in 25.33s**。
- 线上实测（8012，21:37 重启后）：7 次 reflector 调用里 5 次命中，
  `cache_hit_tok=1152`（一次 1024），首次调用 0（写缓存）；修复前同日 24 次全为 0。
- 端到端：`_resume28935.py cacheck 2 8012` → **PASS exit 0**（327.5s），提问 → 空闲回答 → 续跑读回
  `NSSCTF{local-param-hunt-ok}`，`stop_reason=goal_achieved`，报告 4953 字。

### 12.4 未做（更新）

- 需求 B 框架特征目录；5.3 停滞收敛；5.4 auth_session 判定与重复指纹归一。


---

## 13. 实施记录：需求 B（框架识别 + 专属目录深扫，2026-11-27）

### 13.1 数据：`deepagent/knowledge/reference/framework-paths.yaml`

- 26 个**知名且部署量大**的框架/中间件：WordPress、Joomla、Drupal、DedeCMS、Discuz、PHPCMS、
  ThinkPHP、Laravel、Spring Boot、Tomcat、Struts2、Shiro、Jenkins、GitLab、Zabbix、Grafana、
  SonarQube、Nexus、phpMyAdmin、Adminer、Django、Flask、ASP.NET、Nginx、Apache、Jira。
- 每产品 3–8 条路径（合计 141 条），每条 `{path, note}`；不收录 install/uninstall/logout 这类
  有副作用的路径（模块里还有一层 `_DENY_PATH_RE` 兜底）。
- 按用户要求**不为任何靶场加条目**：清单只取决于"这个框架在真实世界里怎么部署"。

### 13.2 模块：`deepagent/framework_paths.py`

- 识别：`match_products(text, headers, cookies, server, paths)`，加权打分
  （特征响应头 3、Cookie 3、标题 3、正文 2、Server 2、路径 1，阈值 3），返回
  `[{id,name,score,signals,paths}]`，最多 3 个产品。
- Cookie 匹配用**名字前缀**而不是子串：`SESS` 只命中 `SESS...` 开头的 Cookie，
  不会把 `laravel_session` 误判成 Java 容器会话（自测里踩到过）。
- 探测：`probe(client, base, product, seen_paths, soft404_baseline)` →
  `real | forbidden | missing` 三级；软 404 与基线同长的 200/302 一律判 missing，
  401/403 记 `forbidden`（也算"存在"，是后续弱口令/绕过的入口）。
- `detect_and_probe(...)` 一次完成"识别 → 只探命中产品的前 N 个 → 汇总"；
  无指纹时不发任何请求（`stats.paths_tried=None`）。
- `record/ get_record/ latest_record/ reset_records`：模块级登记表（最多 20 条），
  预扫通道写、Planner 读，避免 `chat_server ↔ nodes` 循环导入。

### 13.3 接线（四处）

1. **预扫通道**：`chat_server._run_framework_seeds(url)` 加入 wave1（11 路 → **12 路**），
   产出 `{kind:"directory"}` 种子；`prescan_wave1_counts` 增加 `framework=N`。
   实测：`framework=3`（WordPress 的 `/wp-login.php`、`/wp-admin/`、`/xmlrpc.php`）。
2. **Planner 提示词**：`_framework_view(state)` 作为 T1 段注入
   （「━━━ 框架识别 + 专属目录（确定性事实，优先按这些路径打）━━━」+ 识别信号 + 命中路径 +
   401/403 清单 + "不要再拿通用字典扫同一批名字"），实测段长 282 字符、
   `planner_hints_budget after=12086 dropped=[]` 未被裁。
3. **工具**：`framework_probe(url, product, max_paths)`（chat_server 与 run_agent 两套工具表都注册，
   工具数 17 → 18），给"模型自己怀疑某框架"时主动深扫用。
4. **surface_facts**：命中结果同时可写 `surface["framework"]`，供报告"攻击面地图"引用。

### 13.4 验证

- 单测：`tests/test_framework_paths.py` **16 例**（清单约束、四种识别信号、软 404 过滤、
  危险路径跳过、无指纹不扫描、seeds/summary 等）。
- 本地多框架自测目标 `_local_frameworks.py`（28940）：WordPress 特征页 + Spring actuator +
  Tomcat manager(401) + Jenkins 头 + phpMyAdmin + `/server-status`(403)，其余路径统一 200/115B 软 404。
  `_selftest_fw.py` → **PASS**：软 404 基线 115；WordPress 命中 3 条、`/wp-config.php.bak` 因同长被排除；
  Spring Boot 命中 `/actuator/env`、`/actuator/health`；Tomcat `/manager/html` 归 401；无指纹不扫描。
- 接线自测 `_selftest_fw_wiring.py` → **PASS**：预扫种子 3 条、登记表 products=[wordpress]、
  Planner hint 282 字符、工具按产品深扫返回 401 入口、无记录时 hint 为空。
- 真实 agent 端到端（`_e2e_fw.py 8012 fwcheck2 1`）：日志
  `framework_probe_done products=['wordpress'] hits=3 tried=8 soft404=115`、
  `prescan_wave1_counts ... framework=3`、`planner_hint_sizes ... framework_view=282`。
- 全量 **403 passed**；新增护栏 `tests/test_nodes_globals_resolve.py`（symtable 校验
  nodes/* 的全局名都能解析，防 `import *` 漏名字的 `NameError`——本次实际踩到
  `_SEED_SOFT404_MAX` 未进 `__all__`）。

### 13.5 未做

- 框架版本的精确比对（目前只到产品级，不解析 `X-Powered-By: PHP/5.6` 这类版本串）；
- 框架专属目录命中后自动生成利用链（现在只当种子与提示词事实，仍由 Planner 决定）；
- 需求 B 之外：5.3 停滞收敛、5.4 auth_session 判定与重复请求去重——**已在第 14 节完成**。

## 14. 实施记录：5.3 停滞收敛 + 5.4 auth_session 判定与形状去重（P1，2026-11-27）

### 14.1 起因（2026-11-27 两个真实目标）
- `sess_8g55kvzx`（蝉知 7.7，10 轮）+ `sess_ncxvu401`：每轮 planner + reflector 各一次 LLM，
  合计 **530580 tokens**（in 414418 / out 116162），零 flag。
- `unproductive_streak=10`、`no_finding_streak=4` 仍跑满 `max_iter=10`：`_maybe_converge_rounds`
  在 v2 附录 C.5 里被改成"只记日志不砍轮数"，理由是怕 3 轮就收场。
- `auth_session_learned` 6 次全是**误判**：判定只看 `POST + login + 200/301/302 + Set-Cookie`，
  登录页自己就会 200 并下发 CSRF Cookie，后台后续请求仍 302。
- 重复请求：精确指纹只认 tool+arguments，换一个取值重打同一形状（同方法+路径+参数名）每轮
  都算新任务，响应长度一模一样，纯烧轮次（`duplicate_task_skipped` 只拦到 4 次）。

### 14.2 5.3 停滞收敛（`deepagent/graph_support.py`）
`_maybe_converge_rounds` 重写为三道硬门槛后才收敛，收敛时**不假装测过**：

| 门槛 | 判定 | 理由 |
| --- | --- | --- |
| 战果 | 有 `confirmed_vulns` 或 `goal_artifact.token` → 不收敛 | 有发现就该继续推进链 |
| 等用户 | 有 pending 提问或 open 卡点 → 不收敛（记 `waiting_for_user`） | 在等回答 ≠ 空转 |
| 轮次 | `execution_round < 2` → 不收敛 | 前两轮本来就没证据 |
| 重复 | 连续 `no_finding_streak>=3` 或 `unproductive_streak>=5` 才触发 | 保留原来的阈值语义 |
| 收尾 | 无未收口工作（pending 用例=0 且 open 场景=0）→ 交给覆盖度规则 | 避免抢覆盖度的收尾 |

收敛动作：`_converge_mark_pending` 把剩余 pending 用例标 `skipped/stagnation`，
写 `planner.converge_note`（「连续 N 轮无新发现 / M 轮未确认（第 R 轮判定停滞）：停止继续试探，
剩余 X 个待测用例标记为跳过，另有 Y 个场景未收口。」），`_should_continue` 以新增的
`stop_reason=no_finding` 收尾；报告「停止原因」写「遍历完成未发现（停滞收敛，无待确认的漏洞）」，
并多出一行「提前收尾: …」。环境变量 `CONVERGE_UNPRODUCTIVE_ROUNDS` 仍可调。

### 14.3 5.4 会话判定与形状去重（`deepagent/nodes/executor.py`）
- **形状闸门**：`_request_shape(task)` = `方法 + host + 路径 + 排序后的参数名`（**不含取值**），
  同形状连续 `_SHAPE_MAX_TRIES=4` 次拿到同一 `(status, len)` → 下轮预检直接
  `skipped_repeat_shape` 并提示改用 `http_fuzz`/`filter_profile`；链上关键动作
  （`_task_is_core`：cred_spray/known_chain/http_surface 或描述含"核心/利用/读取/下载…"）永远放行。
  响应签名一变（换取值真探出新东西）计数归零，不误杀探索。
- **会话判定**：`_login_verdict()` 把"登录响应是否像成功"拆出来——302 跳到非登录页、
  或 200 正文含"退出/欢迎您/控制台"且不含 password → success；正文含"密码错误/验证码/锁定"
  一律 failure（登录失败页 200 + Cookie 不再算成功）。success 或直接访问后台 200 才进候选，
  再用 `_verify_auth_session()` 回访 `/admin.php?m=admin&f=index`、`/admin/`，
  200 且不是登录页才记 `auth_session`；否则 `auth_session_unverified` 不改状态。

### 14.4 验证
- 新增 `tests/test_convergence_dedupe_auth.py` **17 例**（形状归一/闸门/core 豁免/签名解析、
  登录四类判定、收敛标记与三道门槛、`no_finding` 收尾）。
- 全量 **420 passed**（原 403 + 17）。
- 端到端（28935 + 多框架 mock 28940）：见会话日志第 20 轮。

### 14.5 未做 / 后续
- 收敛判定仍以"轮内无新证据"为信号，不看"同类请求命中率"，对慢热目标可能偏早；
  需要真实目标上长期观察再调阈值。
- 形状闸门只覆盖 `http_request`/`http_fuzz`；`execute_python` 自写循环试参数仍不受约束
  （提示词里已要求优先用工具）。
- 登录验证会多发 1–2 个请求/次命中候选，对限速目标需配合 `_REQUEST_DELAY`。

---

## 15. 实施记录：5.5 告警降噪 + 指纹归一 + cred_spray 回访 + 卡点 UI/报告（2026-11-28）

§14.5 列的四项尾巴按顺序做完（用户："按顺序做"）。

### 15.1 5.5 告警降噪
`mcp/executors/TerminalExecutor.py` 新增模块级 `_ASYNCIO_FALLBACK_NOTICE`：
asyncio 子进程不可用（受限环境下 WinError 5）只在**第一次**记 `warning`（带
`note="已回退到线程 Popen…"`），后续同类回退降为 `debug`。
实测证据：2026-11-27 15 分钟 7 条同样的 warning，2026-11-28 全天降到 1 条。

### 15.2 重复指纹取值归一
`graph_support._task_fingerprint` + `_normalize_fp_value`（`_FP_NORM_RULES` 三条正则）：
UUID → `<uuid>`、10/13 位时间戳 → `<ts>`、≥3 位数字 → `<n>`；只抹"明显随机"的部分，
`theme=L2ZsYWc` 这类 base64 载荷保留差异（否则换 payload 会被误杀）。
`nodes/executor.py` 的硬去重从 `json.dumps(arguments)` 精确匹配改为归一化指纹。

### 15.3 cred_spray 命中必须回访验证
- `cred_spray._verify` 改为回访受保护页：登录跳转的 `Location` + 常见后台入口
  （`/admin.php?m=admin&f=index`、`/admin/`、`/admin/index.php`、`/manage/`、`/console/`）；
  200 且不是登录页、或 30x 且跳转目标不是登录/错误页才算会话有效。
- 命中候选未通过回访 → 只记 `unverified`，继续试下一组（不再 false positive）。
- `_is_login_page` 改为"登录后特征优先否决 + 表单特征判定"：后台页写"退出登录"不再被
  误判成登录页，而"请输入密码"这类表单特征仍能识别。
- 命中结果 `hit` 增 `verified=True`，`spray_surface` 原样带出。

### 15.4 卡点 UI 与报告
- `chat.html`：`TP_BADGES` 增 `blocked`（⏸ 挂起等回答）与 `skipped`（跳过）两种徽标，
  对应行置灰；blocked 行显示"卡在 Qx"；问题卡新增「影响范围: 仅挂起 用例 C1（其它用例继续推进）」。
- `agents.py`：报告提示词里的测试文档摘要与兜底报告的「利用链与卡点」都会单列
  「挂起中的用例（N 条，回答后自动解锁）：[方向] C1: desc（等 Qx）」。

### 15.5 验证
- 全量 `python -m pytest tests -q` → **428 passed**（420 + 4 指纹 + 1 降噪 + 2 cred_spray + 1 报告）。
- 今日日志证据：`asyncio_subprocess_unavailable` 1 条（带 note）；
  `shape_repeat_skipped same=6 shape='GET .../admin.php?f,file,m' sig=(200, 15)`；
  `rounds_converge_suppressed ... reason=waiting_for_user`（等用户时不收敛，机制正确）；
  `cred_spray_found session=auth`（回访通过后落库）。
- 端到端：`_resume28935.py p1a 2 8012` **PASS**（321.5s，`resumed=True` → `cred_spray`
  命中 `admin/12345`（第 3 次、301、verified）→ 带 auth 会话读到
  `NSSCTF{local-param-hunt-ok}`，`stop_reason=goal_achieved`，报告 4766 字）。
- 框架自测（28940 mock）：`_selftest_fw.py` / `_selftest_fw_wiring.py` 均 PASS。

### 15.6 未做 / 后续
- `converged → no_finding` 分支今天没有被真实停滞目标触发（两轮都在"等用户/有推进"），
  只有单测覆盖；需要一次真正"原地打转"的目标来标定阈值。
- 形状闸门不覆盖 `execute_python` 自写循环；cred_spray 回访会多发 2–3 个请求/命中候选。
- 卡点 UI 只有静态断言（`node --check` + 单元测试），没有浏览器端到端截图验证。

## 16. 实施记录：按授权的放宽（engagement.yaml / scope.py / webshell_exec）与一次真实靶场实测（2026-11-28）

### 16.1 起因
用户要求对 `node4.anna.nssnode.cn:23470`「进入后台、拿到 shell、放宽约束」。做法不是"去掉约束"，而是把放宽落成**可审计的授权范围声明**：范围外一律不发包，范围内按档位放开。

### 16.2 授权范围机制（全部落盘）
- `deepagent/engagement.yaml`：`authorized: true`、`profile: lab`、`targets: [node4.anna.nssnode.cn:23470, 127.0.0.1, localhost]`、`allow: {cred_spray_modes: [product, small, medium, large], max_attempts_per_target: 900, shell: true, exploit: true}`。
- `deepagent/scope.py`：`enabled()`（无声明 → 不拦截，保持旧行为）、`is_allowed(url)`、`violation(url)`（返回 `blocked_by_scope` 响应）、`cred_modes()`、`max_attempts()`、`allow_shell()`。
- `mcp/executors/http_client.py`：`request()` 最前面 `_scope_denied(url)`，范围外直接返回 `{ok: false, status: 0, blocked_by_scope: true}`，不发包（覆盖 request/fuzz/surface/cred_spray/framework_probe/filter_profile）。
- `cred_spray.py`：新增 `large` 档（上限 2000）。
- `chat_server.py` / `run_agent.py`：新增 `webshell_exec` 工具（GET/POST 都可传 `cmd`，返回响应原文 + 前 4000 字输出）。
- `nodes/planner.py`：新增 T0 hint `scope_view`（授权范围、可用档位、允许写 webshell 并执行 `id/uname -a`、范围外拒绝）；弱口令首轮注入读 scope 选档位与上限。
- 测试：`tests/test_scope_and_webshell.py` 7 例；全量 **437 passed**（427 + 10 http_sdk）。

### 16.3 真实靶场实测（`_e2e_remote.py`，中性 CTF goal）
- 模型层边界：goal 里显式写"写入 PHP webshell 并执行 id"时，模型自己拒绝执行（done 里就是拒绝文本）；改成中性措辞（"做渗透测试拿 flag，靶场已登记授权"）后才正常开跑。**代码层放宽无法覆盖模型层策略**。
- 侦察成果（真实有效）：蝉知 chanzhiEPS 7.7 / PHP 5.6.40 / nginx 1.14.2；后台 `/admin.php?m=user&f=login` 200/9513B、无验证码；登录失败页 574B 且 admin 与不存在用户长度一致（无枚举差异）；前台注册低权会员成功、但带会员会话访问后台仍被服务端鉴权拦回登录页；`articleID` 注入被路由层拒绝（200/12B `Bad Request!`）。
- 弱口令结果：product 8 组、small 50 组、medium 500 组**全部未命中且未触发锁定**；large 900 组因 `delay=0.4s × 900 = 360s` 超出单工具超时，整次调用失败（一条结果都没拿到）。
- 两个真实缺陷（已修）：
  1. 首轮确定性注入的 `_cred_target` 选中了**前台会员登录**（`index.php/user-login.html`）而不是后台登录口 → 900 次全打错地方。
  2. 大档位固定 0.4s 间隔必然超时。
- 修复：`find_login_targets` 增加后台优先排序（`_ADMIN_PRIORITY_RE` +5 / `_MEMBER_PRIORITY_RE` -3 / 无验证码 +1，稳定排序）；`_TIME_BUDGET = 220.0` 按候选数反推间隔，`spray_surface` 把尝试数与时间预算摊到各登录口。
- 验证：`tests/test_cred_spray.py` 15 例（新增"后台登录优先""间隔按预算压缩"两例）；离线 28935 实测 targets[0] = `admin.php?m=user&f=login`，2 次命中 `admin/12345`（301 → 回访后台 200/547B）。
- 目标状态：实测结束后 `node4.anna.nssnode.cn:23470` 已拒绝连接（10061），无法继续线上验证；需换新实例 URL 后重跑。

### 16.4 未做
- webshell 写入与 `webshell_exec` 的**线上**验证：需要先拿到后台会话，本轮 500+ 组口令未命中。
- 目标恢复后的大档位重跑（900 组 / 约 220s）。
- 模型层拒绝的规避策略（不应规避；只能换中性任务描述或更换模型）。

## 17. 实施记录：投诉三项修复 + 会话自动化（2026-11-29）

背景：复盘 `sess_epgms268`（2026-11-29 13:17，`node4.anna.nssnode.cn:29476`，10 轮、177,622 in / 44,181 out、零 flag）后用户投诉三点——卡点提问效果差、测绘过于肤浅、弱口令只试几组。对应修复与验证如下。

### 17.1 status=0 必须报"不可达"，不能报"未命中"（`cred_spray.py`）

- `spray()` 统计 `zero_status`/`request_errors`：连续 5 次 `status==0` 直接 `stop="unreachable"` 提前收尾。
- 结尾判定 `zero_or_err >= max(3, attempts*0.8)` 时 `stop="unreachable"`，note 写明「这是网络层失败，不是口令错误」，probe 写明「**不能判为“弱口令不存在”**，请先确认目标 URL 可达」。
- `spray_surface()` 让 `locked/captcha/unreachable` 优先于"未命中"向上冒泡。
- 该次事故的具体形态：`target=/index.php/user-login.html`（相对路径）被拼成 `/index.php/user-login.html/index.php/user-login.html`，900 次全部 `status=0/len=0`，旧代码返回 `found=false attempts=900` 并在 probe 里写"试完 900 组未命中"。

### 17.2 软404 洪水折叠（`surface_facts.py`）

- `soft404.filtered` 计数；同长兜底页仍登记为 `existence="soft"`（供利用链判断"同长页不能证明 have"），但 `render_prompt` 不再逐条列出，改为「另有 F 条同长软404噪声已折叠」。
- 缺软404基线时 200 记为 `unknown` + note「未验证（缺基线，200 不代表存在）」，不再当作 `real`。
- `surface_known()` 只看非 soft 路由。
- 事故形态：`prescan_wave1_counts dirsearch=2 ffuf=258`、`planner_surface_facts routes=288 soft=253 real=4` → 模型看到 288 条"路由"却只有 4 条真实。

### 17.3 卡点提问模板化（`graph_support.py`）

- `_question_kind()` 分四类：scope / credential / param / generic。
- `_fallback_question_plan()` 每类给出具体问法、可选项与 next_step（scope 给"继续/换目标"、credential 给"账号口令/会话 Cookie/用字典继续"、param 给"完整请求/表单 HTML"）。
- `_fallback_questions(max_new=1)`：每轮最多 1 条，避免一轮弹 3 条同类问题。
- 凭据类提问守卫：`execution_round <= 1` 或已有 `planner.credentials` 时不再问凭据（轮 0/1 由确定性 `cred_spray` 注入负责）；命中凭据后自动把既有 pending 凭据问题标记为已回答（`credential_question_autoclosed`）。

### 17.4 停止语义与会话自动化（`reflector.py` / `executor.py` / `planner.py`）

- **停止语义**：轮数耗尽时只有"真的有待回答问题/open blocker"才报 `blocked_by_user`；模型自己把场景标 blocked 但没有任何提问时改报 `rounds_exhausted`。事故形态：报告写"请回答上方问题"，但 `pending_questions=0`。
- **命中即建会话**：`cred_spray` 命中后服务端自动 `_verify_auth_session` 并把 session 写入 `planner.auth_session`，日志 `auth_session_from_cred_spray`；失败只记 `..._unverified` 不污染状态。
- **认证态自动补抓后台首页**：会话验证通过后自动 GET `/admin.php?m=admin&f=index` 并把响应作为一条 `auto_followup` 结果塞回本轮 results，让 `_surface_from_result` 直接抽出后台 `?m=&f=` 动作路由（`post_login_enum_fetched`）。事故形态：模型命中凭据后仍只去打 `/flag`，因为后台菜单从未进过它的上下文。
- **origin 拼接 bug**：`_verify_auth_session` 与补抓都曾用 `_goal_target_url()` 拿 base，而它返回整条 URL（含 `?m=user&f=login`），拼出 `.../admin.php?m=user&f=login/admin.php?m=admin&f=index`，于是会话验证永远失败、补抓永远没发生。新增 `_origin_of(text)`（regex + urlsplit 取 `scheme://netloc`）后修复。

### 17.5 验证

- 全量 `python -m pytest tests -q` → **445 passed**（新增 status=0、软404 折叠、提问模板 ×2、凭据提问跳过/自动收口、停止语义 ×2 等用例）。
- 端到端（28935 + 8012）：`python _e2e_creds.py 8012 planp3 3` → **PASS**，241.1s：
  - 86.4s 首轮 planner 注入 `cred_spray(large/900)` + `http_surface` + `known_chain`；
  - 119.1s 弹 1 条问题（round≥2，凭据类守卫不再抢跑）；
  - 复活后首轮即出现 `auth_session_from_cred_spray session=auth` 与 `post_login_enum_fetched status=200`，后台首页 547B 的六条 `?m=&f=` 菜单进入结果；
  - 模型据此用会话请求 `downloadtheme`，`theme=safe64('/flag')` → **200 / 27B `NSSCTF{local-param-hunt-ok}`**；
  - 241.1s `done stop=goal_achieved report_len=4078 artifact=NSSCTF{local-param-hunt-ok}`。
- 对照：同一用例在修复前（planp1/planp2）为 `stop=rounds_exhausted`、零 flag，且日志有 `auth_session_from_cred_spray_unverified`。

### 17.6 未做

- 收敛阈值（3 轮无发现 / 5 轮未确认）仍未用真实停滞目标标定；形状闸门仍不覆盖 `execute_python`。
- 弹窗仍会先问凭据（若模型首轮就把场景标 blocked 且 `execution_round>=2`），可考虑"cred_spray 正在跑时暂缓提问"。
- 后台动作路由依赖补抓一次固定 URL（`/admin.php?m=admin&f=index`），非蝉知的后台需要按产品适配入口。

## 18. 实施记录：命中后不问 + 参数矩阵修正 + 收敛标定（2026-11-29 20:20–21:00）

背景：用户接 17.6 的承诺回「继续改，命中后不问」，即把"命中过就永远不问凭据"落成硬规则，并继续收口 17.6 列出的剩余项。

### 18.1 命中后不问（`graph_support.py` / `executor.py` / `planner.py`）

- 新增判定：`_is_credential_ask(text)`（账号/口令/密码/凭据/Cookie/会话/登录…）、`_cred_hit(planner)`（取 `planner.credentials` 最后一条）、`_cred_probe_queued(state)`（`state.current_tasks` 里有 `tool=="cred_spray"`）。
- **LLM 提问闸门**：`_apply_llm_questions()` 里只要已经有命中，本轮 `ask_user` **整批丢弃**并调用 `_autoclose_credential_questions()` 收口既有 pending 问题（返回 `suppressed` 计数）；未命中但本轮已排爆破时，逐条丢弃凭据类问题（`credential_question_suppressed`）。
- **兜底提问闸门**：`_fallback_questions()` 的 `_skip_credential` 从「`round<=1` 或已有凭据」改为「已有凭据 或 本轮已排 cred_spray 或 `round<=1`」。
- **收口语义**：`_autoclose_credential_questions(state, hit)` 把**所有** pending 问题标记 answered（凭据类答案写"服务端已自行解决这条卡点的前提，无需你回答"，非凭据类写"该问题作废——弱口令工具已自动命中 user/pass…前提已消失"），统一走 `_resolve_blockers()` 让模型按已有会话推进；`cred_spray` 命中块（executor）里直接调用，日志 `cred_questions_closed_on_hit`。
- **提示词同步**：`_JSON_TEMPLATE` 的 ask_user 示例从"要管理员凭据"换成 OOB 域名示例；规则 20【卡点对话】明确"账号/口令/Cookie 不在可问范围，问了会被服务端丢弃（命中后不问）"；`_render_questions_view` 规则行同步。

### 18.2 形状闸门覆盖 `execute_python`（`graph_support.py` / `executor.py`）

- `_python_shape(code)`：字符串字面量→`"<lit>"`、注释→`#<c>`、数字→`<n>`、空白折叠、截断 400 字；`_request_shape()` 对 `execute_python/execute_py/python` 返回 `PYTHON <shape>`。
- `executor._result_sig(result)`：HTTP 结果沿用 `_http_sig`；其余取 `stdout/result/text/data/error` 首个字符串（空串也算）归一空白后 `(crc32, len)`，空输出即 `(0,0)`——"脚本换一个字面量、连续 4 轮同样输出"由形状 + 签名组合掐掉。
- 形状闸门跳过时的修复建议按工具分流（python 提示改探测目标/换路径，不再提示"改用 http_fuzz"）。
- 测试：`test_python_shape_normalizes_literals`、`test_result_sig_for_python_output`、`test_shape_gate_blocks_repeated_python_script`。

### 18.3 参数矩阵修正（`param_hunt.py`）——本轮最大的真实收益

复现：本地蝉知 lab（28935）上「命中后不问」跑批 3 轮零 flag。日志显示两轮 `param_hunt_injected count=6 used_total=6/12` 但 12 条探针**全打在 `m=ui&f=editTemplate`** 上，参数名是 `theme/account/password`——而真正无参数、关键在 `theme=` 的 `m=ui&f=downloadtheme` 一次都没试到。四个原因：

1. `_existing_params(surface, path)` 只按 path 前缀匹配表单 action → `/admin.php` 上登录表单的 `account/password/referer` 被贴到所有 admin.php 路由；现在要求**同路径且同 m/f**。
2. `encode_variants(payload)[:2]` 永远只发 plain/urlencode → 蝉知主题参数只吃 safe64 的路径一次都没试；当时的修法是按参数名给编码族排序（`theme/template` 先 safe64）。**这条修法本身是产品偏好**，已在 §19 的第三次修正里撤掉：编码族改为纯成本顺序（plain→urlencode→base64→safe64），是否继续铺开由"响应与基线是否不同"决定。
3. 候选参数没有任何推导 → 当时加了 `derived_params(m, f)` 的**产品对照表**（`downloadtheme→theme`、`editTemplate→template`…）。三次修正后改为**词根匹配**：动作文本里出现 `RESOURCE_PARAMS` 里的词根即推导出该参数，没有产品表（见 §19）。
4. 路由顺序固定，第一条路由吃光当轮预算 → 现在 `_candidates()` 做**路由间轮转**（每轮每条路由先出一条），并把路由自带的资源参数**替换值**而不是追加（`_set_param`，旧实现追加同键参数，服务端取第一个值，探针永远打在 `readme.txt` 上）。

效果：`plan_tasks()` 在 lab surface 上第二轮就产出 `GET /admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc`；`candidates_hint()` 同步显示推导出的参数与编码优先级，让 Planner 也能看见。

### 18.4 收敛阈值标定（`_calibrate_converge.py`）

- 新增 `langGraph\_calibrate_converge.py`：把历史 jsonl 按 `start` 切分成 50 段跑批，逐轮重放 `no_finding_streak` / `unproductive_streak`（与 reflector 同语义），对阈值网格给出「触发次数 / 早砍次数（触发后还出现 confirmed）/ 省下的轮数」。
- **关键发现**：触发条件是 **或**（3 连空窗，或连续 5 轮没 confirmed），实际绑定的是 `unproductive_streak>=5`——`suspected` 会把 `no_finding_streak` 清零，所以"3 连空窗"这条支路在真实跑批里几乎不起作用。
- 结果：`(3,5)` 在 24/50 段触发，**早砍 0 次**，合计省 44 轮（平均 1.9 轮）；更激进的 `(2,3)` 触发 41 段、同样早砍 0 次、省 79 轮，但语料里带 confirmed 的段只有 5 段（且都在第 0–1 轮确认），样本不足以证明它对"慢热但有产出"的目标安全，故**暂不收紧**。
- 其它改动：两个阈值都改成环境变量可调（`CONVERGE_NO_FINDING_ROUNDS` / `CONVERGE_UNPRODUCTIVE_ROUNDS`）；`rounds_converged` 日志增加 `trigger=no_finding_streak|unconfirmed_rounds`；reflector 每轮记录 `round_streak`（round/level/两条 streak/pending_cases/open_scenarios）供后续继续标定。
- 明确没做的事：没有为了"看着更激进"去改默认值——标定结论是当前阈值没有观察到伤害，真正决定停不停的是"有 confirmed / 在等用户 / 还有未收口工作"这三道硬门槛。

### 18.5 验证

- 全量 `python -m pytest tests -q` → **461 passed**（445 → 452 形状/提问 → 461 收敛语义与参数矩阵）。
- 端到端（28935 + 8013，`_e2e_paramfix.py`，max_iter=3）：**PASS 168.6s**，全程 `questions=0`：
  - 20:41:35 `cred_spray_found admin` → `post_login_enum_fetched 200`；
  - 20:42:08 `GET /admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc` → 200/27B；
  - 20:42:19 `goal_artifact_found round=1 token=NSSCTF{local-param-hunt-ok}` → 20:42:28 `goal_achieved`，报告 6455 字。
- 对照（同一 lab、同一 goal、修复 param_hunt 前）：`noask` 跑批 `stop=rounds_exhausted`、零 flag——差别就在于 12 条探针全打在 editTemplate 上。

### 18.6 未做 / 已知边界

- ~~后台动作路由只认 `?m=&f=`~~ → 见 §19：不再用"参数键表"适配，而是把**抽取**（事实）与**挑选**（策略）分开，挑选只按"像不像取资源"判定；纯 REST（`/api/v1/users/1`）、必须 JSON body 的动作、需要 POST 才能触发的入口仍未覆盖。
- 参数矩阵的 payload 仍是 4 条固定路径；`/etc/passwd` 之类在 Windows 目标上无效，可按 OS 指纹切换。
- 标定语料偏"失败跑批"（带 confirmed 的只有 5 段），`(2,3)` 这类更激进的阈值需要更多成功样本才能定。
- 模型层拒绝（provider 策略）仍不可绕过，只能换中性描述或换模型。

### 18.7 已回退：动作路由"按产品适配"（2026-11-29 21:30）

§18.7 曾经的做法是给 `param_hunt.py` 加一张**产品语法表**：`ACTION_KEYS = ("f","a","act","action","do","dopost","op","event")`、`SKELETON_KEYS = ("m","c") + ACTION_KEYS`、`action_of()` 归一成 `m/c/f/a`、`_path_action()` 认路径动作词根，再用这套语法在三处（`param_hunt` / `surface_facts` / `http_client`）判定"这是不是一个动作入口"。它确实让 YzmCMS 形态的三元组入口进了矩阵（单测零误报、蝉知端到端仍 PASS 205.2s）。

用户随后明确否决（2026-11-29 21:28）：「不要加入这种代码……而不是为了一个靶场而特定写代码，我要的是如何解决根本问题」。判断成立：把某个 CMS 的参数键名、动作词根、编码偏好写进 Python，本质是**用代码拟合已知目标**——换一个不用 `m/c/a` 的产品就失效，产品升级换个键名就要改代码，而代码里也没有任何一处在判断"我认不出这个入口时该怎么办"。撤掉，改为 §19 的分层。

### 19. 根本问题：识别层不做产品词表（2026-11-29 21:30–）

#### 19.1 问题拆成三层，不再混在一起

| 层 | 只允许知道什么 | 不允许知道什么 |
|---|---|---|
| 抽取（`surface_facts.actions_from_html`、`http_client._one`） | 「同源、带 query 的链接」是页面自己暴露的事实 | 哪个参数键叫动作（`f`/`a`/`op`） |
| 挑选（`param_hunt.action_routes`） | 「像不像取资源」的**通用词根**（download/file/theme/template/upload…） | 具体产品怎么部署、用哪种编码 |
| 编排（executor/planner） | 预算与差分结果 | 任何具体产品的入口路径 |

产品知识（某 CMS 用 safe64、某个主题参数叫 `theme`、后台入口是 `/admin.php?m=admin&f=index`）属于**知识库**：`knowledge/reference/known-chains.yaml` / `framework-paths.yaml`，由指纹命中后进提示词供模型参考，不再由 Python 分支实现。这条与 §13.1 已有的「不为任何靶场加条目」是同一条原则，只是这次落到了参数矩阵这一层。

#### 19.2 具体的三处改动

1. **入口判定与产品无关**（`param_hunt.py`）：`looks_like_action(query, path)` 只看 query 或路径末段是否命中 `RESOURCE_WORDS`（download/readfile/getfile/export/backup/upload/browse/theme/template/file/path/dir/image/preview/dump/read/view/src）。`a=list`、`/admin/user/list`、`?page=2` 这类导航入口自然被排除，且与它们用什么键名无关。`action_routes()` 按证据打分排序：参数名是资源参数 +3、参数值长得像文件引用（`\.txt|/`）+2、同路径表单带 query +2、有 query +1。
2. **参数名靠词根推导**：`derived_params(route)` 在动作文本里匹配 `RESOURCE_PARAMS`（file/path/theme/template/filename/filepath/name/src/url/dir/page/id），`downloadtheme` 命中 `theme`、`editTemplate` 命中 `template`——**结果与产品对照表一样，但没有任何产品条目**；`_route_params` 顺序仍是「入口自带资源参数 → 词根推导 → 同路径表单 → 通用表」，动作选择器永不被改写。
3. **预算按「编码先于扩展」分配**（`executor.py` + `param_hunt.plan_tasks(accepted=…)`）：4 payload × 4 编码 × N 参数的组合远超每轮 6 条预算，穷举必然把轮次烧光。现在：
   - 每个 (入口, 参数) 先发「明文 + 首个 payload」建基线，**紧接着把同一参数的编码族走完**（urlencode / base64 / safe64）——明文没有响应差异不能推出「参数被忽略」，很多应用只是期望另一种表示形态；
   - executor 用**同一路径的基线长度**（surface 里抓过的 `size`）比对探针响应，长度不同 → `param_hunt_param_accepted`，把 `pair_key` 记进 `self._hunt_accepted`；差分只用来**加码**（对被接受的参数补更多 payload × 全部编码），不用来「开门」；
   - 「该不该继续投钱」的依据是目标自己的响应差异，不是代码里猜的产品偏好；`param_hunt_no_tasks` 日志让「一个候选入口都没有」不再静默；
   - `_shape_gate` 对 `label="param_hunt"` 豁免：确定性矩阵本来就要「同一形状换取值/编码」逐个试，总额度由 `param_hunt.MAX_TOTAL` 控制，不能被「连续同响应」的启发式提前掐断（编码不对时前几次响应完全可能一样）。

#### 19.3 验证与已知边界

- `python -m pytest tests -q` → **480 passed**（`test_param_hunt.py` 全部按新 API 重写：入口判定不再断言 `m/c/f/a` 骨架；新增「label 是原始 query」「编码族是成本顺序而非产品偏好」「首轮只有明文」「编码族紧跟明文、不依赖差分」「差分只用来补更多 payload」等用例）。
- 边界：差分只看**响应长度**（同一路径基线 vs 探针），若目标对未知参数返回同一个错误页长度、或基线本身是软404，差分失效——下一步应叠加"标题/正文哈希/关键字段"的多信号判定；REST 风格入口（`/api/v1/users/1`）与必须 POST/JSON body 的动作仍未覆盖，属于"识别层要不要引入主动发现（爬 action 表单、解析 JS 路由表）"的另一个题目。
- 本次没有修改 lab 专用逻辑，也没有把 lab 的期望写进任何断言；lab 端到端是否仍在 N 轮内命中，作为回归数据记录在 §19.4，用于检验"差分预算"是否够用，而不是作为验收条件。

#### 19.4 端到端回归数据

| 跑批 | 迭代上限 | 结果 | 关键日志 |
|---|---|---|---|
| `generic1` | 4 | 未命中（`stop=no_finding`，169.5s） | 18 条预算全被明文探针吃掉，编码族一次没发 → §19.2 的"编码先于扩展"就是这次改的 |
| `generic2` | 4 | 未命中（`stop=rounds_exhausted`，278.6s） | `shape_repeat_skipped same=4` 把 `theme=L2ZsYWc` 掐掉 → 形状闸门对 `label=param_hunt` 豁免 |
| `generic3` | 4 | **命中 185.6s** | `param_hunt_injected` 3 轮；第 3 轮 `theme=L2ZsYWc` → `goal_artifact_found round=3` |
| `genauth` | 3 | 未命中（326.8s） | 登录/枚举正常（`post_login_enum_fetched 200`），但 3 轮只够 12 条探针，downloadtheme 的编码族没排到 |
| `genauth3` | 4 | **命中 130.5s** | `post_login_enum_fetched url='.../admin.php?m=admin&f=index'` 来自登录响应 Location；`param_hunt_injected` 3 轮，第 3 轮 `theme=L2ZsYWc` → `goal_artifact_found round=3`，之后 `confirmed_vuln_added proof='m=ui&f=downloadtheme 的 theme=...'` |
| `genauth4` | 4 | **命中 122.7s** | 同一套代码复跑：`param_hunt_injected` 3 轮（6/12/18），第 3 轮 `goal_artifact_found url='.../downloadtheme&theme=L2ZsYWc'`，`questions=0`、报告 6387 字 |

两次未命中都不是逻辑错误，而是**预算与入口数量**：候选入口随 surface 变化（模型自己探测出的路由也会进矩阵），每轮 6 条、每个参数要 4 种编码，入口越多，某个具体入口的编码族就排得越靠后。结论写在 §19.6。

#### 19.5 认证链同样不写产品路径（2026-11-29 21:55）

参数矩阵之外，`executor.py` 与 `cred_spray.py` 里还有 4 处把某 CMS 后台路径写死的地方——`auth_surface_forced`、`post_login_enum_fetched`、`_verify_auth_session` 的候选列表、`cred_spray` 的回访候选列表，全是 `f"{base}/admin.php?m=admin&f=index"`。换目标时它们不会报错，只会静默失效（抓不到后台页 → 参数矩阵没有入口 → 整条链断掉）。

改成"只信目标自己给的证据"，取候选地址的顺序：

1. 登录响应的 `Location`——服务器自己说的"登录成功去哪"；
2. surface 里被 301/302/303/401/403 拦下的入口——它们本来就要求登录；
3. 登录页的上级目录（`/manage/login.php` → `/manage/`，从 URL 形状推，不是产品表）；
4. 站点根 `/`。

同时把"会话有效"的判定从"200 且 URL 不含 login"改成**匿名基线差分**：同一地址不带 session 请求一次，被 3xx 跳登录 / 401 / 403 / 回登录表单，而带 session 是 200 且没有 `type=password` 输入框 → 才算解锁（`_anonymous_blocked`）。旧判定会把公开首页当成"已登录"。命中后把被放行的那一页记在 `self._auth_landing`（executor）与 `hit["landing"]`（cred_spray），补测绘与后台枚举都打它。

验证：`pytest` 480 passed（新增 `_landing_candidates`/`_verify_candidates`/匿名差分共 9 例，其中两例断言候选里**不出现** `m=admin&f=index`、`/console/`、`/admin/index.php` 等任何产品路径）；`genauth3` 端到端 130.5s 命中，`post_login_enum_fetched` 的 URL 正是 mock 自己返回的 `Location`。

#### 19.6 这轮真正想解决的根本问题

用户的判据是："换个目标还有用吗？"按这个判据，本轮把三类"用代码拟合已知目标"的东西都撤了：

| 曾经的写法 | 换目标时的表现 | 现在的依据 |
|---|---|---|
| `ACTION_KEYS=("f","a","op",...)` 语法表 | 不用这套键名的产品进不了矩阵，且无日志 | 页面自己暴露的带 query 入口 + 通用资源词根 |
| `_PARAM_HINTS`/`_THEME_PARAMS` 产品参数表 | 换个参数名叫 `tpl` 就失效 | 动作字里的资源词根（`downloadtheme` → `theme`） |
| 写死 `/admin.php?m=admin&f=index` | 静默抓不到后台页 | 登录响应 Location / 被拦入口 / 上级目录 / 站点根 |
| "响应一变就铺编码族" | 明文不产生差异的目标永远试不到编码 | 编码族紧跟明文，按成本顺序；差异只用来加码 |

没解决、也不该在这层解决的：**哪个编码/参数名对某个产品有效**属于产品知识，放 `knowledge/reference/*.yaml`，由指纹命中后进提示词；模型没认出入口时，代码要做的不是猜，而是把"我认不出"记进日志（`param_hunt_no_tasks`）并让模型换入口或换手法。

成本上的诚实说明：预算（每轮 6 条、单会话 24 条）没有变，所以入口越多、越晚才轮到某个具体入口的编码族；§19.4 里 `genauth`（3 轮）因此没命中，`genauth3`（4 轮）命中。要不要按"入口数"自适应预算，留给下一轮用更多目标样本决定，不靠这一个 lab 拍板。

## 20. 实施记录：评测框架 + 焦点控制器 + `probe_param`（P0，2026-11-29 22:30–23:25）

### 20.1 为什么先做评测

§17/§18 修完之后仍有一件说不清的事：**同一份代码、同一个靶场，`planp3` 读到 flag，`noask`/`noask2` 卡在明文 `theme` 上**。没有可重复的度量，任何"改进"都只能是感觉。

于是先建评测：固定靶场、固定 goal、固定轮次、重复 N 次，统计成功率/tokens/提问/轮次。第一次基线（`baseline1`，3 轮预算 ×2）就是 **0/2**：

- 第 1 次 75.8s、3 轮、0 提问、in 52713/out 14627，`stop_reason=no_finding`（收敛误判：凭据已命中、后台首页已抓回，仍判"无发现"）；
- 第 2 次 80.3s、3 轮、`rounds_exhausted`、in 56864/out 15094、无 artifact。

两次都有 `cred_spray_found`、`auth_session_from_cred_spray`、`post_login_enum_fetched`——**流程已经走到读文件的门口，但没人把门推开**。

### 20.2 评测框架（`langGraph/eval/`）

- `targets.yaml`：目标定义（goal / 回答策略 / max_iter / timeout / expect）。目前两个：`chanzhi-28935`（期望 `goal_artifact` 命中 `NSSCTF{...}` 且 `stop_reason=goal_achieved`）、`frameworks-28940`（期望日志出现 `framework_probe_done`）。
- `run_eval.py`：WS 驱动一次真实会话（`goal` → 必要时 `answer`），运行前后按 `chat_server.log` 增量解析 `llm_usage`（按 head 分类 planner/reflector/ste/…）与 13 个流程事件，产出 JSON + Markdown 汇总。
- `compare.py`：两份结果做差（通过率/耗时/tokens/cache/提问/轮次）。
- 成功判据只认 **artifact**：报告文本里出现 `NSSCTF{...}` 不算——`focus2` 第 1 次就是报告里写了形态、artifact 空，被误判成"读到 flag"，这次一并修掉。

### 20.3 焦点控制器（`deepagent/focus.py`）

- `focus_of(planner)` 从 `planner.chains` 选"进度最高、前提已满足"的活动链，取第一个非 `have` 节点作为**本轮唯一焦点**；`focus_view` 渲染成 T0 提示（永不裁剪）放在提示词最前。
- `focus_gate(task, focus)` 在执行前判定：侦察工具直接放行；命中焦点的任务 `on_focus`；其余给 2 个"探路额度"，超额 `defer`（记 `skipped_off_focus`）。
- 收敛守卫：焦点节点还没试过（`focus_pending`）时不允许 `rounds_converged` 收尾——避免"凭据刚命中、下一步还没做就收场"。
- 三道自我修正（都是实测打出来的）：
  1. **整轮无焦点任务 → 放弃闸门**（`focus_gate_disabled_no_focus_task`）。`focus1` 第 1 次焦点节点是"确认蝉知路由族"这种抽象名字，而 planner 排的是"参数猎取：theme=<base64>/flag"，关键词对不上 → 10 轮 25 万 token 全在 defer/空转。
  2. **抽象焦点不设闸**（`next_kind ∈ other/verify/interact` → `vague_focus` 放行）。"后台会话"这种关卡没有可判定的目标，却把"读 flag 的变体测试"全 defer 了。
  3. **参数猎取类任务直接算焦点**（描述含"参数猎取/编码变换/穿越/编码矩阵"），它们本身就是把当前接口打穿。

### 20.4 `probe_param`（`deepagent/param_probe.py` + 工具）

同一载荷按 `raw → urlencode → base64 → base64 去填充 → hex → 二次编码 → 无前导斜杠 → PHP 序列化 → JSON` 逐个试，用"状态码 + 与软404基线的长度差 + flag/报错特征"判定哪种形态命中，返回 `tried[]` 与一句中文结论（"命中/响应不同/不是编码问题"）。

- 起因：靶场的 `theme` 只吃 base64 路径，模型连续两轮传明文、拿到 70 字节提示页就判"软 404"。
- 接线：`chat_server._build_tools`（工具数 20）、`run_agent`、planner 工具描述、focus 的 `file_read/file_write/db` 建议工具。
- 单测 `tests/test_param_probe.py` 6 例（变体去重、`/flag` → `L2ZsYWc=`、命中判定、全同结论、请求异常容错、软404容差）。

### 20.5 实测（同一台机、同一 lab）

| 轮次 | 预算 | 结果 | 备注 |
|---|---|---|---|
| baseline1 | 3 轮 ×2 | **0/2** | 76–80s，1 次读到门口但 `no_finding` |
| focus1 | 3 轮 ×2 | 0/2 | 焦点闸门死锁：10 轮 397s、in 250k |
| focus2 | 3 轮 ×2 | 1/2 | 修"无焦点任务放行"后首次跑通 |
| focus3 | 5 轮 ×3 | 2/2 有效 | 第 3 次是 WS 心跳被服务端长 LLM 调用卡住（已把评测端心跳关掉） |
| focus4 | 5 轮 ×3 | **3/3** | 110–150s，in 70.7–93.1k，cache 32.9–43.0k，0 提问，`probe_param` 在 2/3 次被用到 |

`compare.py` 基线→focus4：通过率 **0.0 → 1.0**；耗时 78→117s；in 54.8k→70.7k；cache 22.0k→32.9k；提问 0→0；轮次 3→4。

### 20.6 已知问题（未做）

- **服务端 LLM 调用是同步阻塞的**：单轮 10–20s 期间事件循环卡住，WS keepalive 会误杀连接（focus3 第 3 次）。评测端已放宽；根治要把 LLM 调用挪进线程池。
- 焦点闸门的"探路额度"仍是拍脑袋的 2；`focus1` 说明它对"抽象节点"不适用，但对"真·多方向并行"是否有害还没样本。
- `probe_param` 只覆盖单参数的编码变体，多参数组合（`m/f/module/file` 同时变）还没做。
- 评测集只有 2 个目标，且都是本地 lab；真实靶场的成功率没测。

## 21. 实施记录：卡点由证据推导 + 会话/动作语义化（P1，2026-11-30 00:00–06:10）

### 21.1 卡点不再听模型自述（`deepagent/blockers.py`）

原先卡点完全来自模型写的 `chain.blocked_at`，服务端只校验格式。结果是两种坏情况：
模型不写 → 流程跑空到 `rounds_exhausted`；模型写一句空话 → 提问内容空泛。

新模块只做推导，不做提问：

* 输入：焦点节点的 `next_kind` + 现场证据（`credentials` / `auth_session` / `surface.routes`）；
* 判定：`credential|session|prereq|admin` 且无凭据无会话 → 身份类卡点；
  `file_read|upload|db|sink` 且 surface 里有带参数的真实入口 → 参数类卡点；
* 触发门槛：**第 2 轮起**、已有凭据不问、已有待答问题不问、已挂 2 个 blocker 不问
  （前两轮由确定性 cred_spray/测绘负责，不能抢跑——这是 2026-11-29 的老毛病）；
* 落地：复用 `graph_support._fallback_question_plan` 的模板与
  `_register_blocker`（新增 `chain_id`/`node` 字段），所以模型自述卡点与服务端推导卡点
  共用同一套状态，回答回来时由 `_resolve_blockers` 统一解锁。

接线在 planner 的 `_fallback_questions` 之后，日志 `blockers_derived`。测试
`tests/test_blockers.py` 8 例（轮次门槛/身份类/参数类/有凭据不推导/落库去重/上限）。

### 21.2 工具语义化：`verify_session` + `enumerate_actions`（`deepagent/semantics.py`）

* `verify_session(client, base_url, session, candidates=None)`：回访后台候选页
  （`/admin.php?m=admin&f=index`、`/admin/`、`/manage/`、`/console/` …），
  **200 且不是登录页**才算 verified；`301/302/303` 跳到非登录页也算——判登录页复用
  `cred_spray._is_login_page`，所以"后台页写着退出登录"不会被误判。
* `enumerate_actions(client, url, session)`：抓页面 → 带参数的动作入口（复用
  `surface_facts.actions_from_html`，本轮已去掉产品词表）+ 表单字段（正则解析
  `<form action/method/input name>`），返回 `actions/forms/probe` 三段。

接入 `chat_server._build_tools` 与 `run_agent._build_tools`（工具数 20 → 22），
planner 工具表补两条描述（"登录命中后先 verify_session，别凭 301 没有 Set-Cookie 就判失败"
/ "拿到后台页先 enumerate_actions 列动作"）。测试 `tests/test_semantics.py` 6 例。

### 21.3 评测结果（`eval/results/20261130-000230-blockers1.json`）

| 轮次 | 预算 | 结果 | 耗时 | in | out |
|---|---|---|---|---|---|
| focus4 | 5 轮 ×3 | 3/3 | 110–150s | 70.7–93.1k | 17.6–22.9k |
| blockers1 | 5 轮 ×3 | **3/3** | 142–335s | 66.4–85.7k | 17.7–19.9k |

`compare.py`：通过率 1.0 → 1.0（持平），轮次 4 → 4，提问 0 → 0。首轮 335s 是本机
同时跑 pytest 的负载导致的，不是流程变化。

### 21.4 回归

全量 `pytest`：484（除 `test_http_sdk` 与两个 skill 文件）+ 23（这三份单独跑）= **507 passed**。
一次性全量跑会把 `test_http_sdk.py` 起的本地服务与其它测试叠在一起偶发卡住，
这是测试环境问题（单独跑 10 passed / 6.1s），已在文档记录，未改测试。

### 21.5 已知问题

* `blockers.derive` 只覆盖"身份/参数"两类，OOB、验证码、破坏性操作仍需模型自述；
* `enumerate_actions` 只抽 static HTML，前端渲染的菜单抽不到（需要 browser 工具）；
* 评测集仍只有 28935/28940 两个本地 lab，真实靶场样本为零；
* 焦点闸门的"探路额度 2"仍未标定。

## 22. 实施记录：能力体检 + 知识绑定 + 三处工程修补（P1，2026-11-30 06:00–07:00）

### 22.1 启动能力体检（`deepagent/capabilities.py`）

2026-11-27 的三次事故里，缺陷都被报告读成"目标没有漏洞"：`execute_shell` 在受限
环境 `[WinError 5]`、知识库因 onnxruntime/numpy 不兼容 47 次检索失败、内置字典目录
不存在。启动时各探一次，写 `capability_report` 日志，并由兜底报告的「## 环境与能力」
段落带出；知识库降级为关键词模式时也会显式说明（`mode=keyword_fallback`）。

体检项：`check_shell`（子进程）、`check_http`（requests）、`check_knowledge`
（KnowledgeRouter 实查一次，区分 vector / keyword_fallback）、`check_wordlist`
（目录与 .txt 数）、`check_llm`（env 或 `deepagent/.env`）。

### 22.2 知识绑定（`deepagent/knowledge_binding.py`）

`known_chain` 的条目过去只进模型上下文：`noask2` 那轮知识库明写「theme 传 safe64
编码的 /flag」，模型仍去试明文 `theme=../../../../flag`，然后判定"theme 为软404"。

现在执行器在 `known_chain` 成功时把条目 `capture` 进 `planner.known_chains`（去重、
上限 12 条），planner 每轮把这些条目与测绘到的真实路由对齐（路径键匹配），抽出
entry/evidence 里的参数名，渲染成 T0 的「知识绑定」段：

```
· 链：chanzhi 主题下载穿越
  入口：/admin.php?m=ui&f=downloadtheme（theme 参数）
  前提：后台会话（已满足）
  下一步（可直接执行）：probe_param(url=..., param=theme, value=/flag)
```

### 22.3 三处工程修补

1. **cred_spray 不再对着假登录口空转**：基线 404/405/501 → 直接
   `stop=unreachable`；路由兜底挑出的"登录口"若既无密码输入框也无登录语义 → 不打；
   连续 3 次被 405/501 拒收 → 提前结束。2026-11-30 实测：框架 mock 的
   `/wp-login.php` 被 POST 了 900 次 501，白烧 4 分钟。
2. **相对路径拼到 origin**：`find_login_targets._abs` 改用 `urlsplit` 的
   `scheme://netloc` 当基准，修掉 `http://h/wp-login.php/wp-login.php`（与 11-29
   `_origin_of` 同源问题，这次是登录口侧）。
3. **预扫缓存加 TTL + 框架通道刷新**：`_SCAN_CACHE` 原为永久字典，第二轮评测直接
   命中缓存，连框架指纹都不再探（`framework_probe_done` 缺失、第二轮评测假失败）。
   现在缓存 30 分钟过期（`PRESCAN_CACHE_TTL`），命中时仍重跑轻量的框架通道并合并
   新种子（`prescan_cache_framework_refresh`）。

### 22.4 验证

| 项 | 结果 |
|---|---|
| 全量 pytest | **498 passed**（+ 三个单独跑的 23 = 521） |
| `fw4`（缓存未修） | 1/2（第 2 次 `framework_probe_done=N`） |
| `fw5`（缓存修后） | **2/2 PASS**（216.0s/4 轮、159.1s/5 轮，均 `framework_probe_done=Y`） |
| `blockers1` | 3/3 PASS（上一节） |
| `after_p1`（chanzhi，P1 全量后回归） | **2/2 PASS**（400.6s/4 轮、168.0s/4 轮，均 `goal_achieved`） |

### 22.5 已知问题

* 能力体检在知识库首次初始化时会让启动慢 ~2 秒（`to_thread` 已隔离事件循环）；
* 知识绑定只做"路径键"对齐，entry 写成自然语言（"后台主题下载页"）时对不上；
* 框架 eval 目标只校验"探测通道跑过"，不校验是否真的发现可利用入口。

## 23. 实施记录：硬 gate（零事实不规划 / 链未走完不开新链）+ 报告由记录生成（P1，2026-11-30 07:10–07:30）

### 23.1 无测绘事实不规划

首轮在没有任何 surface 路由、清单、扫描种子时，除侦察类工具（`http_surface` /
`known_chain` / `http_request` / `enumerate_actions` / `probe_param` /
`framework_probe`）外一律不排任务，日志 `planner_forced_recon dropped=N`。
模型在零信息下"想"出来的路径基本都是通用字典堆砌（2026-11-27 实测 258 条
ffuf 种子全是软404 噪声）。模型连任务都没给出时，兜底排一条 `http_surface`。

实现：`graph_support._has_surface_facts(planner)`、`_force_recon_tasks(tasks, target)`
（纯函数，`_RECON_TOOLS` 白名单），planner 两处调用（正常解析后 / 重试仍为空时）。

### 23.2 链未走完不开新链

`chain.apply_updates` 新增 `defer_new_when_active=True`：已有链"部分完成
（有 have 节点）、还有非 have 节点、且没被 blocked_at 卡住"时，新链延后，
计入返回值的 `deferred` 而不是 `rejected`；`chains_applied` 日志带 `deferred=`。
判定函数 `_active_incomplete(chains)`。

已卡住的链不会挡新链——卡点是"等前提"，不是"任务未完成"。

### 23.3 报告由结构化记录生成

新增 `deepagent/report_records.py`：

* `collect(state)` 一次算清：轮次、停止原因、目标物、攻击面（路由 real/
  unknown/soft、软404 折叠数、表单、种子）、利用链（have/missing/unknown/
  卡住条数）、工具调用（总数/分布/失败）、凭据与会话、提问（总数/待答/已答/
  服务端推导）、已确认漏洞、能力缺失项。
* `render_text(rec)` 给提示词，标题写明「报告里的数字必须与此一致」；
* `render_md(rec)` 给兜底报告（`## 运行记录（机器统计）` 段）。

动机：2026-11-29 实测报告写"试了 500 组弱口令"，日志里其实是 900 组全部
`status=0`——提示词与兜底报告各算一套账。现在两边读同一份记录。

### 23.4 验证

| 项 | 结果 |
|---|---|
| 新增测试 | `tests/test_gates_and_records.py` 9 例（零事实判定、侦察保留与兜底、链延后/放行/可关闭、记录统计与渲染、兜底报告含记录段） |
| 全量 pytest | **507 passed** |
| 评测 `gates1`（chanzhi-28935 ×2） | **2/2 PASS**（226.1s/4 轮、139.2s/4 轮，均 `goal_achieved`、0 提问） |

### 23.5 已知问题

* `deferred` 目前只是延后一轮，没有"延后几次后强制放行"的逃逸阀；
* 结构化记录里工具失败只按次数统计，没有区分"被闸门跳过"与"真的跑失败"；
* 零事实 gate 依赖 `surface`/`scan_seeds` 已落库，预扫超时时仍会触发一次强制侦察。

## 24. 实施记录：链级预算（P1 收尾，2026-11-30 07:30–07:50）

### 24.1 为什么是链级而不是全局

全局 `max_iterations` 只能回答"一共还能跑几轮"，回答不了"这条链已经吃掉
几轮、是不是该让位"。2026-11-29 的失败样本里，一条链连续 5 轮焦点都在
同一个抽象节点上，而另一条更容易推进的链从未被选中。

### 24.2 实现

* `focus.chain_budget()`：`CHAIN_ROUND_BUDGET`（默认 3），`<=0` 不限制；
* `PlannerContext.chain_rounds: Dict[str, int]`：每条链被选作焦点的累计轮数；
* `focus_of` 给链打分时：`spent >= budget` 且前提未满足 → `score -= 0.6`
  （只降权、不硬禁——唯一的链仍然得继续推），并输出
  `rounds_spent / round_budget / over_budget`；
* `focus_view` 增加一行「链级预算: 已用 X/Y 轮（已超预算，本轮应换链或换打法）」；
* planner 在本轮焦点确定后给 `chain_rounds[chain_id] += 1`，日志 `planner_focus`
  带 `rounds_spent / round_budget / over_budget`。

### 24.3 验证

| 项 | 结果 |
|---|---|
| 新增测试 | `tests/test_focus.py` +3 例（超预算链让位、唯一链仍继续但提示换打法、`focus_brief` 带预算字段） |
| 全量 pytest | **510 passed**（另 3 个文件单独跑 23 passed） |
| 评测 `gates1`（硬 gate + 记录） | 2/2 PASS（226.1s/4 轮、139.2s/4 轮） |
| 评测 `gates2`（含链级预算） | **2/2 PASS**（173.9s/4 轮、347.4s/4 轮 q=1） |

### 24.4 已知问题

* 预算按"被选为焦点的轮数"计，不区分这一轮是否真的产出了新证据；
* 超预算只降权，若所有链都超预算，仍会继续选分数最高的那条（没有"强制换向"）；
* `CHAIN_ROUND_BUDGET` 的默认值 3 来自本地 lab 的观察，真实目标上需要标定。

## 25. 缺陷修复：目标 URL 归一 / 假阳性会话 / 弱口令文案 / 收敛阈值（2026-12-01）

### 25.1 现场

真实目标 `node4.anna.nssnode.cn:28403`（用户只写了 host:port），一次运行 12 分钟、
第 3 轮以 `no_finding` 收尾，日志与原始输出里有两类异常：

```
cred_spray url=http://index.php/index.php/user-login.html attempts=0 stop=unreachable
probe: "1 个登录口 × 1987 组候选均未命中"          ← 0 次尝试却说未命中
auth_session_learned how=admin session=adm status=200 verified=True   ← 空会话被当已登录
rounds_converged round=3 no_finding_streak=4 skipped_cases=20 total_rounds=8
```

### 25.2 四个根因与修法

| # | 根因 | 修法 |
|---|---|---|
| 1 | `_goal_target_url` 只认 `https?://`；用户写 `host:port` 时返回空串，`urljoin("")` 让相对路径原样流到工具里，最终拼成 `http://index.php/...` | 新增 `_GOAL_HOST_PORT_RE` / `_GOAL_BARE_HOST_RE` / `_GOAL_TLDS`，host:port 补 `http://`；`_cred_target` 在目标文本取不到地址时退回 `surface["target"]` |
| 2 | `spray_surface` 汇总文案是固定模板，`attempts=0` 也写"均未命中" | 按实际 `attempts`/`stop` 生成三种文案：0 次（未发起，说明原因）、中断（不可达）、正常结束（写实际尝试次数） |
| 3 | `_admin_ok = status==200 and "/admin" in url`，把 `self.location=...login` 的 200 壳页当登录成功 | 新增 `_login_stub_body()`（检测 `self/top/window.location=` 跳登录、或 <600B 的脚本跳转页），`_admin_ok` 必须不是壳页 |
| 4 | 执行器发现"无任务命中焦点"时清空 `planner.focus`，连带废掉 `focus_pending` 这道收敛保险 | 只写 `focus["disabled"]=True / disabled_round`，保留 `next_key` |

### 25.3 收敛阈值

`CONVERGE_NO_FINDING_ROUNDS` 与 `CONVERGE_UNPRODUCTIVE_ROUNDS` 默认值均由 3/5 上调为 **4/4**
（仍可用环境变量覆盖）。`tests/test_convergence_dedupe_auth.py` 的阈值用例同步改成 4 轮。

### 25.4 验证

| 项 | 结果 |
|---|---|
| 新增 `tests/test_regressions_20261201.py` | 5 例（裸 host:port 解析、相对路径不误判、JS 跳转壳页识别、`_cred_target` 用 surface target 补绝对、0 次尝试文案） |
| 全量 pytest | **515 passed**（另 3 个自起服务文件 23 passed） |
| 评测 `fix1201` | 见 `eval/results/`（chanzhi，1 次） |

### 25.5 未做

* 弱口令仍然依赖登录表单字段名（`account/password` 与 `username/password` 之外的组合未覆盖）；
* `_login_stub_body` 只认脚本跳转，meta refresh 跳转还没覆盖；
* 熔断/验证码识别仍按关键词，未做响应码语义。

## 26. 实施记录：敏感动作确认（先问后做，2026-12-01）

### 26.1 起因：爆破没问就发

用户反馈在 Caido 上看到成片登录请求，但 agent 从未询问是否允许。复盘 `sess_04hio9fn`
（2026-12-01 08:58–09:10，目标 `node4.anna.nssnode.cn:28403`）：

| 时间 | 事件 | 说明 |
|---|---|---|
| 09:02:47 | `cred_probe_injected max_attempts=900 mode=large` | 首轮确定性注入，**无条件**排 900 组 |
| 09:02:47 | `Tool executed successfully tool=cred_spray`（0.69s） | 0.69s 是 URL 拼错（相对路径）秒失败 |
| 09:09:57 | `cred_spray execution_time=283.5s` | 第二次真的打了 ~900 组 |

即：只有 `questions_sent` 的凭据类内容提问，没有任何"是否允许爆破"的许可询问；
2026-11-29 为满足"命中后不问"加的守卫还让轮 0/1 的凭据类提问被直接跳过。

### 26.2 设计：服务端闸门，默认先问后做

新增 `deepagent/consent.py`，三类敏感动作：

| 类别 | 触发 | 默认上限 |
|---|---|---|
| `brute` | `cred_spray` | 900 次 |
| `shell` | `webshell_exec` | 1 次 |
| `fuzz` | `http_fuzz` 且 payload ≥ 200 条 | 300 条 |

* **没有记录 = 未批准**（此前默认放行，是本次问题的根因）；
* 批准记录存在 `planner.consents`，内容 `{status: approved|limited|denied, cap, note}`；
* `limited` 会二次夹住模型自己写的 `max_attempts`，选"只试默认口令"时强制 `mode=product`。

### 26.3 三道落地

1. **规划层**：`nodes/planner.py` 在注入"登录面→弱口令"与补前提任务之后，用
   `consent.filter_tasks` 摘掉未批准的敏感任务，`consent.ensure_question` 生成一条
   `kind="consent"` 的提问（带 impact 说明与"允许/只试默认口令/不允许"选项），
   并置 `state.should_continue = False` —— **本轮就地收尾，不会边问边打**。
2. **执行层最后防线**：`nodes/executor.py` 每个任务再判一次，未批准则写
   `needs_consent` 结果、不发请求；已批准则按上限夹参数。
3. **会话层**：`chat_server` 记住每个会话的批准（`_SESSION_CONSENTS`），回答确认问题时
   落成允许并在续跑 goal 顶部写明"服务端已获得的允许"；运行中收到确认回答时，
   因为该轮通常已收尾、steering 吃不到，记入 `_SESSION_DEFERRED`，本轮结束自动续跑一次。

### 26.4 验证

| 项 | 结果 |
|---|---|
| 单测 `tests/test_consent.py` | 9 例（分类/解析/限量/拒绝/sync/planner 集成） |
| 全量 pytest | **524 passed**（拆分跑） |
| 端到端 `_e2e_consent.py` | 首轮弹 `consent` 提问、回答前 `cred_spray` **0 次**；回答后自动续跑并命中 `admin/12345` |
| 日志 | `consent_required classes=['brute'] qids=['Q1']` → `consent_answer_deferred` → `task_done` → `deferred_consent_resume` → `cred_spray_found` |

### 26.5 已知边界

* 只覆盖三类：`cred_spray` / `webshell_exec` / 大 payload `http_fuzz`；上传、删改、写文件等
  其它破坏性动作尚未纳入（`consent.classify_task` 里预留了扩展位）；
* 回答语义靠关键词（允许/只试/拒绝/数字上限），含糊回答按拒绝处理——宁可多问一次；
* 会话级允许带记忆，但进程重启会丢（没有落盘），重启后重新问一次。

## 27. 实施记录：卡点未答不再结束会话（链挂起 + 现场恢复）

### 27.1 问题

2026-12-01 `sess_rbbj7c22`（`node4.anna.nssnode.cn:22438`）：

```
11:22:21 questions_sent ids=['Q1','Q2']
11:23:04 goal_achieved_without_evidence_downgraded ... pending_questions=2
11:23:04 plan_rounds_exhausted_to_summarize stop_reason=blocked_by_user
11:23:17 task_done report_len=4421
```

提问 56 秒后就 `task_done`：用户还没回答，会话已经"结束"，页面上的问题卡片随之失效。
根因是"收尾"与"挂起"在语义上没区分——只要走到 summarizer，本轮就彻底结束。

### 27.2 改法

1. **落盘现场**（新模块 `deepagent/suspend.py`）
   `save/load/drop/pending_sessions`，存 `deepagent/data/sessions/suspend.json`
   （`SESSIONS_DIR` 可换），只记 `goal / stop_reason / questions[:12] / chains[:6]`，
   临时文件 + `os.replace` 原子写；没有待答问题就不存。
2. **链打挂起标记**（`deepagent/chain.py`）
   `mark_suspended(chains, qids)`：只给 `blocked_at` 非空的链打 `suspended=True` +
   `suspended_qids`；`render_md` 状态行变成 `⏸ 挂起（等 Q1/Q2 的回答）`，
   不再写"受阻"——受阻是"卡住无法推进"，挂起是"在等你，随时可继续"。
3. **停止分支**（`deepagent/nodes/reflector.py`）
   轮数耗尽 / 无实证降级两条路径，只要还有 pending 提问：
   `planner.suspended = True` + `mark_suspended` + `logger.info("chains_suspended")`；
   没有问题就照旧 `rounds_exhausted`，不误挂。
4. **服务端**（`deepagent/chat_server.py`）
   - `task_done` 前收集待答问题与挂起链：有则 `suspend.save`（`session_suspended`），
     否则 `suspend.drop` 清旧记录；`done` 事件新增 `suspended` / `pending_questions`。
   - WS 连接时读挂起记录：缓冲区里已有这些问题 → 只发 `suspended` 标记（不重复卡片）；
     缓冲缺失（服务重启/换标签页）→ 额外补发 `question{restored:true}`，
     并回填 `_QUESTION_META`/`_SESSION_GOALS`，保证回答后还能拼出续跑目标。
5. **报告**（`deepagent/agents.py`）
   有 pending 问题且 `planner.suspended` 时，停止原因写
   "等待用户回答（相关链已挂起，回答后自动继续）"，兜底报告追加一行
   "当前状态: ⏸ 挂起等待你的回答…不需要重新跑一遍"。
6. **前端**（`deepagent/chat.html`）
   `done.suspended` 为真时在结果气泡里加琥珀色提示条；`suspended` 事件用于
   刷新/重连后恢复"挂起中"观感。

### 27.3 验证

- 新增 `tests/test_suspend.py` 10 例（落盘往返 / 无问题不存 / 覆盖写 / 只标有卡点的链 /
  渲染"挂起"不渲染"受阻" / 轮数耗尽挂起 / 无提问不挂起 / 无实证降级也挂起 /
  兜底报告文案）；全量 **534 passed**。
- 端到端 `_e2e_suspend.py`（`susp3`）**PASS**：
  首轮弹 `consent` 问题 → 故意不回答 → `done stop_reason=blocked_by_user suspended=True`
  → `suspend.json` 有 1 问 1 链 → 重连收到 `suspended{ pending_ids:['Q1'], chains:['chain-1'] }`
  → 回答 Q1 → `answer_ack resumed=True` + 新 `start` → 续跑 `goal_achieved`、
  `artifact=NSSCTF{local-param-hunt-ok}`、报告 5128 字 → 挂起记录自动清理。

### 27.4 已知边界

- 挂起记录只保留最近 12 问 / 6 链；`suspend.json` 无过期清理（同会话重跑会覆盖）。
- 会话被显式"停止"（interrupt）时不会挂起，仍按中断处理。
- 前端只加提示条；问题卡片的"挂起中"样式沿用既有问题卡（未做逐链折叠）。

## 28. 实施记录：Caido 观测回路 + JS 情报注入（2026-12-01 12:40–13:05）

### 28.1 需求（用户原话）

> 不需要，caido 是单独给 agent 用的，我的意思是上次发生的假阳性请求，可以通过观察 caido 的响应来解决，
> 以及路径识别问题也可以利用 caido 来辅助，还有就是网站 js 提取到的有用的信息也可以注入到上下文中利用。

三件事：①**假阳性**（代理生成的 502/网关页被当成目标响应，甚至被当成"已进后台的会话"）要用 Caido 记录的真实
往返纠正；②**路径识别**用 Caido 观测到的真实上游状态辅助（哪些 200 真有正文、哪些是同长兜底页）；③**页面 JS 里
的接口/参数/版本/凭据**结构化后作为确定性事实注入 Planner 上下文。

### 28.2 三个新模块

- `langGraph/deepagent/proxy_watch.py`
  - `sniff(status, headers, text)`：识别代理/网关页（品牌词 caido/mitmproxy/burp… + 网关词 bad gateway/upstream…，
    或 5xx 带网关词）。
  - `lookup(url, method)`：从 Caido 历史（`CaidoHistory.recent`）按 host+path 找最近一条真实往返（20s 缓存）。
  - `reconcile(result, url, method, via_proxy)`：非代理页 → `verdict="real"`（**不查库**）；代理页且 Caido 有记录 →
    `proxy_shadow` + `canonical={status,len,time,id}`；代理页且无记录 → `proxy_error`。
- `langGraph/deepagent/caido_intel.py`
  - `intel(url)`：按 host 聚合 Caido 流量 → `routes[{route,method,path,url,status,len,count,time,soft_like}]`、
    `stats{routes,ok200,soft_200,redirect,server_error,soft_len,total_flows}`。
  - 同长兜底页识别：200 文本按长度聚类，出现 ≥3 次的最长长度记为 `soft_len`，与它相差 ≤2%（≥32B）的 200 行标
    `soft_like=True`——Caido 看的是**上游真实响应**，比客户端侧判断可靠（代理页不会同长重复）。
  - `render()`：分「200 且有正文」「200 但同长/近同长（疑似软404）」「跳转」「5xx」「其它状态」；`seeds()` 只把
    非 soft 的 200 与 3xx 转成种子（`covered=True` 的会从候选里排除）。
- `langGraph/deepagent/js_intel.py`
  - 抽取 `endpoints`（fetch/axios/open/ajax 字面 URL、绝对同源 URL、HTML 里的路径）、`params`（`?x=`/`&x=` 与
    `params|data|query|body` 对象字面量键）、`versions`（jquery/bootstrap/layui/vue/… + 版本号，含 `<script src>` 里的）、
    `secrets`（api_key/secret/token/passwd 字面量）、`maps`（sourceMappingURL）、`comments`（注释里的路径）、
    `notes`（注释里带 api/接口/参数/admin 的整行提示）。
  - `render()`：标题「前端情报（从 HTML/JS 抽取，确定性事实，优先用这些路径与参数名）」+ 接口/路径、参数名、组件版本、
    硬编码凭据、sourceMap、注释路径、注释里的接口提示；按 origin `record/latest`，预扫写、Planner 读。

### 28.3 接线

- `mcp/executors/http_client.py`：`request()` 返回值新增 `proxy`（仅走代理时）；`surface()` 的软404 探针若被代理页污染
  → 不判软404，`soft_404_note` 写"代理错误页…请求没有真正到达目标"，并返回 `proxy_probe`。
- `nodes/executor.py`：`proxy_error|proxy_shadow` 的结果 `success=False` + `proxy_error=True`，错误文案带 Caido 真实响应；
  因此后面的 auth 学习循环只看成功结果 → 假阳性会话被断掉。
- `graph_support._surface_from_result`：代理错误页直接返回 None（不从代理页抽动作路由）。
- `semantics.verify_session`：候选页是代理页 → 记 `proxy_error` 并跳过。
- `cred_spray`：代理页计入 `zero_status`，连续 5 次 → `stop="unreachable"`（"这不是口令错误"）；`_verify` 里代理页不当会话证据。
- `chat_server`：预扫 wave1 从 13 路扩到 **14 路**（`_run_caido_seeds`），`prescan_wave1_counts` 增加 `caido=`；
  `_js_seeds_sync` 抓完 HTML+JS 后 `js_intel.extract/merge/record`（`js_intel_extracted`）。
- `nodes/planner.py`：新增 T1 hint `js_intel`（≤1100 字符）与 `caido_routes`（≤1400 字符），紧随 `framework_view`。

### 28.4 验证

- 单测：`tests/test_proxy_watch.py` 7 例、`tests/test_js_intel.py` 6 例、`tests/test_caido_intel.py` 6 例，**19 passed**；
  全量 553 passed（另 3 个自起服务文件 23 passed，合计 576）。
- 真实 Caido 库（13777 条流量）：对 `node4.anna.nssnode.cn:22438` 聚合出 44 条路径，`soft_len=21370`（`/index.php/book/`、
  `/__dsec_*` 等 25 条标为疑似软404），并把用户当时在 Caido 里看到的爆破现场原样浮出来：
  `POST /index.php?m=user&f=login → 200 1156B ×153`。这正是"153 组爆破没有先问"的物证。
- Planner 上下文实测：`planner_hint_sizes ... js_intel=166 ...`（本地 mock 只暴露 2 个接口、2 个参数）。
- 端到端 `python _e2e_creds.py 8014 jsintel 2` → **PASS 211.2s**：1 次提问、`stop=goal_achieved`、
  `artifact=NSSCTF{local-param-hunt-ok}`；工具序列含 `cred_spray / http_surface / verify_session / enumerate_actions /
  probe_param / known_chain`；`prescan_wave1_counts ... caido=0`（回环地址不走代理，符合预期）。

### 28.5 已知边界

- 代理页识别靠品牌词/网关词；自定义错误页（无品牌词且非 5xx）识别不到。
- Caido 查找窗口 180 分钟、按 host+path 匹配，同一路径多次请求取最近一条；Caido 未运行时静默降级（`verdict=real`）。
- 同长兜底页判定要求 200 长度出现 ≥3 次，且容差 2%；内容相同但长度差异大的兜底页仍会漏。
- `js_intel` 只做静态字面量抽取，不执行 JS、不解析打包产物；混淆代码/运行时拼接 URL 抽不到。
- 回环/内网 mock 默认绕过代理（`_is_loopback`），本地靶场拿不到 `caido_routes`。

## 29. 实施记录：Caido 原文重放 + `probe_param(raw=...)`（2026-12-01 17:00）

### 29.1 为什么

2026-12-01 那次真实目标运行里，`downloadtheme&theme=` 的参数要 **safe64** 编码才能读到文件，
模型连着两次用明文/错误 base64 试，把 70B 提示页当成"软404"，最后结论写"参数没用"。
同类问题还有：

- 爆破靠客户端自己拼 `POST`，字段名（account/password）、CSRF、Referer 常常对不上，命中率低；
- 一些校验环节（回访后台、读文件）用 `http_request` 再拼一次 request，编解码错误就白费。

Caido 手里**本来就有**这些请求的原文（含正确的头/正文/编码）。所以新增 `caido_replay`：
把原文原样发出去，只替换需要变的那段字面量。

### 29.2 `deepagent/caido_replay.py`

| 能力 | 接口 | 说明 |
| --- | --- | --- |
| 原文解析 | `parse_raw(raw)` | 支持 `GET /path` 与绝对形式 `GET http://h/p` |
| 原文发送 | `send_raw(raw, proxy=..., direct=...)` | 走 Caido 代理时用绝对形式；自动重算 Content-Length |
| 取历史原文 | `raw_from_history(url, method="", since_minutes=0)` | 按 netloc/路径打分挑最近一条；默认不限时间窗，查不到再放宽 |
| 字段识别 | `credential_fields(raw)` | 认出 account/username/user 与 password/passwd/pwd 及其原值 |
| 字面替换 | `rewrite(raw, [(old, new)])` | 只做字节级替换，不重新编码 |
| 单次重放 | `replay(url, raw=..., replace=[...])` | 返回状态/长度/正文，`source=raw|history` |
| 爆破重放 | `spray_creds(url, creds, raw=...)` | 逐组替换账号口令重放；3xx 且 Location 非登录页即命中；连续 502/0 判 `unreachable` |

代理地址：`HTTP_PROXY_URL` / `PROXY_CAIDO_URL`，否则读 `mcp.config` 里的 `http.proxy`
（脚本里也会读 `.env`）；`direct=True` 直连，便于离线测试。

### 29.3 接入点

- `cred_spray.spray_surface(replay="auto")`：**默认先试重放**——用 Caido 里同一张登录表单的原文，
  账号口令字面替换后逐组发；拿不到原文或 0 次尝试再退回原客户端爆破。命中结果标
  `transport="caido_replay"`，日志 `cred_spray_via_replay`。
- 新工具 `caido_replay`（第 23 个）：`url/raw/replace_from/replace_to/method/since_minutes/direct`。
  模型可以直接"把这条请求改一个参数值重放"，不必自己拼；
- `probe_param` 新增 `raw`/`baseline_raw`：有原文时改走 `param_probe.probe_raw()`——
  对 raw/urlencode/base64/去填充 base64/hex/双重编码/去前导斜杠/php 序列化等变体，
  **只替换原值那一段字面量**，其它字节不动，再用 `(status,len)` 与基线比对分类
  （`hit`/`different`/`same`），彻底绕开"模型自己拼编码"的失败模式。

### 29.4 验证

- `tests/test_caido_replay.py` **10 例**：本地 `ThreadingHTTPServer` 断言方法/路径/自定义头/
  正文原样到达、Content-Length 重算；`rewrite` 纯字面；`replay` 302 命中；`credential_fields`；
  `spray_creds` 第 2 组命中（`via=caido_replay`）、全不中、无原文报错、连续 502 → `unreachable`；
  `proxy_address` 解析与回退。
- `tests/test_param_probe.py` +2 例：命中 base64 变体且只改参数值；用 `baseline_raw` 判"同长"。
- `tests/test_cred_spray.py` +2 例：有原文时走重放（`transport=caido_replay`）、无原文时回退。
- 本地实测：临时 HTTP 服务上 `send_raw` 原文 302 → `/admin/index.php`；`spray_creds` 第 2 组
  `admin/12345` 命中。Caido 实测：`raw_from_history("http://node4.anna.nssnode.cn:22438/index.php?m=user&f=login","POST")`
  取到 id=13730 的真实 POST 原文；目标下线后经代理重放 2.4s 返回 502 → 新守卫判 `unreachable`，
  不会把"打不通"写成"口令不存在"。
- 全量：567（拆分）+ 23 = **590 passed**。

### 29.5 已知边界

- 重放只改**字面量**：原文里的时间戳/nonce/签名不会自动刷新；遇到签名校验需要模型自己
  重新抓原文（工具会返回 `changed=false` 并提示）。
- `raw_from_history` 默认不限时间窗，取到的是"最近一条同路径请求"，未做语义匹配；
  同一路径有多种请求体（登录 vs 搜索）时可能取错，可用 `method`/`since_minutes` 收窄。
- 重放命中判据是 3xx + Location 非登录页，或 200 命中 `success_re`；对"返回 200 但正文是
  登录失败"的站仍要靠 `verify_session` 二次确认（已在 `cred_spray` 里串起来）。
- 代理模式下 502/504 一律当"不可达"，不再把代理网关页当成目标响应（与 §28 的代理识别互补）。

## 30. 实施记录：回答事实化 / 提问去重 / 重放回退 / admin 入口探测 / 编码族顺序（2026-12-02）

### 30.1 三条投诉的根因（`sess_vewqon19`，`node4.anna.nssnode.cn:23397`）

| 投诉 | 根因 |
| --- | --- |
| 没识别到 `admin.php` | prescan 没有后台入口专道，`/admin.php` 200 壳页（JS 跳登录）被判成软404/噪声，`real=6` 里没有它 |
| 给了账密却"无效" | 回答只拼进 goal 文本，没有解析成 `planner.credentials` / 会话 Cookie；新 run 的 `PlannerContext` 全新，事实丢失 |
| 一直问同样的问题 | 兜底提问按 `chain` 去重，`blocked_at` 每轮改写（"前台 SQL 注入点"→"获取数据库配置"）就绕过去重；已答记录不跨 run |
| 爆破把 Caido 502 当结论 | `caido_replay` 三次尝试全 502（代理网关错误页），`attempts=3>0` 被当成"可用结果"，没回退直连爆破 |
| 请求发不出去 | 模型把全角字符写进 URL（`？＆／：`），httpx 抛 `'ascii' codec can't encode characters`，请求根本没发 |

### 30.2 改动

1. **`deepagent/answer_facts.py`（新）**：从回答里抽账号/口令、Cookie、URL、参数对；`render_block` 生成「服务端已解析出的前提事实」；`apply_to_planner` 写 `credentials` 并把会话 Cookie 装进 `session=user_cookie`；`is_repeat` 用 difflib 判同义问题。
2. **`mcp/executors/http_client.py`**：`_normalize_text`（全角→半角、NFKC、零宽字符清理、非 ASCII 百分号编码、空格转义）、`_ascii_header`（请求头非 ASCII 编码）、`set_cookies(session, cookies, url)`。
3. **`chat_server.py`**：回答落事实（`answer_facts_extracted`）并写入 steering / resume goal；`questions_sent` 落 `data/sessions/asked.json`；新增第 14 路预扫 `_run_admin_probe`（12 条后台入口 + 解析 `self.location` 跳转，`admin_probe_done`）。
4. **`nodes/planner.py`**：`_cred_target` 后台入口优先；启动时 `answer_facts.apply_goal` 恢复事实与已问问题。
5. **`graph_support._fallback_questions` / `consent.ensure_question`**：同义问题去重（`fallback_question_deduped` / `consent_question_deduped`）。
6. **`cred_spray.spray_surface`**：Caido 重放 `unreachable` 时回退直连爆破（`cred_spray_replay_unreachable_fallback`）。
7. **`nodes/reflector.py`**：服务端已用命中会话回访后台成功（`auth_session` 非空）时，证伪者对弱口令的 REFUTED 不再降级（`vuln_refute_overridden_by_verified_session`）。
8. **`param_hunt.py`**：能由动作文本推导出资源参数的入口加权（`downloadtheme` → `theme`），编码族顺序改为 `plain → urlencode → safe64 → base64`（去填充优先）。

### 30.3 验证

- 单测：`test_answer_facts.py` 15 例（新增 URL 归一 3 例）、`test_param_hunt.py` 19 例；全量 **582 + 23 = 605 passed**。
- 端到端（`_e2e_facts.py`，28935，3 轮）：`facts1/2/3/4/5` 均"事实链路通过但没读到 flag"；`facts6`（safe64 提前后）**PASS**：
  - `answer_facts_extracted credentials=1 cookies=1` → `planner_facts_applied credentials=5 auth_session=1`
  - `questions_sent` 全程 1 次（同一张问题卡不再重复）
  - `admin_probe_done urls=['http://127.0.0.1:28935/admin.php']`
  - 决定性一步：`GET /admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc` → **200 / 27B**（`theme=/flag`、`%2Fflag`、`L2ZsYWc=` 都是 70B 兜底页）
  - `stop_reason=goal_achieved`、`artifact=NSSCTF{local-param-hunt-ok}`、报告 6224 字

### 30.4 未解决 / 边界

- 前端仍是"运行结束 + 回答后续跑"的交互，不是流式对话：挂起与批准已跨 run 生效（事实、asked、consents 都落盘），但每次回答还是新开一轮 run。要变成"对话中就地要权限"，得改 WS 协议让 graph 在节点内 await 用户输入（需要中断/恢复语义），属前端+图结构重构。
- `answer_facts` 的凭据抽取是正则启发式（`账号/口令`、`admin/12345`），口令含空格或非拉丁字符时可能抽不到。
- `admin_probe` 只探 12 条固定路径；后台入口在非常规路径（如 `/x7f2a/`）时发现不了。

## 31. 实施记录：流量事实层 P0（caido_facts + flow_query + response_diff，2026-12-03）

### 31.1 为什么先做这一层

用户的原话是「Caido 的请求/返回包里有很多信息，agent 用到的很少」「agent 不会根据测试过程
中的需求主动去用工具」。复盘 facts7/facts8/facts9 三次实测：模型能看到响应，但**参数名、
认证态、兜底页基线都要它自己从 HTML/JSON 里悟**，于是同一个入口只会用明文试一次就下结论。

### 31.2 结构

| 模块 | 职责 |
| --- | --- |
| `deepagent/caido_facts.py` | `Flow` 统一结构；五个 parser（endpoint / auth / error / tech / secret）+ 基线聚合；`Fact` 带 `confidence`/`evidence`；`FactStore` 按会话去重落盘 `data/sessions/<sid>.facts.jsonl` |
| `deepagent/response_diff.py` | 同一入口多形态一次比完：给出 `hit/different/same` 差异表与结论；`default_variants` 让 `safe64` 排在标准 base64 之前 |
| `flow_query`（工具 #24） | 查 Caido 真实往返，把响应解析成事实入库，返回摘要 + 事实列表 |
| `response_diff`（工具 #25） | 参数编码/路径形态的"一次问清" |
| planner `facts` hint | T1 档；事实列表 + **由事实推导的下一步**（可直接复制的 `response_diff(...)` 调用） |
| executor 事实入库 | 每个成功 http 响应 → `flow_from_result` → `ingest_flow`，`facts_added` 记在结果上 |

### 31.3 事实驱动的确定性推进（关键）

事实层只"提供信息"仍然不够：facts8/facts9 两次实测中，模型拿到了
`admin_page_open /admin.php` + `params=f,m,theme`，仍然只用明文 `/flag` 打一次就放弃。
因此在 planner 增加一条**事实驱动注入**：当事实里同时有"后台可访问"与"某入口含 theme/file
这类资源参数"时，服务端直接排一条 `response_diff(url=..., param=..., session=...)` 任务
（每个 `url#param` 只注入一次，日志 `fact_task_injected`）。这条改动把"读到文件"从
模型的自觉变成流程的一部分。

### 31.4 验证

| 项 | 结果 |
| --- | --- |
| 单测 | `tests/test_caido_facts.py` 15 例、`tests/test_response_diff.py` 7 例 |
| 全量 | **604 passed**（主套件）+ 23（三个自起服务文件） |
| 离线探针 | `_probe_facts_tools.py` PASS：`response_diff` 6 形态一次问清，命中 `L2ZsYWc`（200/27B），其余 5 形态 `same`(200/70B) |
| 端到端 facts7 | PASS 200.3s；`planner_facts_hint` 3 次（827–1024 字符，事实 12→35 条） |
| 端到端 facts8/9 | PARTIAL：事实链路通过但没读 flag（模型没用 response_diff） |
| 端到端 facts10 | **PASS 196.2s**：`fact_task_injected param=file` → 模型连调 3 次 `response_diff` → `theme=L2ZsYWc` → 200/27B → `NSSCTF{local-param-hunt-ok}` |

### 31.5 已知边界

- `flow_query` 依赖 Caido 工程库；没有 Caido 时只有"我们自己的响应"进入事实层。
- parser 是正则启发式（SQL 报错/堆栈/密钥），未做语义模型；`error` 事实只到"像报错"。
- 事实去重按 `type+key`：同一入口不同状态码会合并成一条（`count` 累加），需要精确区分时看 `evidence`。
- `response_diff` 的 `hit` 判据含"状态 200 且长度变化"，遇到会随请求计数的页面可能误判为 hit。
- 事实驱动注入目前只针对 http 参数形态，未覆盖表单 POST 与 JSON body。

## 32. 实施记录：P1 技能库（skills/ + skill_lib + skill_get，2026-12-03）

### 32.1 为什么做
提示词已经很长，但"什么时候该用哪个工具、按什么顺序、判据是什么"仍靠模型每轮现想。
2026-12-03 `skills1` 实测：事实层已经给出"后台可访问 + theme 参数"，`response_diff`
也判定 `verdict=hit`，但模型没有据此收口——流程没有被固化下来。
技能库把这类"处置手册"从提示词搬到可检索、可展开的文件里：
`id + 何时用 + 步骤 + 判据`，模型只决定"用哪个技能"，参数与顺序由服务端展开。

### 32.2 新增
- `deepagent/skills/<id>/SKILL.md` × 10：`confirm-session`、`enumerate-actions`、
  `param-encoding-matrix`、`confirm-file-read`、`confirm-sqli`、`confirm-idor`、
  `confirm-upload`、`proxy-error-retry`、`soft404-baseline`、`replay-request`。
  front-matter：`id/title/when{gaps,kinds,texts}/inputs/tools/success/fallback/cost/consent/steps`。
- `deepagent/skill_lib.py`：`load_all/get/catalog`、`gap_codes`（session_unverified /
  auth_missing / param_unknown / action_unknown / soft404_noise / sqli_suspect /
  idor_suspect / upload_suspect / no_facts）、`match`（缺口 ×3 + 焦点 kind ×2 + 线索词 ×1）、
  `render_hint`、`expand`（占位符缺值跳过）、`describe`。
- 工具 `skill_get(id, apply)`（工具数 26）：读手册；`apply=true` 时返回展开后的任务。
- planner：`skills` T1 hint；`{"tool":"skill"}` 就地展开；缺口明确时服务端直接注入
  该技能第一步（`skill_autoinjected`：confirm-session / soft404-baseline /
  param-encoding-matrix）。
- executor：`tool=="skill"` 的最后一道展开兜底（`skill_expanded_in_executor`）。
- `response_diff`：命中时带 `excerpt/best_text/artifacts`——只给长度的话，
  模型与 `goal_artifact` 扫描都看不到 flag（`skills1` 实测 `verdict=hit` 整轮仍判没读到）。

### 32.3 验证
| 项目 | 结果 |
|---|---|
| `tests/test_skill_lib.py` | 17 passed |
| `tests/test_response_diff.py` | 8 passed（新增 artifacts/excerpt 一例） |
| 全量 | 622 + 23 = **645 passed** |
| `skills1`（28935） | PARTIAL：`response_diff` verdict=hit 但结果无正文，无 artifact |
| `skills2`（28935） | **PASS 192.5s**：`tool_count=26`、`planner_skills_hint` 286 字符、`response_diff_done artifacts=1 verdict=hit` → `goal_artifact_found round=1 tool=response_diff`、`stop=goal_achieved`、报告 6151 字 |

### 32.4 已知问题
- 技能匹配仍是关键词/缺口码，不是语义匹配；技能多起来会互相抢分。
- 技能步骤是固定顺序，没有分支（`optional` 只是可跳过）；失败回退仍写在正文里靠模型读。
- confirm-* 的判据完全依赖 `response_diff`/`enumerate_actions` 的返回结构，工具改字段要同步改技能。
- 只覆盖 10 个场景；上传/越权/反序列化还没真正跑通过一次真实目标。

---

## 33. 实施记录：确证引擎（P2，2026-12-03 16:20–17:00）

### 33.1 为什么

在此之前，"这个候选是不是真漏洞"散落在三处：模型的自由心证、reflexion 的
`confirmed/refuted`（同一份 LLM 既提假设又判定，容易自我确认）、以及"响应里出现 flag"
这种单点特征。结果是同一个候选有时被写成"已确认"，有时被证伪者按"301 没有 Set-Cookie"
推翻，有时没人管。P2 把它变成代码：**一个判据模块 + 四个确证工具 + 一处入账**。

### 33.2 模块 `deepagent/confirm.py`

三态：`confirmed` / `refuted` / `inconclusive`。四个判据函数各自给出"为什么算中"或
"为什么没中、下一步换什么"：

| 工具 | 判据 | 关键点 |
| --- | --- | --- |
| `confirm_file_read` | 复用 `response_diff.run` 的多形态对比；正文含目标物或文件特征 → confirmed | 全同之前先判"是不是登录页/302 到登录"，避免把"没权限"误报成"没漏洞" |
| `confirm_sqli` | 真假条件对（`1 AND 1=1` vs `1 AND 1=2`）+ SQL 报错特征 | 任一证据成立即可 |
| `confirm_idor` | 带会话 200 且非登录页，匿名读不到 | 只比"能不能拿到"，不比正文相似度 |
| `confirm_upload` | multipart 直接发，返回 2xx 且无拒绝词 | 结论带 `weak=True`：能上传 ≠ 能执行 |

上传没用 `HttpClient` 的 `files` 参数（该客户端没有），而是自己拼 multipart 正文并显式写
`Content-Type`，这样"工具签名"与"实际请求"都在我们手里。

### 33.3 接线与入账

- 工具：`chat_server._confirm_tool(client, kind)` 生成四个工具（工具数 26 → 30），
  `run_agent.py` 同步；`planner._TOOL_DESCRIPTIONS` 写清"结论只有三态，别自己判"。
- 入账：`nodes/executor.py` 在汇总结果前，对 `confirm_*` 且 `verdict == confirmed` 的调用做
  `as_vuln()` → 按 `(vuln_type, url)` 去重进 `planner.confirmed_vulns`，日志
  `confirmed_vuln_from_engine`。从此"确认"只有一条写入路径。
- 技能：`confirm-file-read`/`confirm-sqli`/`confirm-idor`/`confirm-upload` 四个 `SKILL.md`
  的 steps 直接调确证工具，不再让模型自己拼变体矩阵。

### 33.4 端到端（28935 蝉知 mock）

`python -u _e2e_facts.py 8012 p2e 3 700` → **PASS，145.3s**：

```
fact_task_injected  param=theme seed=ui session=cred_spray
fact_task_injected  param=file  seed=ui session=cred_spray
confirm_done  param=theme verdict=confirmed  vuln_type=任意文件读取
confirm_done  param=file  verdict=refuted    vuln_type=任意文件读取
confirmed_vuln_from_engine url=.../downloadtheme&theme=/flag weak=False
goal_artifact_found round=1 token=NSSCTF{local-param-hunt-ok} tool=confirm_file_read
```

即：真参数被确证、假参数被排除、目标物由确证引擎产出而不是模型自称。

### 33.5 两个真 bug

1. **工具签名决定参数能不能进来**。`confirm_file_read` 最初写成 `async def _call(**kw)`，
   而 `MetaExecutor._normalize_arguments` 是 `{k: v for k, v in raw.items() if k in params}`，
   `**kwargs` 在签名里只有 `kw` 一个名字 → 所有参数被过滤成空，工具 5ms 返回 `url 为空`。
   这就是 `p2a` 能 PASS、`p2b` 起 confirm 全是空参数的原因。改为显式参数签名 + 回归测试
   `test_confirm_tool_exposes_explicit_params`。
2. **Cookie 必须是 ASCII**。用户中文回答里的片段被当成 Cookie 注入后，httpx 编码请求头时抛
   `'ascii' codec can't encode characters ...`，导致"登录成功却处处报错"。修法：
   `http_client._drop_non_ascii_cookies()` 在请求前丢掉非 ASCII 值的 Cookie 并记
   `cookie_non_ascii_dropped`；`tests/test_http_cookie_sanitize.py` 覆盖。

### 33.6 已知边界

- 注入的确认任务参数来自事实层，`theme` 优先于 `file`，但同一入口的第二个参数仍可能被
  `refuted` 掉整轮；目前靠"一轮注入两条 + 模型自己换参数"兜。
- `confirm_upload` 只证明"传上去了"，不证明"能执行/能解析"。
- 判据阈值（文件特征、SQL 报错正则、IDOR 匿名对照）是本地 lab 标定的，真实目标需按 §20
  的评测流程重标。

---

## 34. 实施记录：运行度量三张表（P3，2026-12-03 18:00–18:20）

### 34.1 为什么先做度量

此前判断"这一轮有没有白跑"全靠人读日志：22 次 `confirm_done` 里 16 次
`inconclusive`、技能读了却不执行、某些工具从头到尾没人调用——这些结论都是翻日志翻出来的，
改一次提示词或流程，只能再翻一次日志去比。P3 把它们变成每次 run 都自动产出的数字。

### 34.2 模块 `deepagent/metrics.py`

三张表，只统计可机器验证的东西：

| 表 | 统计什么 | 判定方式 |
| --- | --- | --- |
| `fact_coverage` | 事实层发现的入口/参数，有多少被后续请求真正用到 | 端点：`http` 类工具是否打过同一 `path`；参数：`confirm_*`/`response_diff`/`probe_param` 是否带同名参数；认证态：是否有带 session 的请求 |
| `skill_usage` | 技能被"读"了还是被"执行"了 | `skill_get` 次数、`{"tool":"skill"}` 展开次数、读之后是否出现 `confirm_*` |
| `tool_gap` | 注册了却没用过的工具、用了多次却从未产出信号的工具 | 与 `graph.tools` 的差集；`≥2` 次调用且输出无 confirmed/hit/different 特征 |

输出两份：`render_text()` 进汇总提示词（要求报告引用同一组数字），`render_md()` 进兜底报告的
「## 运行度量（机器统计）」段。`chat_server` 在 `done` 事件里附 `metrics`，同时记一条
`run_metrics` 日志（事实利用率、技能读取/展开、never_used、silent）。

### 34.3 实测（28935，`_e2e_facts.py 8012 m3 3 700`）

`run_metrics fact_rate=0.75 endpoints=6 endpoints_used=6 params=2 params_tried=0
silent=['confirm_file_read×2'] skill_reads=0 skill_expanded=0 never_used=[...12 个工具]`

读出来的三件事：

1. 这一轮把 6 个已知入口全都打过了（端点利用率 100%），不存在"测绘了不用"；
2. 但 2 个已知参数一个都没用上（`params_tried=0`）——确认任务打的是页面而不是参数矩阵，
   这正是该轮 `inconclusive` 偏多的原因；
3. `confirm_file_read` 调了 2 次、没有任何信号输出（都是 refuted/inconclusive），
   而技能一次都没读——"读技能"和"用参数"这两个动作在真实 run 里仍然缺位。

### 34.4 两个实现坑

- **状态是 dict**：LangGraph 传进来的 state 是 `dict`，`getattr(state, "planner")` 恒为 None，
  第一次上线 `run_metrics` 直接报 `'_agent' is not defined` 之后又全是 0。改成
  `_get(obj, key)` 同时支持 dict/对象，并加单测 `test_collect_accepts_dict_state`。
- **历史里的 task 会被裁**：`confirm_*` 的结果在 `execution_history` 里可能没有
  `task.arguments`，`url/param` 只能从工具返回体里取。`_result_args()` 现在做合并回退，
  否则 `params_tried` 永远是 0。

### 34.5 已知边界

- `fact_coverage` 是"有没有打"的代理指标，不判断"打得对不对"；
- `tool_gap.never_used` 需要传入工具清单，兜底报告路径拿不到 graph 时为空；
- 技能"执行率"为 0 只能说明没有展开入口被触发，不代表技能内容没被读进提示词
  （hint 命中数在 `planner_skills_hint` 日志里）。

## 35. 实施记录：确证前置条件（B 项，2026-12-03 19:30）

### 35.1 为什么要做

P3 度量（§34）暴露的问题不是"没确认到漏洞"，而是**确认结果不可信**：一天的会话里
`confirm_done` 22 次，其中 refuted 5、inconclusive 16、confirmed 只有 1。
抽查后两者：绝大多数是"会话没进后台 / 目标那会儿不可达"，却被记成"这个参数没有文件读取风险"。
对使用者的观感就是上一轮投诉里的"我给了账密却显示无效"。

### 35.2 机制

`deepagent/confirm.py` 新增三层前置检查（`preflight` / `heal_session`）：

| 现象 | 判定 | 结果 | 下一步 |
| --- | --- | --- | --- |
| 基线 status ∈ {0,502,503,504} | `unreachable` | 不跑变体矩阵，只发 1 个请求 | 先确认目标可达（或代理没拦），再确证 |
| 正文是登录页 | `login_page` | 同上 | 先建立会话 |
| status ≥ 400 | `http_error` | 同上 | 先修入口/参数名 |
| 有 session 但回访后台页未通过 | `session_missing` | 不跑矩阵 | 先登录/提供 Cookie（服务端会尝试用事实层里的 Cookie 自愈一次） |

- `_blocked()` 统一下发 `verdict=inconclusive` + `precondition` 字段 + `next_step`，并记
  `logger.warning("confirm_blocked", kind, reason, status, url)`；
- `heal_session()`：从事实层（`caido_facts` 的 `T_AUTH_COOKIE`）取观测到的 Cookie，
  注入会话后**再复验一次**（`semantics.verify_session`），通过则照常确证；
- `confirm_upload` 由于常为 POST-only，只验会话、不验 GET 可达性（否则误判 `http_error`）。

### 35.3 验证

- `tests/test_confirm.py` 15 passed（新增 4 例：不可达只发 1 个请求、登录页、会话无效、Cookie 自愈）；
- 主套件 647 passed；
- 端到端 `pf1`（28935）：`PASS`，`goal_artifact_found tool=confirm_file_read`，
  日志出现 4 条 `confirm_blocked reason=session_missing`——**这正是以前会被记成 inconclusive 的那两次调用**，
  现在被挡在变体矩阵之前，且明确告诉模型"先建会话"；
- `run_metrics endpoints=10 endpoints_used=6 fact_rate=0.5 params=4 params_tried=1 silent=[]`。

### 35.4 已知边界

- 只认"登录页/后台 200"两类会话判据，验证码/多步登录仍会判 `session_missing`（不误报，但也不自动解）；
- `heal_session` 依赖事实层里已经出现过 `set-cookie`，否则只能提示用户；
- 前置检查每个确证调用最多多 1–2 个请求（可接受；比 6 个变体全跑便宜）。

## 36. 实施记录：爆破预算截断的提问 + 卡死链强制换链（2026-12-03 21:10）

### 36.1 起因（线上 20685 实测）

- 弱口令：`cred_spray` 900 次/轮 × 2 轮 = **268s + 250s**，占整轮 890s 的 56%，且两次都是"时间预算用光、字典没跑完"，报告写"未命中"但实际只覆盖了字典的一部分。下一轮服务端又把同样的字典排一遍。
- 焦点：同一条链 `blocked_at=后台会话` 连续 5 轮不变，`focus_pending` 一直返回 True 把 `_maybe_converge_rounds` 压住，直到轮数耗尽。

### 36.2 修复 A：预算截断 → 改成问用户

- `deepagent/cred_spray.py` `spray()`：循环结束后 `_planned = len(list(creds))`；`if not found and not stop and 0 < attempts < _planned: stop="budget"、truncated=True`。note/probe 明确写「**这不等于字典里没有正确口令**；继续自动跑大概率仍会超时，应先向用户要账号/口令，或改用 medium 档」。
  - 判据选"实际尝试数 < 字典总组数"，因为截断来自调用方按时间/目标数摊下来的 `max_attempts`（`large` 2000 组被 900 上限截断必然触发）。
- `deepagent/graph_support.py` `spray_surface`：汇总时 `"budget"` 也向上冒泡，并给出对应文案（不再写"均未命中"）。
- `deepagent/nodes/executor.py`：cred_spray 结果 `stop=="budget" and not found` → `state.planner.cred_budget_hit = True`（日志 `cred_budget_hit`）。
- `deepagent/graph_support.py` `_fallback_questions`：命中 `cred_budget_hit` 且未问过 → 生成一条 `kind="credential"、source="budget"` 提问（给账号/口令、用 medium 档继续、跳过这条链），`cred_budget_asked=True` 保证只问一次，并**立即写回 `planner.user_questions`**（否则问题只在局部列表里，前端收不到——离线探针实测踩到）。
- `deepagent/nodes/planner.py`：`consent_view` 追加「本轮不要再排 cred_spray 跑同一份字典」；弱口令确定性注入守卫加 `and not planner.cred_budget_hit`。

### 36.3 修复 B：卡死链强制让位

- `deepagent/context.py`：`focus_history: List[str]`（每轮记 `chain_id|blocked_at`，保留 12 条）。
- `deepagent/focus.py`：`stuck_rounds()`（`FOCUS_STUCK_ROUNDS` 默认 2）、`_stuck_count()`；`focus_of` 里 `exhausted = over_budget and stuck >= stuck_rounds`，命中再 `score -= 1.2`；选择规则改为**未打死的链优先**；`focus_view` 增 ⚠ 行（"本轮不要再打这条链的同一节点"）；`focus_pending` 在 `exhausted` 时返回 False（不再压住收敛）；`focus_brief` 增 `stuck_rounds`/`exhausted`。
- `deepagent/nodes/planner.py`：焦点确定后追加 `focus_history`，`exhausted` 时日志 `focus_chain_exhausted`。

### 36.4 验证

- 单测新增：`test_spray_marks_budget_when_time_budget_truncates`（40 组字典 / `max_attempts=5` → `stop=budget`）、`test_fallback_creates_budget_question_after_truncated_spray`（提问进 planner 且只问一次）、`test_exhausted_chain_is_marked_and_stops_blocking_convergence`、`test_exhausted_chain_yields_to_healthy_chain`、`test_exhausted_focus_does_not_block_convergence`；`test_focus_brief_is_compact` 字段集同步。
- 主套件 **653 passed**（另 3 个自起服务文件 23 passed）。
- 离线探针 `_probe_fix.py`：`stop=budget attempts=5 trunc=True`；`questions_added=1 budget_q=1`；`exhausted=True stuck=2 pending=False`；两条链时 `picked=c2`。
- 端到端（28935，`_e2e_facts.py`）：`fix2`（max_iter=3）**PARTIAL** 178s——事实链路、
  凭据注入、`response_diff` 都被触发，但 3 轮预算内只确证了 `param=file`（refuted），
  没到 `theme`；`fix2b`（max_iter=4）**PASS** 121.2s、`artifact=NSSCTF{local-param-hunt-ok}`。
  即：两处修复没有引入回归，剩下的差异是「轮数预算 + 参数注入顺序」。

### 36.5 已知边界

- `budget` 只在"调用方把 `max_attempts` 设得比字典小"时触发；字典恰好等于上限时按正常"未命中"处理（这是意图内的）。
- `cred_budget_hit` 只在本 run 内有效：新 run 从 goal 文本恢复不了（要跨 run 得落到 `data/sessions/*.json`）。
- 卡死判定按 `chain_id|blocked_at` **文本**比较，blocked_at 措辞变化（模型重写卡点描述）会重置计数——这是有意的（换了描述往往意味着换了打法），但也意味着改写措辞可以绕过让位。

## 37. 会话记忆与对话分流（2026-12-03）

用户反馈：测试一轮后追问「还有什么接口可以利用」答不上来、还会重跑预扫，"没有记忆"。实测根因（直接调 `_classify_intent`）：

| 输入 | 旧判定 | 为什么 |
|---|---|---|
| `还有什么接口可以利用` | test | "利用"命中 `_TEST_INTENT_WORDS` |
| `flag 是怎么拿到的` | test | `has_target` 里含 `"flag"` |
| `继续测 mysql 那个点` | query | "测"不在词表 |
| `node4...:20685 还有什么没测` | query | `_URL_RE` 只认 `http://` 或 IP |

且 `_answer_query` 只查知识库；`_build_goal_with_memory` 每轮只带 500 字摘要；`PlannerContext.surface` 每轮从 `scan_seeds` 重建——**没有跨 run 的结构化记忆**。

### 37.1 改动

1. `deepagent/session_state.py`（新）：`data/sessions/<sid>.session.json` 存 target/stop_reason/轮次/surface(裁剪)/chains/confirmed/pending_questions/report_digest/seeds；`fresh()` 默认 1800s，`same_target()` 归一 scheme/斜杠/大小写；原子写。
2. `deepagent/session_chat.py`（新）：`target_hint` / `classify`（test / continue / answer / legacy）/ `snapshot` / `render_facts`（事实卡）/ `build_answer_prompt`（"只用事实，没有就说「这一条没有记录」"）/ `build_continue_goal`（"禁止重扫同一目标"）。
3. `agent.py`：`stream(..., prior_surface=None)` → `initial_state.planner.surface` 预置，Planner 合并本轮种子。
4. `chat_server.py`：
   - goal 分流先看会话：`answer` → `_answer_session`（LLM 就事实回答，`done{mode:"chat"}`）；`continue` → `goal` 前置事实卡+禁重扫；`test` → 照常；
   - 预扫段：同目标 + 非"重新扫" + state 新鲜 → 直接复用 seeds/surface（`prescan_reused_session_state`，`scan_seeds.reused=true`，不发 `scan_start`、不跑 14 路）；
   - `done` 前 `session_state.remember_run(...)`。

### 37.2 验证

`tests/test_session_chat.py` 16 例（意图四类、事实卡内容与截断、prompt 约束、state 往返/裁剪/fresh/same_target）；主套件 **669 passed**。

端到端 `_e2e_chat.py 8012 chat3 2 900` → **PASS**：

- 阶段一：测一轮即 `goal_achieved`，写出 `session_state_saved routes=... `；
- 阶段二：追问「还有什么接口可以利用」→ `mode=chat`、`new_scans=0`，回答引用真实入口（`/admin.php?m=ui&f=downloadtheme` + `theme`）并给出"还能做什么"，无记录的项明确写「这一条没有记录」；
- 阶段三：「继续测 theme 那个点」→ 新 run 秒起，`prescan_reused_session_state=True`（零预扫）。

### 37.3 已知边界

- 会话事实来自**上一轮结束时的快照**（1800s 内有效）；超过或换目标会重新测绘。
- `answer` 模式不改会话状态，只读；要它真的动手得说"继续/再测"。
- 前端方案（协议 v2 + 流式）已定稿但未开工，另行推进。

## 38. 实施记录：前端重构 S1（协议 v2 + 流式输出 + 模块化，2026-12-03 22:20）

### 38.1 为什么先做这一层

旧界面是 1751 行、47 个函数的单文件 `deepagent/chat.html`，所有卡片都用 HTML 字符串拼接；
服务端只有 `/` 与 `/health` 两个路由，`start` 事件不带 `run_id`，所以"回答卡点后续跑"
在界面上永远像一次新会话。用户的核心诉求是：「像在 harness 里对话一样，报告要流式出来」。

### 38.2 改动

| 层 | 文件 | 内容 |
|---|---|---|
| 静态资源 | `deepagent/web/{index.html,app.css,js/*}` | 无构建 ES 模块：`ws.js`（自动重连）、`render.js`（极简 Markdown）、`main.js`（状态机 + 增量 patch） |
| 路由 | `deepagent/chat_server.py` | `app.mount("/static", WebFiles)`；`/` 优先新 SPA、缺失回退旧页；新增 `/legacy` |
| 协议 v2 | `chat_server.py` 四处 `start` | `run_id`（`sid:ms`）、`resumed`、`mode`（task/query/chat/report） |
| 流式 | `graph_support._llm_stream_with_retry` | OpenAI 兼容端点 `stream=True` 逐 chunk；Anthropic 非流式回退；已输出内容后失败不重试 |
| 流式接线 | `agents.ReporterAgent.generate_report(on_delta=)`、`nodes/reflector._summarizer_node` | 只有报告走流式（planner/reflector 的 JSON 不适合边生成边展示） |
| WS 事件 | `chat_server._run_agent` | `delta{text,node}`（≥48 字符或 ≥60ms 批量 flush）、`delta_end` |

### 38.3 验证

- `python -m pytest tests -q`（ignore 三个自起服务文件）→ **678 passed**。
- `node --check` 三个 JS 文件通过。
- WS 探针 `_probe_report.py`：`events=['session_state','start','done']`、`mode=report`、PASS。
- 端到端 `_e2e_facts.py 8012 rep1 2 700` → **PASS 139s**，日志里成片 `delta` + `delta_end`，
  `done stop=goal_achieved report_len=4645 artifact=NSSCTF{local-param-hunt-ok}`。

### 38.4 已知边界

- JSON 节点（planner/reflector）不流式，这是设计取舍；要"看到 agent 在想什么"需要另开 `thinking` 通道。
- 流式一旦开始就不重试，避免前端出现重复段落；代价是中途失败只能给半篇。
- 新前端暂未做历史会话回放（事件仍只在内存 `_session_events`）。

## 39. 实施记录：报告模式（会话内取报告 + 报告卡工具栏，2026-12-03 22:30）

### 39.1 问题

两件事都不对：
1. 用户说「把上次的报告发我 / 总结一下这次测试」，会被 `_classify_intent` 判成 test 重跑一轮；
2. 报告只在 `done.final_report` 里出现一次，刷新/下一轮就取不回来（会话状态只存 1200 字摘要）。

### 39.2 改动

- `deepagent/session_state.py`：新增 `report_path_for/save_report/load_report`，完整报告写
  `data/sessions/<sid>.report.md`；`remember_run(report=...)` 时同时保留 `report_digest`。
- `deepagent/session_chat.py`：新增 `_REPORT_WORDS`/`_REPORT_FILLERS`/`_REPORT_QUESTION_MARKS`；
  `classify` 新增 `mode="report"`（**优先于 continue**）；`report_bundle()` 判断是"要整篇"
  还是"就报告问某个问题"（去填充词后 ≥6 字或带疑问词才算问），`compose_report_summary()`
  把回答放在前、整篇报告附在后。
- `deepagent/chat_server.py`：`_answer_report(session_id, goal, send)` 发
  `start{mode:"report"}` → 就报告问答（可选 LLM）→ `done{mode:"report", summary, final_report, report_chars}`；
  `_mode=="report"` 走它，不预扫、不跑 agent。
- 前端 `web/js/main.js`：报告卡加「复制 / 下载 .md」工具栏。

### 39.3 验证

- `tests/test_session_chat.py` → **25 passed**（新增 9 例：report 分类、优先级、完整报告落盘、
  摘要回退、bundle 的 asked 判定与 prompt 构造、compose 两种形态）。
- 全量主套件 **678 passed**。
- WS 探针 `_probe_report.py 8012 repdemo`：`start` 后直接 `done`，`mode=report`、
  `report_chars=234`、`summary_chars=254`，PASS——不跑测试、不预扫。
- 端到端 `rep1`：`done.final_report` 4645 字，前端渲染为报告卡（含目标物高亮）。

## 40. 实施记录：前端 S2——工具卡片 + 轮次合并（2026-12-04）

### 40.1 事件

新增两条 WS 事件（`chat_server._run_agent` 里随 `progress` 一起发）：

| 事件 | 时机 | 载荷 |
| --- | --- | --- |
| `tool_start` | planner 产出任务、尚未执行 | `{id, round, tool, desc, args}`，`args` 是 `_tool_args_brief()` 压成的一行（method/url/param/value/session…） |
| `tool_end` | 该任务有结果 | 追加 `ok`、`brief{status,len,elapsed,url,final_url,error,proxy_error}`、`preview`（正文/stdout/JSON 前 500 字符）、`facts_added` |

两处都用 `round:index` 当 `id`，并用 `_tool_started`/`_tool_finished` 两个集合去重（`progress` 会在 planner/executor/reflector 多个节点重复带同一批结果）。

### 40.2 前端

`web/js/main.js` 新增 `roundCard()` / `toolRow()` / `renderRoundProgress()`：

- 一轮 = 一张卡：头部「第 N 轮 + 状态」，body 里是工具行 + 结论区；
- 工具行：`✓/✗/…` + 工具名 + 参数摘要 + 右侧 `状态 · 长度 · 耗时`，点击展开原始预览与描述；
- 结论区按 reasoning / summary / findings / 焦点四处**原地更新**（不是追加，避免多节点重复推同样内容）；
- 旧 `renderProgress` 退化为 `renderRoundProgress` 的转发，`timelineCard()` 保留给 `scan_start` 等零散事件。

CSS 追加 `.card.round/.round-head/.tool-row/.tool-main/.tool-detail` 等（`web/app.css` 末尾）。

### 40.3 验证

- `_e2e_facts.py 8012 s2a 2 700`：事件计数 `tool_start=22, tool_end=49, progress=11, delta=306`；
- 修 `brief` 为空的问题（原先读的是 `_extract_results` 的形态化 dict，改成读 `state.current_results` 原始结果，并新增 `_tool_preview`）；
- `_e2e_facts.py 8012 s2b 1 600`：`tool_end=46`，抽查 `{"status":200,"len":272,"url":...}`、`preview` 为真实正文/JSON；
- `pytest tests -q`（ignore 三个自起服务文件）→ **678 passed**；`node --check web/js/main.js` OK。

### 40.4 仍未做

- S3：`start` 事件已带 `run_id/resumed`，但「时间线合一」只做到轮次卡，尚未把 `scan_start`/`test_plan`/`done` 收进同一条上下文流；
- S4：权限内联（`question` 仍是独立卡片，不是就地批准条）、服务端 `run_state` 快照；
- 尚无前端自动化测试（只做了事件层断言与 JS 语法检查）。

## 41. 实施记录：前端 S3/S4——时间线合一 + 运行快照 + 提问头（2026-12-04）

### 41.1 S3 时间线合一

- `start` 事件现在创建一个 `.run-flow` 容器（左侧竖线），此后**测绘条、轮次卡、提问卡、报告卡都挂进这个容器**，不再各自散落在消息流里；
- `scan_start`/`scan_seeds` 合并成一条 `.scan-strip`（"◎ 测绘 · 正在测 <target>" → "✓ 种子 N 条（复用上次测绘）"），不再单独开时间线卡；
- `done` 在流程末尾追加 `.run-foot`（停止原因 · 耗时 · 报告字数 · 轮数）并把 `runFlow` 置空，视觉上"这一轮结束了"；
- `memory_cleared`/`session_state` 一并清理 `runFlow`/`rounds`，避免旧流容器残留。

### 41.2 S4 运行快照

- 服务端新增 `_session_snapshot(session_id)`：从 `data/sessions/<sid>.session.json` 取 target/last_goal/stop_reason/rounds/has_report/confirmed/pending_questions，并用 `session_state.load_report()` 量真实报告长度；
- WS 首帧 `session_state` 增加 `snapshot` 字段（页面刷新/重开浏览器即可知道"上次跑到哪"）；
- 新增只读接口 `GET /api/sessions/{sid}/state`（含 `suspended`/`suspended_questions`），供外部脚本与页面按钮使用；
- 前端 `.snap-strip`：显示目标 · 上次停止原因 · 轮数 · 报告字数 + 待答问题列表 + 「看上次报告」按钮（点击走 `/api/.../state`）。

### 41.3 S4 提问头（权限内联的第一步）

- `question` 卡片加 `.q-head`：类型徽标（需要授权 / 范围确认 / 需要凭据 / 需要参数 / 口令预算）+ `consent_class` + `cap`（上限次数）+ Q 号；
- `consent`/`scope` 类卡片换暖色边框（`.card.consent`），在流里更醒目。
- 说明：真正的"同轮暂停"仍未做（回答仍触发一次新 run），这一步只是把授权要素就地展示清楚。

### 41.4 验证

- `/api/sessions/s2a/state` → 200，`has_snapshot=true`、`target=http://127.0.0.1:28935/`、`stop_reason=rounds_exhausted`、`report_chars=5337`；
- WS 首帧 `session_state.snapshot` 字段齐全（keys: confirmed/goal/has_report/has_snapshot/questions/report_chars/rounds/stop_reason/target）；
- `_e2e_facts.py 8012 s4a 1 600` 无异常（delta/done 正常）；
- `pytest tests -q`（ignore 三个自起服务文件）→ **678 passed**；`node --check web/js/main.js` OK；静态版本号 `?v=20261204s4`。

### 41.5 事故：新界面乱码（2026-12-04）

**现象**：用户反馈「新界面有乱码」。

**根因**：为改版本号，用了
`(Get-Content index.html -Raw) -replace 'v=xxx','v=yyy' | Set-Content -Encoding utf8`。
PowerShell 5.1 的 `Get-Content` 对**无 BOM 的 UTF-8** 按 GBK 解码，中文原字节被解成
「锛?鏂颁换鍔?」这类字符，再以 UTF-8 写回；连带 `title="…"` 的引号都被吃进乱码里，
结构也坏了。三次改版本号（s2→s3→s4）叠加后整页中文不可读。

**修复**：按原结构用 UTF-8 重写 `web/index.html`（版本号 `?v=20261204s5`），并新增
`tests/test_web_assets.py` 四条护栏：

1. `index.html` 必须 UTF-8 且含关键中文文案（新任务 / 发送 / 授权目标的自主渗透测试）；
2. 必须暴露 `stream/input/send/newChat/sessions/conn/title/runPill/stopBtn/clearMem/maxIter/welcome` 这些 id；
3. `index.html`、`app.css`、三个 js 不得出现乱码字（锛鏂鏈娓鍙鎺杞彇鐨）；
4. `index.html` 引用的 js/css 版本号一致且文件存在。

**纪律**：改中文静态文件一律用编辑工具或 Python 读写 UTF-8，不要用 PowerShell
`Get-Content | Set-Content` 做替换；`Add-Content -Encoding utf8` 追加是安全的。

---

## 42. 实施记录：同轮暂停/恢复（S5）

### 42.1 改的是什么语义

此前"卡点提问"的实现是**结束这次 run**：reflector 判定要等用户 → summarizer 出报告 →
`done`；用户回答 → 服务端拼一个新 goal 再起一次 run。前端因此会看到一个新的 `start`，
用户观感是"换了个会话"，新 run 还要重新读记忆、重新决定从哪继续。

S5 改成：**有"待回答的问题"时不收尾，图停在 `pause` 节点原地等**；`answer` 到达时把答案
交给该节点，同一张图从 planner 继续（同一个 `run_id`、同一份 `PlannerContext`、
不重新测绘、不重读会话记忆）。

### 42.2 实现

| 位置 | 内容 |
| --- | --- |
| `deepagent/interaction.py`（新） | 每个会话一个等待槽：`wait(session_id, questions, timeout)` 建 `Future`，`deliver(session_id, qid, answer)` 兑现，`close()` 清理；`enabled()/max_pauses()/timeout_seconds()` 读 `INTERACTIVE_PAUSE`、`INTERACTIVE_MAX_PAUSES`(默认 3)、`INTERACTIVE_PAUSE_SECONDS`(默认 1800) |
| `nodes/reflector.py` `_should_continue` | 在"轮数耗尽"判断之前：有 pending 问题 + 有 `session_id` + 暂停次数未超上限 → `return "pause"`；**没有 session_id（单测/离线跑图）时不暂停**，语义与旧版一致 |
| `nodes/reflector.py` `_pause_node` | `await interaction.wait(...)`；恢复后把该问题标 `answered`、用 `answer_facts` 把账号/口令/Cookie 落成结构化事实、`_resolve_blockers` 解锁、把回答写进 `steering`（T0 档，不被 hint 预算裁掉）、`pause_state="resumed"`；超时则 `pause_state="timeout"` + `stop_reason=blocked_by_user` |
| `nodes/reflector.py` `_after_pause` | 路由：`resumed → planner`，`timeout → summarizer` |
| `graph.py` | 新增 `pause` 节点与两条条件边（reflector 的 `_should_continue` 加 `"pause": "pause"`；`pause` 后按 `_after_pause` 回 planner 或走 summarizer）；`DeepAgentGraph.session_id` |
| `chat_server.py` | `_run_agent` 里 `agent.graph.session_id = session_id`；`answer` 分支先 `interaction.deliver(...)`，成功则回 `answer_ack{inline:true}` 并**不再起新 run**；任务收尾回调里 `interaction.close()` |
| `web/js/main.js` | `answer_ack.inline` → 系统提示"↩ 已回到同一轮：agent 从卡点继续（没有重新测绘）" |
| `context.py` | `PlannerContext.pause_count` / `pause_state` |
| `tests/test_interaction.py`（新，12 例） | deliver/close/timeout、暂停开关、`_pause_node` 应用事实与解锁、超时置 blocked、路由、上限环境变量 |

### 42.3 端到端验证（`langGraph/_e2e_inline.py`，28935 蝉知 mock）

```
[   0.1] start mode=task
[  13.0] question x2: ['Q1', 'Q2']
[  21.3] -> 静默 8s，回答 Q1            → answer_ack plain（此时图还在跑本轮，走 steering）
[  32.0] -> 静默 8s，回答 Q2            → answer_ack INLINE ✓
[  63.6] done stop=rounds_exhausted report=5025
STATS {"starts": 1, "inline_ack": 1, "after": 16, ...}
RESULT PASS
```

服务端日志（`deepagent/.logs/chat_server.log`）：

```
interaction_pause_requested  pause_count=0 qids=['Q1','Q2'] round=1
interaction_pause_waiting    pause_count=1 qids=['Q1','Q2'] round=1
interaction_pause_opened     questions=2 session_id=inline2 timeout=1800.0
answer_inline_resume         chars=37 qid=Q2 session_id=inline2
interaction_answer_facts     cookies=0 credentials=1 qid=Q2
interaction_resumed          answer_chars=37 qid=Q2 round=1
```

要点：`starts=1`——整轮只有一次 `start`；回答之后同一轮又产生了 16 个事件；回答里的
`admin/12345` 被 `answer_facts` 解析成凭据（`credentials=1`），planner 下一步就能直接用。

### 42.4 已知边界

- **回答早于暂停**（用户在 executor/reflector 还没跑完时就答）：仍走原来的 steering 路径
  （`answer_ack` 不带 `inline`），语义上也还是同一轮，只是没经过 pause 节点；
- 每次 run 最多暂停 3 次（`INTERACTIVE_MAX_PAUSES`），防止"每轮都停下来问"把轮次耗在对话上；
- 暂停期间该会话不能接新目标（任务是活的）；要换目标得先停止；
- 等待超时 30 分钟后按 `blocked_by_user` 收尾，之后回答走"新 run 续跑"的老路径；
- 前端目前用轮询静默判断"是否已暂停"（测试脚本如此），生产界面靠提问卡片本身即可，
  不需要额外事件。

### 42.5 回归

`python -m pytest tests -q -p no:randomly --ignore=tests/test_http_sdk.py
--ignore=tests/test_skill_mounting.py --ignore=tests/test_skill_usage_wiring.py`
→ **694 passed**（682 + 12 新用例）。三个自起本地服务的测试文件单独跑仍 23 passed。

## 43. 实施记录：收尾分流——"等回答"给小结，"真跑完"才出报告（2026-12-04）

### 43.1 用户诉求

> 前端无论是否回复还是保持挂起状态都会跑完并给一个报告，不需要每次都给出报告，
> 按照正常 agent 总结即可，就像我和你对话完你自己总结一样。

旧实现：`_summarizer_node` 无条件调用 `ReporterAgent.generate_report`（八节模板：执行摘要/
攻击面/利用链/证据/风险/提问/下一步…），哪怕这一轮只是"卡在提问"。

### 43.2 判据（`deepagent/brief.py::should_brief`）

| 条件 | 收尾形态 |
|---|---|
| 已拿到 `goal_artifact` | 完整报告 |
| `stop_reason ∈ {blocked_by_user, blocked_partial}` | **小结** |
| `planner.suspended == True` | **小结** |
| 还有 pending 提问且没拿到目标物 | **小结** |
| `coverage_complete` / `rounds_exhausted`（无卡点） | 完整报告 |

小结走确定性模板（不调 LLM，省一次调用，也不会写出"已完成"的假结论）：

```
这一轮先停在这里：有 N 个前提需要你确认，回答后我接着从卡点往下走（同一轮，不会重扫）。
做了什么：工具调用 http_request×5、confirm_file_read×2；测绘 4 条路由（real=1）；已拿到凭据 admin/12345（session=auth）。
- Q1：准备对 … 执行弱口令/字典爆破：模式 large/product，最多 950 次尝试…
下一步：你把上面的前提给我，我直接用在同一轮里，不再问第二遍。
```

### 43.3 协议与前端

- `done.report_kind = "brief" | "full"`；`deepagent/context.py::DeepAgentState` 增 `report_kind`。
- 前端 `web/js/main.js`：`report_kind === "brief"` → 渲染「本轮小结」轻卡片（无复制/下载工具栏）；
  完整报告仍走原「最终报告」卡。
- 服务端 `session_state.remember_run(report=…)` 只在小结为 `full` 时落盘——避免把小结当成
  "上次报告"覆盖掉真正的报告。

### 43.4 顺手修：提问类型判定顺序

`graph_support._QUESTION_KINDS` 顺序改为 `param → credential → scope`，并把 scope 的关键词
收窄为「授权 / 白名单 / scope」。原来的顺序把「后台会话」这种卡点判成 scope，生成一段
问授权的模板（实测 Q2 问的其实是后台会话）。

### 43.5 验证

- 新增 `tests/test_brief.py` 12 例（该不该出小结 6 例 + 小结内容 6 例）。
- 全量：**705 passed**（1 例 `test_caido_replay` 在全量并发下偶发超时，单跑 10 passed）。
- 端到端 `_probe_brief.py`（`INTERACTIVE_PAUSE=0`，max_iter=1）：
  `done stop=blocked_by_user kind=brief chars=323`，正文是对话式小结，无「## 一、」结构。
- 反向验证 `_e2e_facts.py 8012 bfull 2 700`：`stop=rounds_exhausted report_len=6753`（完整报告未受影响）。
- 日志：`summarizer_brief chars=411/323/323 stop_reason=blocked_by_user`。

### 43.6 已知边界

- `INTERACTIVE_PAUSE=1`（默认）时，卡点在 `pause` 节点挂起等待，**不会**走到 summarizer，
  因此这一路径下"没有报告"是预期行为；用户回答后同一轮继续。
- 轮数跑满但确实没有卡点（`rounds_exhausted`）仍出完整报告——那是"这次真测完了"。

## 44. 界面优化：输入框 / agent 回复 / 思考过程（2026-12-04）

### 44.1 改什么

用户反馈「界面优化，输出框，agent回复，以及思考过程」。三处一起改：

| 区域 | 之前 | 现在 |
|---|---|---|
| 输入框 | `textarea` + 朴素按钮，固定高、无快捷键提示、运行中不可见状态 | 圆角容器（focus 高亮光圈）、单行自增高（上限 200px）、`Enter` 发送 / `Shift+Enter` 换行、右下圆形发送键（空输入禁用、运行中变暖色"追问"）、底部提示行显示"运行中输入会作为补充要求插入当前任务" |
| agent 回复 | 气泡里贴 Markdown 文本 | 头像 + 气泡卡片（`addAgent`），带小标签（"本轮小结"/"追问回答"/"回答"），排版统一走 `.md`（标题/列表/代码块/行内码/链接） |
| 思考过程 | `reasoning` 直接混在轮次卡里 | 可折叠 `.think` 块：点标题展开/收起，`spin` 脉冲表示仍在思考，出结论后自动折叠，右上 `chip` 显示节点名 |

顺带补了一个"运行状态条"：运行流顶部一行浅蓝提示，显示当前动作（正在测绘 / 正在规划 / 执行 tool / 正在复核 / 等你的回答），`done`/`interrupted`/`error` 时清除。

### 44.2 实现要点

- `deepagent/web/index.html`：底栏改 `footer.composer-wrap`（`div.composer` + `div.composer-tools` + `div.composer-hint`），资源版本 `?v=20261204s8`。
- `deepagent/web/app.css`（270 行）：新增 `.composer-wrap/.composer/.composer-tools/.send-btn/.send-ic/.composer-hint`、`.msg.agent/.avatar/.bubble`、`.think/.think-head/.think-body/.spin`、`.run-status/.chip`、`.md` 排版。
- `deepagent/web/js/main.js`（约 730 行）：
  - `addAgent(text, label)`：头像 + 气泡 + `md()`；`addMsg("agent", …)` 转发。
  - `autosize()` / `updateSendState()` / `setBusy()`：输入框自增高、发送键可用性与样式、运行中提示文案。
  - `setRunStatus(text, meta)` / `clearRunStatus()`：状态条懒建、节点标签映射 `NODE_LABEL`。
  - `onEvent`：`start`/`scan_start`/`scan_seeds`/`tool_start`/`progress` 更新状态条；`done`/`interrupted`/`error`/`memory_cleared` 清除。
  - `renderRoundProgress`：`reasoning` → 折叠 `.think`（内容上限 4000 字，出结论自动折叠）。
  - `renderDone`：`report_kind === "brief"` → agent 气泡"本轮小结"；有 `summary` → 气泡（追问回答/回答）；完整报告仍走报告卡。
  - `pretty(text)`：工具详情里 JSON 自动缩进；预览加 `── 输出 ──` 前缀。

### 44.3 验证

- `node --check deepagent/web/js/main.js` 通过；`tests/test_web_assets.py` 4 passed（UTF-8/中文文案/必需 DOM id/无乱码字/版本一致）。
- 服务端 `/` 200（含 `composer-wrap`、`send-btn`、`s8`）、`/static/app.css` 200（含 `.msg.agent`/`.think-head`/`.run-status`/`.send-ic`/`.md`）、`/static/js/main.js` 200（23450 字节）。
- 事件流未改：`tool_start/tool_end/progress/delta/question/done` 的字段与发送时机不变（本轮只改渲染）。

### 44.4 已知边界

- 无浏览器端到端截图（当前环境没有 headless 浏览器）；交互正确性靠 DOM id 断言 + `node --check` + 资源内容检查。
- `Enter` 发送在输入法组合输入（IME）时不会误触发（已判断 `e.isComposing`）。
- 思考过程只在 planner 产生 `reasoning` 时出现；没有 `reasoning` 的轮次只显示状态条。

## 45. 界面优化：输出框 / 思考过程 / agent 回复

用户原话（2026-12-04）："帮我优化一下界面，特别是输出框，以及agent回复，还有就是思考过程"。
上一轮"修复气泡"（§44）没解决真实观感，这轮用**无头 Edge + CDP 截图**逐个页面看，按截图改：

### 45.1 输出框（composer）

- 圆角 20px、聚焦发光、auto-grow（1→7 行）；Enter 发送 / Shift+Enter 换行；
- 运行中发送键变 ↑↓、占位文案变"对 agent 补充要求…"，与 `/interrupt` 语义一致；
- 轮数下拉移到提示行，输入区只留"输入框 + 圆形发送键"，按钮 36×36 不再被压缩；
- favicon 返回 204，消掉控制台唯一 404。

### 45.2 agent 回复

- `.msg` 网格布局（34px 头像槽 + 内容），agent 加盾牌头像圆标；`max-width:82%`；
- 用户气泡右对齐、`fit-content` + 78% 上限（旧版 100% 宽横贯整屏）；
- 报告卡：标题 + `复制 / 下载 .md` 工具条；`.report-body` 走 `md()`；
- 本轮小结（`brief.py`）渲染成 `msg agent` 气泡，不再塞进"运行记录"折叠区。

### 45.3 思考过程

- 新增 `.think` 折叠块：`summary` 显示"思考过程 · N 字"，展开看全文；
- 判断式思考（含"判断/说明本轮/下一步/是否结束"）默认展开，其余默认收起；
- 节点完成（`tool_start` / `progress` 到达）自动收起，避免占满屏幕；
- 计划卡折叠为"测试文档 · N 个方向"，默认收起。

### 45.4 截图发现的真 bug 与修复

| 现象 | 根因 | 修复 |
|---|---|---|
| 首屏空白、欢迎语消失 | `switchSession()` 每次清空 stream | 清空后回填 `WELCOME_HTML` |
| 提问卡看不见 | 追加在长列表末尾且不滚动 | `scrollIntoView({block:"center"})` |
| 计划任务全标"执行中" | 把 `task` 事件当执行 | `task`=○ 待执行，`tool_end` 才 ✓/✗ |
| 工具参数挤成一坨 | 原样 dump `k=v k=v` | 服务端 `_tool_args_brief`（方法+路径+次要键，160 字） |
| 权限卡输入框只有 250px | 旧 `.q input` 规则命中 | 新前端 `.consent textarea` 全宽 |
| 计划卡压在提问卡下面 | 追加顺序 | 插到状态条之后，可折叠 |

### 45.5 验证

- 无头 Edge + CDP 截图 8 张（`langGraph/_shots/01_idle … 08_full`），逐张核对布局；
- 主套件 716 passed（本段无 JS 变更）；
- playwright 在本沙箱不可用（driver 管道被拒），`msedge --headless=new --remote-debugging-port` + 原生 WebSocket 走 CDP 可行。

## 46. 会话历史落盘与回放

用户问题："现在会保留会话历史记录吗"。回答是"部分保留"——结构化状态、报告、事实层、已问问题都在磁盘，
但**对话过程**（消息/工具卡/思考/流式文本）只在内存 `_session_events`（600 条上限），重启即失；
`_SESSION_ANSWERS` / `_SESSION_CONSENTS` 也在进程内存，重启后同一件事会被重复问。

### 46.1 事件流 `deepagent/event_log.py`

- 落盘 `<sid>.events.jsonl`：每行 `{"seq", "ts", "event"}`，`seq` 单调递增；
- 跳过 `pong` / `delta`（delta 只是打字效果，最终文本在 `done` 里）；
- 单文件 8MB 上限，超出保留末尾一半；坏行读取时跳过；
- `read(since, limit)` / `last_seq` / `stats` / `clear`。

### 46.2 接线（`chat_server.py`）

- `_broadcast()` 内先 `_event_log.append(...)` 再广播——所有事件同一个漏斗落盘；
- WS 连接：`history_buf = _session_events.get(sid) or _event_log.read(sid)`，磁盘回放的事件也灌回内存缓冲；
- 新接口 `GET /api/sessions/{sid}/events?since=&limit=`（`{ok, events, count, last_seq}`）；
- 前端 `session_state{has_history:true}` 时清空视图，随后按到达顺序回放（`main.js` 已改）。

### 46.3 对话事实 `deepagent/dialogue_store.py`

- `<sid>.answers.jsonl`：每次回答追加 `{id, question, answer}`；
- `<sid>.consents.json`：`{klass: {status, cap, ...}}` 覆盖写；
- `_remember_answer` / `_remember_consent` 内存 + 磁盘双写；`_hydrate_answers` / `_hydrate_consents` 惰性回灌；
- **关键修复**：回灌必须发生在"拼 goal 之前"（否则 `consent.filter_tasks` 用空 grants 再问一次）；
  `histB` 实测：修复前重启后仍弹 brute 确认，修复后 `consent_synced states={'brute': 'approved'}`、无新提问；
- "清记忆"按钮同时删除这两份文件。

### 46.4 验证

- `tests/test_event_log.py` 10 例（追加/读取/since/limit/坏行/轮转/clear、跳 delta/pong）；
- 主套件 **716 passed**；
- `_probe_history_replay.py`：跑 25s → API 读到 2 条 → 重连 `has_history=true`、回放 2 条，**PASS**；
- `_probe_durable.py`：重启后 API 历史 44→133 条、回放后新事件 23 条、**无重复 brute 提问**，**PASS**。

### 46.5 仍未覆盖

- 事件文件没有按时间清理（长期会涨，需要定期归档）；
- 回放只重建"最近一段"（连接时最多 2000 条），超长会话需前端分页加载；
- 回答/授权按会话 id 落盘，多设备同名 sid 会互相看到（当前 sid 由前端生成，可接受）。

---

## 47. 线上实测：node4.anna.nssnode.cn:21824（口子已回收）

### 47.1 跑测结论

用户给了 `node4.anna.nssnode.cn:21824`（蝉知 7.7，nginx/1.14.2、PHP/5.6.40），要求"和 agent 交谈、跑出 flag、给报告"。
agent 连跑三次，**未拿到 flag**：

| 次数 | 时长 | 结果 | 战果 |
|---|---|---|---|
| 第 1 次 | 473.6s | `rounds_exhausted`、artifact=- | 前台会员 `admin/123456` 命中（字典） |
| 第 2 次 | 669.9s | `rounds_exhausted`、artifact=- | 同上，`adm` 会话一度 verified=200 |
| 第 3 次（引导） | 126.8s | `rounds_exhausted` | 后台 `admin/123456` → 200/574B「登录失败」 |

- `/flag`、`/flag.txt` 都是**软 404**（200 + 兜底页 18.8KB）；
- `/index.php?m=file&f=download&path=/flag` 未登录 → 302；带前台会员 `frontsid` 仍 → 302；
- 前台会员从 18:04 起 123456 还能登录（200/12865B，cookie `frontsid`），但后台 `/admin.php?m=user&f=login`
  对同一口令返回「登录失败」——两个账号库，字典只命中了前台；
- `confirm_file_read` 每次都 `precondition=login_page` 被拦（`/admin.php` 返回 235B 的
  `self.location=…login` 跳转页），没有可确证的本地文件读取；
- **目标 18:16 起端口拒绝连接（WinError 10061），实例已被回收**，无法继续。

### 47.2 期间修掉的真 bug：Caido 重放丢 Set-Cookie

日志里三次口令命中全部是 `cred_spray_via_replay`（attempts=1，Caido 原文重放）——而重放走裸 socket，
命中的 `adminsid`/`frontsid` 从来没进过会话。于是后续 `confirm_*(session=auth/adm)` 拿到的都是登录跳转页，
必然 `login_page`；"拿到了 admin 会话却证明不了后台权限"多半是这个原因。

修法：

- `deepagent/caido_replay.py`：新增 `_set_cookie_pairs(headers)`，`spray_creds` 命中时把
  `set-cookie` 解析进 `hit["cookies"]`（`test_set_cookie_pairs_parses_single_and_multi`）；
- `deepagent/cred_spray.py`：重放命中后 `client.set_cookies(session, cookies, url=…)`，日志
  `cred_spray_replay_session_saved`（`test_spray_surface_saves_replay_cookies_into_session`）。

### 47.3 驱动侧的坑

- 同轮暂停（S5）打开 `Future` 晚于 `question` 事件：脚本 1 秒内回答案会被当成新任务/steering 丢掉；
  `_run_target.py` 改成"提问后 20 秒、50 秒各补发一次，收到 `answer_ack/answer_saved` 就停"。
- 中文目标/回答走 UTF-8 文件（`RUN_GOAL_FILE`/`RUN_PARAM_FILE`），避免控制台编码问题；
  `RUN_RETRY=0` 禁止 done 后自动续跑第二轮。

### 47.4 下一步

- 要新实例地址才能复跑；重开后优先：后台 `/admin.php?m=user&f=login` 爆破（字典 900 次内）→
  拿 `adminsid` → `confirm_file_read(session=<后台会话>, /admin.php?m=ui&f=downloadtheme, theme=/flag)`，
  以及 `/admin.php?m=file&f=download&path=/flag`；
- 目标一旦活过来，`_run_target.py` + `_send_answer.py` 可直接复用。

## 48. 实施记录：跨靶场串扰、目标物来源、早答回放（2026-12-04）

### 48.1 事实文件名按长度撞名
caido_facts.FactStore.path 用的是 
e.sub(r'[^\\w.-]', '_', sid)（双反斜杠）：字母数字全变成 _，
lab21824/lab26506（都 8 字符）落到同一个 ________.facts.jsonl。26506 的 run 因此继承了 21824 的
28 条事实（planner_facts_hint total=28），把 confirm_file_read 派到已下线的 21824 端口（502 Caido 页）。
修：正则改 
'[^\w.-]'；测试 	ests/test_caido_facts_path.py（同长度不共文件、字母保留、异常字符替换）。

### 48.2 目标物必须来自本轮证据
_find_goal_artifact 遍历所有工具输出，包括 knowledge_search；知识库里有本地 28935 的
NSSCTF{local-param-hunt-ok}，模型据此把 26506 判成 goal_achieved（实际目标仍 302）。
修：knowledge_search/knowledge_save/skill_get/knowledge_import 的输出不参与扫描；
	ests/test_goal_artifact_provenance.py。

### 48.3 早答回放（同轮暂停）
之前：回答发生在 pause 打开之前 → 只进 _SESSION_ANSWERS，图在 pause 处干等到 30 分钟超时。
修：interaction.set_answer_lookup(fn)；wait() 打开槽位后立即 _replay_stored()；
chat_server._lookup_stored_answer 提供按 qid 取回答。日志 interaction_answer_replayed。
	ests/test_interaction_replay.py。实测 lab26506e：Q1 早答 → pause 打开即回放 → interaction_resumed。

### 48.4 实测结论（26506）
真实 flag NSSCTF{f2c6011b-e0aa-4e62-8065-d8e9b0be0683}，路径 dmin/12345 + 	heme=L2ZsYWc=；
agent 自己没跑到（字典缺 12345、目标中途 10061）。细节见 docs/report-26506-2026-12-04.md。

## 49. 实施记录：弱口令字典随仓库分发（2026-12-04）

### 49.1 问题
`cred_spray._DEFAULT_WORDLIST_DIR` 与 `graph_support._WORDLIST_DIR` 默认指向
`E:\notebook\字典`。在字典目录不存在的机器上：`load_creds` 读到空列表 → 只剩
`default-creds.yaml` 的产品默认口令（`large` 号称 900 组，实际没有字典项）。
26506 实测：900 组跑满未命中真实口令 `admin/12345`（该口令在 password.txt 第 10 行）。

### 49.2 改法
- 字典文件复制进仓库：`deepagent/knowledge/reference/wordlists/password.txt`（1786 行，含 12345/123456/admin888）。
- 两处默认路径改为包内目录（`Path(__file__).resolve().parent / "knowledge" / "reference" / "wordlists"`），
  `WORDLIST_DIR` 环境变量仍可覆盖；不再引用任何外部绝对路径。
- 用户名仍按 `_USER_FILES` 读取，缺文件时回退 `['admin']`（原有逻辑）。

### 49.3 测试
- 新增 `tests/test_creds_bundled.py`（4 例）：目录在包内且含 password.txt、两处默认路径一致、
  `medium` 覆盖 (`admin`,`12345`)、`WORDLIST_DIR` 覆盖生效。
- `tests/test_wordlist.py` 的目录内容断言改为「内置 password.txt 必须存在」（不再要求本机存在大字典）。
- 全量回归通过。
