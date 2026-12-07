# TsecAgent 实测报告：node4.anna.nssnode.cn:27835

- 日期：2026-11-26
- 目标：`http://node4.anna.nssnode.cn:27835/`（蝉知 CMS 7.7 / nginx 1.14.2 / PHP 5.6.40，软404站）
- 目标要求（用户 m03174）：用 TsecAgent 跑该靶场，尽量打通并给出结论。
- 最终结果：**TsecAgent 打通**，后台 `admin/12345` 登录成功，并通过
  `GET /admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc=` 读取 `/flag`，得到
  `NSSCTF{c102cd2e-1672-4063-b036-9415a3e09328}`。

## 一、结论

1. **手工链路与 TsecAgent 结果一致**：`admin/12345` 弱口令 → 后台会话 → `m=ui&f=downloadtheme`
   的 `theme` 参数（safe64 编码的绝对路径）任意文件读取 → `/flag`。
2. **TsecAgent 能执行用户给出的验证步骤**：在 goal 里写明「登录接口 + downloadtheme 的 theme 参数」
   两条已确认事实后，3 轮（约 123 秒）内完成登录、读取并确认 flag，Reflector 判定
   `level=confirmed`。
3. **TsecAgent 自身的探索能力有限**：无引导的两次 10 轮运行都没有发现 `downloadtheme` 参数；
   即使 steer 提示了 `downloadtheme`+safe64+`/flag`，模型仍把方法名幻觉成 `downloadtfile`，
   用 `file` 参数反复请求（全部 500）。**当前版本需要用户给出准确的端点/参数名，才能走到
   这类「参数名不像文件路径」的隐藏读接口。**

## 二、运行对比（同一目标、同一 8010 服务）

| 运行 | 会话 | 迭代 | 引导方式 | 结果 |
|---|---|---|---|---|
| 1 | live27835 | 10 | 无（只在提问时答 admin/12345） | `blocked_by_user`；一直用前台 `/index.php` 登录，未取得后台会话 |
| 2 | live27835b | 10 | 无（补「会话态」原则后） | `blocked_by_user`；round5 曾凭 adminsid 进入后台页面，但未探索 ui/theme 模块 |
| 3 | live27835c | 8 | steer 提示「登录用 /admin.php；枚举 m=ui；试 downloadtheme 的 theme 参数（safe64）」 | `blocked_by_user`；登录成功、抓到了 editTemplate/downloadTheme，但未给 theme 传参 |
| 4 | live27835e | 4 | steer 给出 4 步精确步骤 | `blocked_by_user`；把 downloadtheme 写成 downloadtfile，失败 |
| 5 | **live27835g** | **3** | **goal 内含两条用户已确认事实** | **成功：登录 301 + adminsid，downloadtheme 读 /flag，level=confirmed** |

第 3/4/5 轮均在 0–1 秒内复用预扫缓存（`scan_seeds n=296`），说明预扫缓存对新会话生效。

## 三、成功运行（live27835g）过程与证据

- 第 0 轮：按 goal 中的事实直接执行——
  - `POST http://node4.anna.nssnode.cn:27835/admin.php?m=user&f=login`
    body `account=admin&password=12345&referer=/admin.php`，`session='adminsid'`；
    响应 **301** + `Set-Cookie: adminsid=...`。
  - 同 session `GET /admin.php?m=admin&f=index` → 200 后台首页（页面含 `admin`/`退出`）。
- 第 1–2 轮：`GET /admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc=` →
  **200**，body `NSSCTF{c102cd2e-1672-4063-b036-9415a3e09328}`，len=45。Reflector 记为
  「任意文件读取确认」并写入 key_findings。
- 附带发现（非利用项）：
  - `theme=Li4vLi4vLi4vZXRjL3Bhc3N3ZA==`（`../../etc/passwd`）返回 200 但 body 为空；
  - `/.git/config` 回抓为 21390B 软404页面（含 `chanzhi7.7`），非真实 git 泄露；
  - `article` 数字 id 追加 `and 1=1/1=2` 响应长度一致，未见注入迹象。
- 最终报告：`langGraph/_done27835g.txt`（5087 字，八节结构）。

## 四、暴露的产品问题

1. **`stop_reason` 语义错误**：本次 goal 已达成（Reflector `level=confirmed`），但 done 事件仍是
   `blocked_by_user`。原因是 `_should_continue` 在轮数/覆盖度判断时把「存在待回答问题或 blocked
   场景」优先判为 blocked，未先检查 confirmed/goal_achieved；应在有 confirmed 且核心目标命中时
   返回 `goal_achieved`。
2. **LLM 对端点/参数的复述不稳定**：steering 文本里明确写了 `f=downloadtheme&theme=`，实际请求
   仍是 `f=downloadtfile&file=`（63 次出现）。建议在 steering 注入时同时生成一条「必须执行的
   任务」（服务端把用户步骤转成 http_request task 直接排入下一轮 executor），而不是只放在
   prompt 里让模型抄。
3. **后台登录发现链路仍依赖提示**：无引导时 TsecAgent 反复用前台 `/index.php` 登录。第 18 条
   「会话态」原则让第 2 轮起能用 adminsid 进入后台页面，但登录入口本身仍需要用户提示
   `/admin.php`。
4. **软404 判定仍有噪声**：报告的攻击面地图里 `GET /flag [200/0]` 等条目存在性不可信，
   虽然已标注「需回抓」，但会误导后续轮次。

## 五、复现命令

```powershell
cd langGraph
# 启动服务（新提示词）
python deepagent/chat_server.py --port 8010
# 成功运行（goal 内含两条已确认事实，3 轮）
$env:PYTHONIOENCODING='utf-8'
python _live27835g.py 3 live27835g
```

产物：`live27835.jsonl`（事件流）、`live27835g_console.log`（控制台）、`_done27835g.txt`
（最终报告）、`live27835_questions.md`（提问与回答记录）。

## 六、修复建议

- `_should_continue`：先判 `confirmed_vulns`/`goal_achieved`，再判 blocked/pending。
- `steer`/`answer` 通道增加「固定任务注入」能力：用户步骤 → `state.current_tasks` 前置，
  保证被执行而非仅作为提示词。
- known_chains 为蝉知 7.7 增加「后台 downloadtheme theme 参数任意文件读取」条目（前提：后台凭据），
  让无引导运行也能命中。
- 后台登录入口（`/admin.php?m=user&f=login`）写入 `target_brief` 的入口列表，减少前台/后台混淆。
