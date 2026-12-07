# 攻击面测绘（Surface Mapping）· 先测绘再猜测

> 适用信号：一轮里 >30% 请求返回 404、目标是 CMS/框架站、只有一个入口可达、
> 参数化路由（`?m=&c=&a=`、`/index.php/x/y/z`）、大量路径靠"猜"。
> 来源：方法论改编自 galact-Skills `recognize-attack-surface`（见 NOTICE-galact.txt），
> 并结合本仓库靶场实测（YzmCMS 站 41% 请求 404）重写为可执行步骤。

## 第 0 步：路由语法归纳（每轮开头必做，只做一次）

不要直接猜路径，先回答"这个站的路由长什么样"：

1. 收集**已经 200** 的 URL（首页、robots.txt、sitemap.xml、任意成功请求）。
2. 抽出位置模板，归到下面某一族：
   - 查询路由：`/index.php?m=<module>&c=<controller>&a=<action>`
   - PATH_INFO：`/index.php/<module>/<controller>/<action>`
   - 伪静态：`/<module>/<controller>/<action>.html`
   - REST：`/api/v<int>/<resource>/<id>`
3. 之后的**所有** URL 必须由「模板 + 已见名字」实例化；语法族之外的路径一律不生成。

## 第 1 步：名字表（只替换一个位置，一次一变量）

- module：`admin` `member` `user` `search` `content` `link` `install` `api` `wap` `mobile` `pay` `order` `upload` `download` `tag` `comment` `vote` `guestbook`
- controller：`index` `init` `login` `register` `list` `lists` `show` `detail` `edit` `save` `upload` `del` `captcha` `ajax_login` `check` `verify`
- 从页面 `href/action/src`、JS 里的字符串、robots.txt 中**优先取真实名字**，再按同语法换位。

## 第 2 步：404 / 错误语义（最容易被浪费的信号）

- 记录每个 404 的：状态码、正文长度、正文文案、Server/框架头。判断是"框架级 404"（同一文案）还是"路由级 404"（文案随路径变化）。
- 若 404 文案里**回显了输入或非路径内容**（例：`module does not exist : 20351`，把端口当成模块名）→ 说明第一段路径被当作模块名解析：下一步直接试 `/index.php/<该值>/...`、`/<该值>/index.php?...`。
- 200 但正文与首页一致、或参数改了正文不变 → 参数被忽略（假路由），记为 dead，不要重复。
- **区分三态**：`403` = 存在但被拒（记为 surface，值得绕）；`302→login` = 存在但需认证（记为 auth surface）；`404` = 不存在。

## 第 3 步：死路由账本（硬规则）

- 键 = 「语法族 + 参数名集合」；同键**连续 2 轮**都 404 → 标 dead，写入禁止清单，之后不再生成该族 URL。
- dead 只针对"族"，不针对单个 URL：族内新参数名仍可试 1 次。
- 每轮开始先读禁止清单，命中就直接跳过，不要"再确认一次"。

## 第 4 步：信息增益计分（取代"执行成功"）

每轮结束给本轮记分，只认这四类新增：新验证的 URL、新参数名、新语法族、新证据（响应差异/报错/指纹）。
连续 2 轮 0 增益 → 强制换方向（继续在这个语法族上刷只会烧预算）。

## 第 5 步：surface → 注入点 → sink

对每个可控参数标注：位置（query / PATH_INFO / body / header / cookie / JSON 字段）、
类型（数字 / 字符串 / JSON / XML / 文件名 / URL / 模板）。
只有"参数值真的进入响应渲染、SQL 查询、文件系统或命令"才算到达 sink；
仅仅被回显（反射）不等于漏洞，记为假设并给出下一步验证动作。

## 反例（本仓库实测，别重复）

- 41% 请求 404 的根因：没有语法约束 + 没有死路由账本，Planner 每轮重新"猜"一遍已死路径。
- `/admin` 返回 200 但只有 199 字节纯 JS 跳转 → 不是真入口；真入口要靠表单/POST 验证。
- `/install/` 404 不代表装不了：换语法族（`/index.php/install/...`、`/install/index.php`）再确认一次才算 dead。

## 附：可执行块（块级加载器按 ``` payload id= 直接注入）

```payload id=surface-grammar
三类常见路由语法族（每族先各试 1 条，判定哪族成立）：
  query:    /index.php?m=member&c=index&a=login
  pathinfo: /index.php/member/index/login
  rewrite:  /member/index/login.html
> oracle: 同一功能在不同族下返回同一页面 ⇒ 该族成立；此后所有 URL 必须落在成立族内，禁止跨族凭空猜
```

```payload id=surface-404-semantics
403 → 路径存在但被拒绝（记录，换方法/换身份再试）
302 → 存在但需认证（加入认证面清单）
404 且文案回显片段（如 "module does not exist : X"）→ 把 X 当变量代回成立族模板
> oracle: 404 文案里出现用户可控片段 ⇒ 路由把该片段当作模块名解析
```
