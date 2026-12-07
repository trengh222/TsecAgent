# 认证面测绘（Auth Surface）· 先证明能不能进，再决定要不要打

> 适用信号：A07 身份认证失败、后台/会员登录、验证码、密码重置、注册、SSO。
> 来源：方法论改编自 galact-Skills `hunt-auth-bypass` + `recognize-attack-surface` 的
> C/D 类清单（见 NOTICE-galact.txt），并结合本仓库靶场实测重写。

## 第 1 步：枚举认证入口（一次列全，别一次试一个）

- 后台：`/admin` `/admin.php` `/admin/index/login.html` `/manage` `/system`
- 会员：`/member/login` `/user/login` `?m=member&c=index&a=login`
- 接口旁路：`/api/login` `/wap` `/mobile` `/app` `?a=ajax_login`（前端专属接口常漏校验）
- 注册/找回：`/member/register` `/findpwd` `/reset` `?a=forget`
- 安装/重装：`/install/` `/install/index.php`（可重装 = 直接改管理员密码）
- 判真入口：返回 200 且正文含 `<form` 或 `input name=username|password|captcha`；
  只有几十字节纯 JS 跳转的**不是**入口，要用 POST 验证，不要提前排除。

## 第 2 步：验证码机制三实验（决定整条链是否可行）

先发一次 `GET ?a=captcha` 或确认页面里验证码来源，再按顺序做，**每步只变一个条件**：

- **E1 复用**：同一 session 用同一验证码连提两次（密码故意错）。
  两次都返回"验证码错误"→ 校验在凭据之前且一次性；
  第二次返回"密码错误" → 验证码被复用前的判断绕过，可按固定码试口令。
- **E2 绑定**：换一个 session（新 cookie）用旧验证码提交。
  通过 → 验证码与 session 未绑定（绕过）。
- **E3 前置**：直接 POST 登录接口，**不带** `captcha` 字段。
  返回"密码错误" → 服务端根本没校验验证码（绕过）；
  返回"验证码错误"且无 captcha 字段 → 服务端用会话里的值，回到 E1 结论。
- **E4 空值**：`captcha=`、`captcha=0`、`captcha=null`、`captcha[]=1`。
  若进入"密码错误"分支 → 空值绕过。

> 判据：**响应文案差异本身就是漏洞**。"验证码不正确"vs"密码错误"vs"用户不存在" =
> 可枚举账号 + 可把爆破拆成两步（先过验证码再撞库）。

## 第 3 步：封死判定（省下轮次）

同时满足下列三条 → 直接给结构化结论 `auth_surface = sealed`，把方向切走：

1. 验证码先于凭据校验，且 E1-E4 全不通过；
2. 无默认口令（`admin/admin`、`admin/123456`、站点名+年份 等 ≤5 组，仅授权目标）；
3. 注册/找回/安装重装均不可用（或需要管理员已登录）。

结论必须带证据：请求、返回码/长度、响应文案差异。不要用"试不出来"当结论。

## 第 4 步：认证后的下一跳（预置，不要现场想）

一旦拿到会话或管理员权限，按顺序：
模板编辑/主题上传 → getshell；数据库备份导出 → 写文件；后台 SQL 执行 → 读库；
附件上传白名单绕过；插件/模块安装写文件。先确认"能写哪个目录、Web 能否访问"再选链。

## 第 5 步：不需要登录也能碰的后台面

- 后台接口未授权访问：直接请求 `/admin/index.php?a=xxx` 看是否 200（很多系统只在前端拦）
- 越权：换 `uid`/`id`/`role` 参数；cookie 里 `role=1`
- 会话：JWT `alg=none`、弱密钥、固定 sessionid
- 备份/源码/日志：`.git`、`www.zip`、`/runtime/log`、`/data/backup`

## 输出模板

```
A07 认证面测绘：
- 入口：<URL>（200/长度/form=yes|no）
- 验证码：E1=复用|一次性 E2=绑定|未绑定 E3=服务端校验|仅前端 E4=空值绕过|否
- 判据：<响应文案差异原文>
- 结论：sealed | bypassable(路径) | exploitable(需要什么)
- 下一步：<一个具体动作>
```

## 附：可执行块（块级加载器按 ``` payload id= 直接注入）

```payload id=auth-captcha-refresh
call: http_request(method="GET", url="/admin/index/login.html", session="auth") → 取 Set-Cookie 与 name="code" 的 value
call: http_request(method="POST", url="/admin/index/login.html", session="auth", data={"username":"admin","password":"admin","code":"<上一步的 value>","dosubmit":""})
1) GET 登录页 → 保存 Cookie(PHPSESSID) 与页面里 name="code" value="..." 的原值（部分 CMS 把验证码答案直接渲染进 HTML）
2) 同一会话 POST：username=admin&password=admin&code=<原值>&dosubmit=
> oracle: 返回从「验证码不正确」变为「用户名或密码错误 / 密码格式错误」⇒ 验证码每次 GET 可读、可直接复用，不构成防护
```

```payload id=auth-cred-confirm
call: http_fuzz(url="/admin/index/login.html", param="password", payloads=["admin","123456","admin888"], body_type="data", oracle="diff", session="auth", extra={"username":"admin","code":"<每次重新 GET 的原值>","dosubmit":""})
固定 username=admin，每次重新 GET 取新 code 再 POST，密码候选 <=5 个（admin / 123456 / admin888 …），失败即换，间隔 >=1s
> oracle: 302 跳后台 / 出现后台菜单 / Set-Cookie 新增管理员会话
> false-positive: WAF 拦截页、统一 200 错误页、验证码失败提示
```
