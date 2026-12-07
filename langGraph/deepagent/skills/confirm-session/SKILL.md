---
id: confirm-session
title: 确认会话是否真的进了后台
when:
  gaps: [session_unverified, auth_missing]
  kinds: [prereq, credential]
  texts: [后台, 会话, Cookie, 登录, session, 认证]
inputs: [url, session]
tools: [verify_session, enumerate_actions]
success: 回访后台页 200 且不含登录表单；或 301/302 跳到非登录页
fallback: [http_request]
cost: 2-4 次请求
consent: none
steps:
  - tool: verify_session
    args: {url: "{url}", session: "{session}"}
  - tool: enumerate_actions
    args: {url: "{url}", session: "{session}"}
    optional: true
---
## 何时用

拿到一组口令命中（301/302）后，模型常因为"响应里没有 Set-Cookie"就判定登录失败，转去
试别的方向。实际很多 CMS 的登录跳转不带 Cookie、会话靠 302 后的 Set-Cookie 下发。

## 步骤

1. `verify_session(url=<命中时的登录 URL>, session=<命中用的 session>)`；
2. `verified=true` → 用该 session 直接 `enumerate_actions(url=<后台首页>)`，把动作入口列出来；
3. `verified=false` → 说明这个登录口没进去：换后台入口（`/admin.php`、`/manage/`）再试一次
   `verify_session`；仍然失败才判"凭据无效"，并在报告里写"回访确认失败"而不是"口令错误"。

## 判据

- 200 且正文无 password 输入框 → 已登录；301/302 且 Location 非 login → 已登录（跟随一次再确认）。
- 200 但正文是 `<script>self.location='...login'</script>` 壳页 → **没有**登录，别当成成功。
