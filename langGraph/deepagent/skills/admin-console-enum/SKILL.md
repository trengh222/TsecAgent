---
id: admin-console-enum
title: 后台控制台枚举（拿到会话后找可利用入口）
when:
  gaps: [entry_unknown, auth_session]
  kinds: [auth, enumerate]
  texts: [后台, admin, console, 控制台, 菜单, 功能点, 拿到会话, 权限]
inputs: [base_url, session]
tools: [enumerate_actions, http_surface, http_request]
success: 列出后台控制器/动作清单，并指出至少一个带参数的 GET/POST 入口
fallback: [http_surface]
cost: 1-4 次请求
consent: none
steps:
  - tool: http_request
    args: {url: "{base_url}/admin.php?m=admin&f=index", method: "GET", session: "{session}"}
  - tool: enumerate_actions
    args: {url: "{base_url}/admin.php?m=admin&f=index", session: "{session}"}
    optional: true
---
## 何时用

刚拿到后台会话，不知道该打哪个功能点时：先枚举后台控制器与动作，
再挑「带参数、会读文件/写文件/执行」的入口（`m=ui&f=downloadtheme`、
`m=file&f=*`、`m=template&f=*`、`m=wechat&f=*` 等）。

## 要点

- 枚举结果只当**候选**：每个入口都要靠 `confirm_*` 或差分确认，不能因为
  “页面能打开”就写成漏洞。
- 优先看 JS 里的 admin 路由表（`*.admin.js`）和 URL 里的 `m=`/`f=` 组合。
- 组件/插件列表接口（`m=system&f=*`）常暴露版本与可写目录，是链的下一步输入。
