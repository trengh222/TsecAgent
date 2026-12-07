---
id: enumerate-actions
title: 从后台/会员页抽出可打的动作入口
when:
  gaps: [action_unknown, session_unverified]
  kinds: [other, verify]
  texts: [入口, 菜单, 动作, admin.php, m=, f=, 功能, 后台]
inputs: [url, session]
tools: [enumerate_actions, response_diff]
success: 得到 ≥3 个带 query 参数的入口（m=/f=/id=），并挑出一个做参数矩阵
fallback: [http_request]
cost: 2-4 次请求
consent: none
steps:
  - tool: enumerate_actions
    args: {url: "{url}", session: "{session}"}
  - tool: response_diff
    args: {url: "{url}", param: "{param}", session: "{session}"}
    optional: true
---
## 何时用

已经进了后台、但不知道该打哪个功能页时。CMS 的菜单里通常就是 `?m=ui&f=downloadtheme`
这种"模块+功能"结构，抽出来比盲扫目录有效得多。

## 步骤

1. `enumerate_actions(url=<后台首页或当前页>, session=<会话>)`；
2. 从返回的 `actions` 里挑满足「带参数 + 功能名像下载/读取/编辑/导出/上传」的入口；
3. 对挑中的入口调 `response_diff`（见 `param-encoding-matrix`）先定参数形态，再深挖。

## 判据

- 返回 `count>=3` 才算抽到东西；`count==0` 时换一个页面（会员中心/个人资料）再抽。
- 前端渲染的菜单抽不到是正常的，此时改用 `flow_query` 看真实流量里走过哪些 `?m=&f=`。
