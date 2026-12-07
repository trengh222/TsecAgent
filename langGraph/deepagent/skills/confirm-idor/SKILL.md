---
id: confirm-idor
title: 确证越权访问（换个 id 拿到别人的数据）
when:
  gaps: [idor_suspect]
  kinds: [db, file_read, other]
  texts: [越权, 越权访问, id=, 用户, 订单, uid, aid]
inputs: [url, session]
tools: [response_diff, http_request, enumerate_actions]
success: 换 id 后返回 200 且正文包含"不属于当前会话"的对象；换回自己的 id 恢复
fallback: [http_request]
cost: 3-6 次请求
consent: none
steps:
  - tool: enumerate_actions
    args: {url: "{url}", session: "{session}"}
  - tool: response_diff
    args: {url: "{url}", param: "id", session: "{session}", variants: "['1','2','100']"}
---
## 何时用

已经登录低权账号，页面用 `?id=`/`?uid=`/`?aid=` 取对象。判"越权"必须拿出**别人的对象**，
而不是"把 id 改成 1 得到 200"——很多站对不存在的 id 也返回 200 空模板。

## 步骤

1. 记下自己的对象 id 与其响应长度/关键字段；
2. 换成相邻 id（自己的 ±1、id=1、id=100），比较正文是否出现不同的用户名/订单号；
3. 做对照：换回自己的 id，确认响应回到原样；
4. 命中后记录：两个 URL、两个响应片段、`session`——报告里要能复现。

## 判据

- 出现他人字段且可重复 → confirmed；
- 只有长度变化、正文还是空模板 → 不算（多半是软404 或空对象）。
