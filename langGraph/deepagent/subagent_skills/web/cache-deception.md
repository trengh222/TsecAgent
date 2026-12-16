---
name: cache-deception
description: Web 缓存欺骗：静态资源后缀/编码路径让认证页面被缓存并匿名读取
tools: http_request, http_surface, response_diff
keywords: 缓存欺骗, cache deception, 缓存键, Cache-Control, X-Original-URL, 静态缓存
---

# Web 缓存欺骗

1. 找出返回敏感内容的认证页面（账户、订单、后台接口），确认其是否经过 CDN/反向代理缓存。
2. 在原始路径后追加静态扩展（`.css`、`.js`、`.png`）或路径参数/编码变体（`%3b`、`;.css`）访问，观察响应与缓存头。
3. 以匿名会话再次请求同一 URL，若拿到此前登录用户的页面内容，则为强证据；注意区分普通缓存与用户私有缓存。
4. 用 `response_diff` 对比匿名/认证、基线/变体；避免对目标造成高流量。
5. 产出：缓存键差异、可复现 URL、被缓存内容摘要与缓存头。
