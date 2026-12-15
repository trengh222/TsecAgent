---
name: cache-poisoning
description: Web 缓存投毒与缓存欺骗：未键控头部、路径扩展缓存
tools: http_request, response_diff
keywords: 缓存投毒, 缓存欺骗, cache, X-Forwarded-Host, CDN, 缓存
---

# 缓存审计

1. 对同一 URL 发两次请求（第二次带不同 X-Forwarded-Host / X-Forwarded-For / 自定义头），看响应是否被缓存复用。
2. 关注 `Age` / `X-Cache` / `CF-Cache-Status` 等头的命中变化，以及缓存内容是否包含了未键控输入。
3. 用带扩展名的路径变体（如 `x.js`）测缓存规则是否会缓存敏感页面。
4. 证据：两次请求的缓存头与响应体差异；仅 200 不足以证明缓存投毒。
5. 产出：URL、头部变化、缓存头变化。
