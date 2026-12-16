---
name: host-header-injection
description: Host 头注入：密码重置链接投毒、缓存投毒、路由绕过与绝对 URL 生成
tools: http_request, response_diff
keywords: Host 头注入, host header, X-Forwarded-Host, 重置链接投毒, 密码重置投毒, 路由绕过
---

# Host 头注入

1. 找到会生成绝对 URL 的入口（密码重置、邮件验证、第三方回调、重定向、缓存页面）。
2. 在 `Host`、`X-Forwarded-Host`、`X-Forwarded-For`、`Forwarded` 等头里注入外部域名（如 `evil.example`）并对比基线响应。
3. 只把响应中出现注入域名且会影响链接/跳转/缓存键的情况记为强信号；避免把普通 400 误判为漏洞。
4. 若目标有缓存，验证带恶意 Host 的响应是否被缓存并被后续普通请求命中（配合 cache-deception）。
5. 产出：入口、注入头、响应 diff、外部域名出现位置与影响。
