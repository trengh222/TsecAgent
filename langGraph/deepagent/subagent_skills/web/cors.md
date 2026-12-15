---
name: cors
description: CORS 配置不当：反射 Origin、带凭据通配、信任任意子域
tools: http_request, response_diff
keywords: CORS, 跨域, Origin, ACAO, 预检
---

# CORS 审计

1. 用带 `Origin: https://evil.example` 与不带 Origin 的两次请求对比响应头。
2. 关注 `Access-Control-Allow-Origin` 是否原样反射 Origin、`Access-Control-Allow-Credentials: true` 是否同时出现。
3. 换一个无关 Origin 再发一次，确认反射与输入一致而不是固定白名单。
4. 证据必须包含两次请求的响应头原文；敏感数据接口+cookie 会话才有实际影响。
5. 产出：端点、Origin 值、响应头差异。
