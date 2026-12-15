---
name: oauth
description: OAuth/OIDC 与认证流程：redirect_uri 校验、state 缺失、令牌泄露
tools: http_request, response_diff
keywords: OAuth, OIDC, redirect_uri, state, SSO, 回调, 授权码
---

# OAuth / 认证流程审计

1. 找登录、回调、授权、刷新令牌相关端点。
2. 检查 redirect_uri：加子域/端口/路径穿越/子串匹配变体，看服务端是拒绝还是 302 到受控地址（只判断跳转目标，不跟随到外部）。
3. 检查 state 是否缺失或可预测、code/token 是否在 URL/日志/响应体里重复出现。
4. 证据以响应状态码与 Location 头、响应体令牌片段为准；不要把普通登录流程当漏洞。
5. 产出：端点、变体参数、响应差异。
