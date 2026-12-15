---
name: open-redirect
description: 开放重定向：next/url/redirect 参数与 3xx Location 跳转的外部域名注入
tools: http_request, confirm_redirect, response_diff
keywords: open redirect, 开放重定向, redirect, 跳转, returnUrl
---

# 开放重定向

1. 在 surface 的查询参数里找 `next`、`url`、`redirect`、`return`、`continue`、`callback` 等跳转参数。
2. 用外部域名（如 `https://example.com`）、协议相对（`//example.com`）和编码变体（`%2F%2F`）分别探测。
3. 不跟随重定向，只检查 3xx 状态与 `Location` 头是否指向外部域；防止把正常站内跳转误判为漏洞。
4. 用 `confirm_redirect` 复核，记录基线跳转与探测差异。
5. 产出：参数、payload、Location 头与状态码。
