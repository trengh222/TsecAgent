---
name: jwt
description: JWT 校验弱点：alg=none、弱密钥、kid 注入与 claim 篡改
tools: http_request, confirm_jwt, response_diff
keywords: JWT, jwt, alg=none, jwks, kid, 弱密钥
---

# JWT 校验

1. 从登录响应、Cookie、Authorization 头或页面脚本里取出 token，记录出现位置与使用方式。
2. 做基线对照：匿名访问受保护页、原 token 访问受保护页、去掉签名段访问。
3. 使用 `confirm_jwt` 做 alg=none 重签确证——必须使用不带会话 cookie 的请求，否则匿名基线会被会话放行。
4. 若 alg=none 被拒，尝试弱密钥字典、`kid` 路径穿越或 claim 篡改，并保留可复现的响应差异。
5. 产出：受保护端点、token 来源、伪造方式与响应状态/正文证据。
