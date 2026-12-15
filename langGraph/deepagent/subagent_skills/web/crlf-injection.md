---
name: crlf-injection
description: CRLF/响应拆分：在参数或头中注入换行控制响应头或缓存
tools: http_request, probe_param, response_diff
keywords: CRLF, crlf, 换行注入, 响应拆分, header injection, %0d%0a
---

# CRLF 注入

1. 找会反射到响应头（Location、Set-Cookie 等）的参数，例如跳转地址、下载文件名、语言设置。
2. 用 `%0d%0a`、`\r\n`、`%0a`、`%0d` 等变体试探，观察响应头是否被拆出新 header/body。
3. 只在响应确有新增头部或内容时判定；仅 URL 回显在正文不算 CRLF。
4. 对比正常请求基线，确认状态码与头数量变化。
5. 产出：参数、payload、被拆出的响应头与缓存影响。
