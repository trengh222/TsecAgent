---
name: http-smuggling
description: HTTP 请求走私与头部注入：Content-Length/Transfer-Encoding 冲突、CL.TE/TE.CL
tools: http_request, response_diff
keywords: HTTP走私, 请求走私, smuggling, Content-Length, Transfer-Encoding, CL.TE, TE.CL
---

# 请求走私审计

1. 先确认是否存在前置代理与后端服务器（看 Server/Via/连接行为差异）。
2. 用畸形但合法的头部组合（同时带冲突的 Content-Length 与 Transfer-Encoding）发请求，观察后续请求是否被污染或响应是否错位。
3. 只把可复现的响应错位/二次响应/请求污染作为证据，不把单次 400 当漏洞。
4. 每次实验前后记录连接行为；避免发送会破坏目标状态的数据。
5. 产出：原始请求、响应差异、复现步骤。
