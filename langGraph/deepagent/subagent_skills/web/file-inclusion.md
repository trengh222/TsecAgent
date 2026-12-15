---
name: file-inclusion
description: 文件包含/本地文件读取：include、模板、下载参数与伪协议过滤绕过
tools: http_request, probe_param, response_diff, confirm_file_read
keywords: 文件包含, 本地文件包含, LFI, RFI, include, require, php://filter, 任意文件读取
---

# 文件包含 / 本地文件读取

1. 找出文件/模板/语言/页面类参数，先请求不存在的值观察错误回显与行为差异。
2. 尝试路径穿越（`../../etc/passwd`、`/flag`）与常见绝对路径，确认是否返回真实文件内容。
3. 尝试 `php://filter/convert.base64-encode/resource=...` 等伪协议，以及 `%00`、编码绕过。
4. 先用 `confirm_file_read` 做确定性确证；没有回显时用响应长度/错误差异作为弱证据，不要直接报 confirmed。
5. 产出：参数、payload、文件内容片段与基线概率差异。
