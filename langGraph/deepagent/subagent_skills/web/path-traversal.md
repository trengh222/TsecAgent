---
name: path-traversal
description: 路径穿越与任意文件读取：参数注入 ../、b64、双写、绕过滤
tools: http_request, confirm_file_read, response_diff
keywords: 路径穿越, 目录穿越, 任意文件读取, 静态文件, /static, ../, download, 文件读取
---

# 路径穿越审计

1. 在 surface 中找带文件名/路径/页面的参数（file/download/page/path/template/doc）。
2. 用 confirm_file_read 做有效载荷探测：它自带变体编码与回显判据，先用它确认。
3. 若 confirm_file_read 不成立，再手测 `../`、URL 编码、绝对路径等变体，只记录回显出的文件内容。
4. 优先读低权限即可读的文件（如系统版本文件）验证，再判断是否能读到应用配置或凭据。
5. 产出：端点、参数、有效载荷、回显片段。
