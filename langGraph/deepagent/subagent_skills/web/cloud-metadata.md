---
name: cloud-metadata
description: SSRF 云元数据利用：169.254.169.254、DNS 回环、协议差异与凭证读取
tools: http_request, probe_param, confirm_ssrf, response_diff
keywords: 云元数据, metadata, 169.254.169.254, SSRF 元数据, IMDS, 内网探测
---

# SSRF / 云元数据

1. 从 `url`、`fetch`、`image`、`webhook`、`proxy` 等参数入手，对比内网/回环/公网地址的响应差异。
2. 对云元数据端点 `http://169.254.169.254/latest/meta-data/`、`http://metadata.google.internal/` 等做请求；注意常见编码、重定向与 DNS 技巧。
3. 用 `confirm_ssrf` 做参数级确证；只读取无副作用的元数据路径，避免触发写操作或消耗性接口。
4. 如果拿到临时凭证，记录证据但不要外传或滥用；只验证最小必要范围。
5. 产出：参数、载荷、响应差异、网络边界证据。
