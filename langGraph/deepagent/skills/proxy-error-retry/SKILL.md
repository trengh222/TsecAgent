---
id: proxy-error-retry
title: 代理返回 502/网关页时改用直连重试
when:
  gaps: [proxy_error]
  texts: [502, 网关, 代理, gateway, unreachable]
inputs: [url]
tools: [caido_replay, http_request]
success: 直连拿到真实响应（与 502 不同）
fallback: [http_request]
cost: 1-2 次请求
consent: none
steps:
  - tool: http_request
    args: {url: "{url}", method: "GET"}
---
## 何时用

响应是 Caido 自己的 502 页（正文含 Bad Gateway / 9123B 左右），或 `proxy_error` 标记为真。
这类响应**不是目标行为**，不能拿它判软404、判登录失败。

## 步骤

1. 若是 `caido_replay` 返回 502 → 用 `direct=true` 重放一次，或改用 `http_request` 直连；
2. 直连仍 5xx → 目标本身挂了，标记"目标不可达"，不要继续爆破；
3. 直连成功 → 用直连结果更新事实（`flow_query` 会把它记进事实层）。

## 判据

- 502/503/504 且正文含 `nginx`/`gateway`/`Caido` → 代理错误页；
- 只有目标自己的错误页（带业务文案）才按目标错误处理。
