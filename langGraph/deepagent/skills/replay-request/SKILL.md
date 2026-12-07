---
id: replay-request
title: 用 Caido 原文重放复现"浏览器里成功的那次请求"
when:
  gaps: [replay_needed]
  texts: [重放, replay, 原文, Cookie, CSRF, 复现]
inputs: [url, raw]
tools: [caido_replay, flow_query]
success: 重放返回与原文一致（状态/长度接近），或替换字段后得到预期变化
fallback: [http_request]
cost: 1-2 次请求
consent: none
steps:
  - tool: flow_query
    args: {path_contains: "{path}", limit: "3"}
  - tool: caido_replay
    args: {url: "{url}"}
    optional: true
---
## 何时用

自己拼的请求总被判"无效"（缺 CSRF、Referer、字段编码不同），而 Caido 里有真实成功的原文。

## 步骤

1. `flow_query(path_contains=<接口路径>)` 找出原文，确认字段名与编码；
2. `caido_replay(url=<同一接口>)`——默认会从 Caido 里取最近一条原文重放；
3. 需要换值时用 `replace_from`/`replace_to` 只替换一个字段，保留其它字节；
4. 重放结果若与浏览器不同，先查是否 502 网关页（见 `proxy-error-retry`）。

## 判据

- 重放后的状态/长度与历史原文接近 → 复现成功；
- 替换字段后响应变化可重复 → 该字段就是突破口。
