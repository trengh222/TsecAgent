---
id: soft404-baseline
title: 先在目标上量一次软404 基线
when:
  gaps: [soft404_noise, no_facts]
  texts: [软404, 兜底页, 基线, soft404, 404]
inputs: [url]
tools: [http_surface, response_diff]
success: 拿到该路径族的兜底响应 (status,len)，后续 200 不再误判为"存在"
fallback: [http_request]
cost: 1 次调用（内部若干请求）
consent: none
steps:
  - tool: http_surface
    args: {url: "{url}", depth: "1"}
---
## 何时用

测绘里 `soft` 比例很高（例如 289 条路由中 254 条同长），或新目标一上来就"到处 200"。

## 步骤

1. `http_surface(url=<目标根>, depth=1)`——服务端会请求随机不存在的路径量基线；
2. 看返回的 `soft404.baseline`；之后判断某路径"存在"时，必须**长度与基线不同**；
3. 已存在的基线会进事实层，planner 每轮会看到「baseline GET /admin.php → 200/70B」这类提示。

## 判据

- 同路径族多次请求得到同一长度 → 兜底页；
- 只有长度/内容与基线不同才算"real"。
