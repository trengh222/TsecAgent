---
id: confirm-sqli
title: 确证 SQL 注入（用报错/布尔差异，而不是"看起来像"）
when:
  gaps: [sqli_suspect]
  kinds: [db, sink]
  texts: [SQL, 注入, articleID, id=, 数据库, query]
inputs: [url, param]
tools: [http_fuzz, response_diff]
success: 报错签名出现，或布尔真/假两组的响应长度稳定不同
fallback: [response_diff]
cost: 8-20 次请求
consent: none
steps:
  - tool: http_fuzz
    args: {url: "{url}", param: "{param}", payloads: "['1','1''','1 AND 1=1','1 AND 1=2','1%20--','1)/**/AND/**/1=1']", method: "GET"}
  - tool: response_diff
    args: {url: "{url}", param: "{param}", variants: "['1 AND 1=1','1 AND 1=2']"}
    optional: true
---
## 何时用

参数被拼接进查询（`articleID`、`id`、`page`），但页面不报错——此时要看"真/假两组是否稳定不同"。

## 步骤

1. `http_fuzz` 打一组经典 payload，注意 `or`/`and` 有的站会直接 400（路由层拦截，不是注入点）；
2. 布尔对：`1 AND 1=1` vs `1 AND 1=2`，各打 3 次看长度是否稳定（抖动大的站要取多次）；
3. 报错型：`'`、`1'`、`1)`、`1')`，看是否出现 SQL 报错签名（`You have an error in your SQL`）；
4. 命中后记证据：URL、payload、状态、长度、响应片段；不要用 `sleep` 盲测（耗预算且易被 WAF 抓）。

## 判据

- 报错签名出现 → confirmed；
- 布尔真假两组长度差 > 容差且三次稳定 → suspected（报告里标"需人工复核"）；
- 只有一次不同 → 抖动，不要算。
