---
id: param-encoding-matrix
title: 一次问清参数该用什么编码/路径形态
when:
  gaps: [param_unknown]
  kinds: [file_read, file_write, db, sink]
  texts: [参数, 编码, 穿越, base64, 读取, 下载, theme, file]
inputs: [url, param, session]
tools: [response_diff, probe_param]
success: response_diff 返回 hit，或明确 different（参数被解析）后换 payload
fallback: [probe_param]
cost: 1 次调用（内部 6-8 个请求）
consent: none
steps:
  - tool: response_diff
    args: {url: "{url}", param: "{param}", session: "{session}", max_variants: "8"}
---
## 何时用

某个参数被识别出来（`theme`、`file`、`path`、`template`、`id`），但不知道该传明文、URL 编码
还是 base64；模型常试一个形态没变化就判"参数不存在"。

## 步骤

1. 先取一次无 payload 的基线（`response_diff` 自己做）；
2. 调 `response_diff(url=<含该参数的完整 URL>, param=<参数名>, session=<会话>)`；
3. `verdict=hit` → 用 `best.variant` 做证据，进入 `confirm-file-read`；
4. `verdict=different` → 参数被解析了，换更有价值的 payload（`/etc/passwd`、`../../flag`）；
5. `verdict=same` → 参数可能被忽略：换参数名（`theme`→`tpl`/`file`），或用 `flow_query`
   看真实流量里这个入口用过什么参数名。

## 判据

- 只有"长度/状态与基线相同"才是 same；**同长不代表不存在**，只代表这次没打中。
- 安全 URL 变体（`L2ZsYWc` 比 `L2ZsYWc=`）经常是决定性差异，别漏。
