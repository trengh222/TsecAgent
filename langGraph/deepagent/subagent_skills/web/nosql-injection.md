---
name: nosql-injection
description: NoSQL 注入（MongoDB/Redis 等）：操作符注入、JSON 体逻辑绕过与布尔盲注
tools: http_request, probe_param, response_diff
keywords: NoSQL, nosql, MongoDB, mongodb, $ne, $gt, $regex, 操作符注入
---

# NoSQL 注入

1. 定位接收 JSON 或表单的登录/查询接口，记录正常响应作为基线。
2. 把值替换为对象操作符（`{"$ne": null}`、`{"$gt": ""}`、`{"$regex": "^a"}`）试探登录绕过或条件筛选。
3. 对比 `params` 传值、JSON 体与表单三种编码方式的差异，注意 `Content-Type: application/json`。
4. 用布尔假值/真值对照，只有稳定的差异（长度/状态/字段）才能作为证据。
5. 产出：注入点、编码方式、成功 payload 与基线/探测差异。
