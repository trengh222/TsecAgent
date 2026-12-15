---
name: ldap-injection
description: LDAP 注入：登录/搜索接口的 DN 过滤与属性查询注入
tools: http_request, probe_param, response_diff
keywords: LDAP, ldap, 目录服务, LDAP 注入, filter
---

# LDAP 注入

1. 找出与登录、用户搜索、组织查询相关的接口，记录正常响应。
2. 在用户名/过滤词里插入 `*`、`)(|(uid=*))`、`\00` 等 LDAP 过滤语法，观察是否返回其他用户或改变匹配集合。
3. 对照空值/不存在的用户，区分正常空结果与注入成功。
4. 记录输入被 URL 编码与直接提交时的行为差异。
5. 产出：注入参数、payload、响应差异与影响的记录范围。
