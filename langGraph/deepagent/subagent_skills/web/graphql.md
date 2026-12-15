---
name: graphql
description: GraphQL 端点：内省、字段级越权、批量查询与查询深度滥用
tools: http_request, response_diff
keywords: GraphQL, graphql, introspection, query, mutation, 内省
---

# GraphQL 审计

1. 从 surface 里找 `/graphql`、`/graphiql`、`/query` 等端点。
2. 发内省查询（`{__schema{types{name}}}`）判断是否开放 schema；若关闭，用常见字段名探测。
3. 对返回 schema 的类型字段，尝试在无权限/低权限会话下查询敏感字段，并与授权会话对照。
4. 只用响应体中出现的实际数据作为证据；错误字段（errors）单独记录。
5. 产出：端点、查询、基线/探测响应的字段差异。
