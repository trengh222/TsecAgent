---
name: mass-assignment
description: 批量赋值/过度绑定：通过额外字段提升角色、修改归属字段或写入受保护属性
tools: http_request, response_diff, confirm_idor
keywords: mass assignment, 批量赋值, 过度绑定, is_admin, isAdmin
---

# 批量赋值

1. 找一个可更新资料/创建资源的接口，先按正常字段提交并保存基线。
2. 逐个加入敏感字段（`role`、`is_admin`、`isAdmin`、`balance`、`owner_id`、`verified` 等），一次只改一个。
3. 对比响应与随后读取到的用户资料，确认字段真的落库且影响权限，而不是被静默忽略。
4. 若涉及跨用户修改，用 `confirm_idor` 的 session 对照确认越权效果。
5. 产出：接口、原始字段集合、被接受的额外字段与影响。
