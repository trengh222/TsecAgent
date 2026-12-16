---
name: password-reset
description: 密码重置与验证码逻辑：token 可预测、主机头投毒、用户枚举与步骤跳过
tools: http_request, probe_param, enumerate_actions, response_diff
keywords: 密码重置, 找回密码, reset token, 验证码, OTP, 邮箱枚举, 账号接管
---

# 密码重置 / 验证码逻辑

1. 从登录页、surface 表单中定位忘记密码、重置密码、验证码发送/校验入口，记录请求字段。
2. 完整走一遍基线流程，记录响应差异（邮件内容回显、状态码、跳转 URL、不同用户/不存在用户的提示）。
3. 检查重置 token 是否可预测/可复用/无过期；尝试用他人邮箱或自己两次请求的 token 交叉验证。
4. 检查 Host / X-Forwarded-Host 是否影响重置链接（配合 host-header-injection）以及验证码是否可无限重放。
5. 尝试跳过步骤（直接携带最后一步参数、删除校验字段）或修改用户标识；用 `response_diff` 保留差异证据，必要时用 `probe_param` 做参数级变体。
6. 产出：入口 URL、用户名/字段、token 特征、复现步骤与响应证据。
