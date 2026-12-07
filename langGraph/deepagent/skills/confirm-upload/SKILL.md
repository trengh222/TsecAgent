---
id: confirm-upload
title: 确证上传点是否可被利用（先看回显，再找落地路径）
when:
  gaps: [upload_suspect]
  kinds: [upload]
  texts: [上传, upload, 头像, 附件, multipart]
inputs: [url, session]
tools: [enumerate_actions, http_request]
success: 上传后返回的路径可直接访问（200 且内容是上传的内容），而非"仅保存成功"
fallback: [http_request]
cost: 3-6 次请求
consent: shell
steps:
  - tool: enumerate_actions
    args: {url: "{url}", session: "{session}"}
---
## 何时用

发现上传表单（`<input type=file>`、`multipart/form-data`）。注意：写 webshell 属于敏感动作，
必须先向用户确认（consent 闸门会拦）。

## 步骤

1. `enumerate_actions` 找到上传表单的 action 与字段名（含隐藏字段 csrf）；
2. 先传一个纯文本文件（`.txt`），看返回是否给出可访问 URL；
3. 若给出 URL，先 `http_request` 访问确认可读；再考虑传脚本（需用户允许）；
4. 无回显时找"我的上传/附件列表"页，看文件是否可被直接下载。

## 判据

- 回显 URL 且 200 可读 → 可上传；
- 只显示"上传成功"但找不到路径 → 标记"上传点存在、落地未知"，不要声称可 getshell。
