---
name: xslt-injection
description: XSLT 注入：上传/内联样式表触发扩展函数执行或读取本地文件
tools: http_request, probe_param, response_diff, confirm_xxe
keywords: XSLT, xslt, 样式表, 扩展函数, 转换
---

# XSLT 注入

1. 找出接受 XML/样式表上传或样式参数的接口，记录正常转换结果。
2. 在 XSLT 中尝试 `document()`、`xsl:include`、扩展函数（如 `system-property`）或在可执行环境下使用 XSLT 命令执行函数。
3. 观察返回的 XML 是否包含新增节点、文件内容或命令输出。
4. 若目标只解析 XML 而不处理 XSLT，改用 XXE/外部实体探测并保留差异作为证据。
5. 产出：注入载体、payload、转换结果片段与影响。
