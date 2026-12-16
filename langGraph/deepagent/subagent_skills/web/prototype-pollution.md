---
name: prototype-pollution
description: Node.js 原型污染：JSON 参数注入 __proto__/constructor.prototype 并观察行为变化
tools: http_request, probe_param, response_diff
keywords: 原型污染, prototype pollution, __proto__, constructor.prototype, 合并参数
---

# 原型污染

1. 定位接受 JSON 或嵌套参数（如 `q[属性]`）的接口，记录基线响应与业务行为。
2. 用 `__proto__`、`constructor.prototype` 构造无害污染载荷（如 `{"__proto__":{"polluted":"yes"}}`），再请求可能读取对象属性的页面/接口。
3. 观察响应是否出现被污染字段，或行为异常（状态码、渲染内容、权限判断变化）。
4. 不发送会造成持久化破坏的载荷；只做可逆、可验证的探针，并保留响应 diff。
5. 产出：接口、注入路径、观测点与证据。
