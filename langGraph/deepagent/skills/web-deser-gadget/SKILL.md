---
id: web-deser-gadget
title: 反序列化已确认 → 用源码里的 gadget 升级到命令执行/文件读取
when:
  gaps: [deser_confirmed]
  kinds: [sink, other]
  texts: [反序列化, unserialize, pop, gadget, __destruct, __wakeup, withAttr]
inputs: [url, session, source_root]
tools: [gadget_scan, confirm_deser, execute_python]
success: 读取端响应里出现命令输出或回读标记，且可重复；仅有 500/长度变化不算
fallback: [execute_python]
cost: 1 次源码扫描 + 3-6 次写入/回读
consent: none
steps:
  - tool: gadget_scan
    args: {root: "{source_root}", limit: 8, command: "id"}
  - tool: confirm_deser
    args: {url: "{url}", session: "{session}", payload: "<候选 payload>", marker: "<候选 marker>"}
---
## 何时用

`confirm_deser` 已经给出 `confirmed`（存储写入 → 读取端确实 unserialize 了我们写的数据），
但还没有命令执行/文件读取结论。此时**不要**再用 stdClass 探针重复写库——那只能证明
"会反序列化"，而且每写一行脏数据都可能让读取接口 500。

## 步骤

1. 先 `gadget_scan(root=<源码目录或 zip>)`：它只做静态提取，输出
   `class / 魔术方法 / sink / 可控属性 / payload / marker`。类名、属性名、可见性
   全部来自目标源码，不要凭记忆编类名。
2. 候选按 score 从高到低试，一次只试一个：
   - 优先 `__destruct` / `__wakeup` / `__toString` 里带 `call_user_func`、`system`、`eval`、`include` 的；
   - 其次 `__get`/`getValue` 里 `$closure = $this->xxx[...]; $closure(...)` 型动态调用
     （`withAttr` 链就是这种：读字段即执行）。
3. 用 `confirm_deser(payload=<候选 payload>, marker=<候选 marker>)` 写入再读：
   工具会做"基线 → 写入 → 回读 → 对比"，**payload 里的 marker 出现在读取响应**才算 RCE。
4. 拿到命令回显（`uid=` 之类）后，再读 flag 文件路径（`/flag`、`/flag.php`、环境变量）。

## 判据

- 读取响应出现 marker 或命令输出 → `confirmed`，记命令与回读片段；
- 只有 500/长度变化/反序列化报错 → 只说明"链可达"，不算 RCE，换下一个候选；
- 连续 3 个候选都没有输出 → 停，报告"反序列化已确认、未找到可用 gadget"，不要继续写库。

## 注意

- 带 `private`/`protected` 属性的类，序列化串里的属性名要带
  `\0类名\0属性`（private 用**声明类**的全限定名）或 `\0*\0属性`（protected）；
  写错名字 PHP 会当成公有动态属性，魔术方法读不到值。
- PHP 7.3+ 动态调用 `assert("code")` 会直接返回 false，用 `array_map('system', ...)`
  这类"回调 + 数组参数"的形态更稳。
- 不要为了"验证写入"直接 POST 写接口：读取端遍历数据时一行坏数据就会让接口永久 500。
