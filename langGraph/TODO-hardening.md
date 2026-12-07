# 待改清单（用户确认「之后一起改」）

来源：2026-11-23 复盘（会话 sess_a2petx7k）与后续讨论。按优先级排列，改完一项划掉。

## 已批准、待实现

1. **证据只许引用、不许复述**（P0 加固）
   - 现状：`proof_detail` 是 LLM 手写自然语言，cookie/token 等细节靠模型抄写，抄错一个字整条候选被判伪造。
   - 目标：认证类候选的 `proof_detail` 只允许写 `引用 E{id}`，机器从该证据的 `raw_ref` 原文里抽出对应片段做逐字比对；对不上 → `evidence_reject`。
   - 位置：`deepagent/agents.py` `verify_evidence`、`deepagent/graph.py` 确认链。

2. **认证类结论强制三组对照**（P0 加固）
   - 现状：只证"带 Cookie 200"就提交，缺"无 Cookie / 伪造 Cookie"基线，被证伪者判 REFUTED。
   - 目标：A07/A01 类候选必须带三组对照任务（无凭据 / 伪造凭据 / 登录后凭据），缺哪组自动生成补证任务；缺口未闭环不得判 confirmed/no_finding。
   - 位置：`deepagent/graph.py` `_apply_focus_decision`/reflector 缺口逻辑 + Planner 规划原则。

3. **代理未启动不注入**（B）
   - 启动时 TCP 探测 `PROXY_CAIDO_URL`，不通就把 `_config["proxy"]` 置 None；`ProxyExecutor` 增加 `ensure_connected()` 惰性重连；`/health` 显示 `proxy: disabled`。

4. **证伪原因透出到事件**（C）
   - `progress` 事件补 `refutation{verdict,rebuttal,votes,missing}`、`evidence_truncated`、`knowledge_status`；前端轮次卡片显示"驳回原因/待补证"。

5. **知识层熔断**（A）
   - `router.py` 按分类做失败计数 + 冷却（`until`），冷却期内直接返回 degraded 不再打开集合；成功清零；`/health` 与 `progress` 暴露状态。

6. **raw 输出保留策略**
   - `langGraph/deepagent/data/raw/` 目前无上限（每轮几十个文件），加保留 7 天或 500MB 的清理；仓库根补 `.gitignore`。

## 待验证

7. **INCONCLUSIVE 真实链路**：下一个有候选的靶场跑一轮，确认 `vuln_inconclusive_needs_evidence` → 补证任务 → 最终定论。
8. **Playwright 在本机不可用**（`WinError 5`，沙箱禁命名管道）：`browser_*` 工具要么换环境跑，要么在不可用时从工具表摘掉，避免模型反复调用浪费轮次。
