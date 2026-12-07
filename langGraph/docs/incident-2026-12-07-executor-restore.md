# 事件记录：executor.py 误清空与恢复（2026-12-07）

## 发生了什么
1. 为定位"工具缓存零命中"，准备加一行调试日志，脚本 `_patch_cache_debug.py` 用
   `io.open(path, 'w', newline='\\n')` 打开 `deepagent/nodes/executor.py`；`newline` 值非法抛 `ValueError`，
   但文件在参数校验前已被截断为 0 字节（19:29:34）。
2. 紧接着 `python -m py_compile deepagent/nodes/executor.py` 成功编译了这个空文件，
   并把 `__pycache__/executor.cpython-312.pyc` 覆盖为 124 字节的空版本，
   旧字节码随之丢失。
3. `executor.py` 在 git 中未跟踪（`??`），没有提交、没有 VSS/本地历史备份 → 原 82KB 源码不可恢复。

## 恢复过程
- 用 `_graph_before_split.py.bak` + `_split_graph.py` 在 `_recover/` 重新生成拆分时点（2026-11-26）的
  `nodes/*.py`，取其中的 `executor.py`（326 行、17.8KB）放回仓库作为基线。
- 按 `tests/test_convergence_dedupe_auth.py` / `test_regressions_20261201.py` / `test_redblue.py` 规格，
  重建 5.4 之后的只读辅助：`_origin_of`、`_safe_urljoin`、`_http_status/_http_text/_http_header`、
  `_http_sig`、`_result_sig`、`_shape_gate`、`_login_verdict`、`_landing_candidates`、
  `_looks_login_page`、`_login_stub_body`、`ExecutorMixin._verify_auth_session`、`ExecutorMixin._rb_run_tool`。
- 结果：全量 **887 passed**（原基线 855→868→884）。
- 28935 端到端复测：`goal_achieved`，2 分钟拿到后台 flag（`_flow/flow-recover1/报告.md`）。

## 仍然缺失（拆分后新增、随源码一起丢失）
- `_post_auth_probe`（凭据命中后同轮自动确证）
- `_adjudicate_finding` / `_record_finding`（Finding 入账、报告门禁、L1/L2 判定）
- `_auto_advance_chain` 的"立即执行"与 `cred_spray_found` 乐观会话
- 覆盖账本（`coverage_ledger`）与 facts 落库钩子、多 lane 超时分级
- `tool_cache` 命中钩子（性能项，未完成）

## 恢复素材
- `_patch_postauth.py`（含 `_post_auth_probe` + `_adjudicate_finding`/`_record_finding` 原文）
- `_patch_p2_gaps.py`（覆盖账本/链推进钩子）
- `_patch_report_gate.py`（evidence_struct 钩子）
- 各模块 API（`deepagent/finding.py`、`evidence.py`、`coverage_ledger.py`、`confirm.py`）均未丢失。

## 教训
- 任何"原地截断式"写文件都必须先写临时文件再 `os.replace`；禁止 `open('w')` 后再做可能抛异常的校验。
- 未提交的新模块/新节点文件要纳入 git 或至少每日备份。

## 第二轮修复（2026-12-07 20:30，已落地）

- 形状闸门接入：`run_one` 先查 `_shape_gate(task, planner.shape_stats)`，同方法+路径+参数名且同结果签名达 `_SHAPE_MAX_TRIES=4` → `skipped_shape`；结果回写签名（`_result_sig`）。
- `cred_spray` 会话学习：原登录学习循环只认 `http_request`，改为同时识别 `cred_spray` 的 `login_successes` → 设置 `planner.auth_session`、推进链、触发 `_post_auth_probe`。
- 入账时机：`_ingest_confirm_findings` 从 `state.current_results` 之前移到函数返回前（否则自动探测追加的 confirm 结果永远不会入账）。
- 覆盖账本键改为"路径+全部参数名"（`/admin.php?f&m&theme`），避免同路径不同动作被误跳过；同步更新 `tests/test_coverage_ledger.py`。
- 测试：新增 `tests/test_shape_gate.py`（5 例）→ 全量 **892 passed**（56.99s）。
- 服务：重启 fp `4110ed6a42352d2e`；e2e `flow-restore3`（带线索）**goal_achieved** 45s，日志确认 `tool_cache_put`（known_chain/verify_session/http_request/enumerate_actions/http_surface）与 `executor_finding_recorded`；`tool_cache_hit` 与 `post_auth_probe_exec` 因该跑仅 9 次工具调用、未走凭据路径而未触发，待盲跑验证。

### 验证（2026-12-07 20:48，盲跑）

- `_post_auth_probe` 实跑生效：`cred_spray` 命中 admin/12345 → `post_auth_probe_start`（origin=127.0.0.1:28935）→ `post_auth_probe_exec theme=confirm / file=refuted` → `goal_artifact_found round=1`。
- 盲跑 `flow-restore6`：**goal_achieved**，flag `NSSCTF{local-param-hunt-ok}`，全程未给线索。
- `tool_cache_hit` 实测出现（`http_surface`、`known_chain`），说明只读缓存生效。
- 全量 **892 passed**；服务 fp `f23deff00813d5b6`。
- 仍待观察：`shape_gate_skipped` 在真实跑测中尚未触发（单测 5 例覆盖），需要在"同形状重复失败"的窄场景专门构造验证。
