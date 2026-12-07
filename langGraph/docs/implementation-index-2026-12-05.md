# 实现索引（2026-12-05，P0–P3 收尾）

> 用途：把「文档说的」和「代码里有的」对齐。新加模块/工具/用例先在这里登记，
> 再回头补 `root-cause-plan-2026-12-05.md` 的对应章节。

## 1. 运行时与目标隔离（P0）

| 能力 | 代码 | 测试 | 文档 |
|---|---|---|---|
| 运行时身份/指纹 | `deepagent/runtime_info.py`、`deepagent/chat_server.py`(`/health`) | `tests/test_runtime_identity.py` | 方案 §七 |
| 端口/进程管理 | `langGraph/scripts/serve.py`（`--restart/--status`） | 无（脚本） | 方案 §七 |
| 目标指纹/隔离 | `deepagent/target_scope.py`、`deepagent/caido_facts.py`(`FactStore`) | `tests/test_facts_target_isolation.py` | 方案 §七 |
| 链自动推进 | `deepagent/chain.py`(`next_tasks`)、`nodes/executor.py`(`_auto_advance_chain`) | `tests/test_chain_auto_advance.py`、`tests/test_chain_auto_file_first.py` | 方案 §七 |

## 2. 证据与结论（P1/P3）

| 能力 | 代码 | 测试 | 文档 |
|---|---|---|---|
| Finding/证据卡/L1–L4 | `deepagent/finding.py` | `tests/test_finding_schema.py` | 方案 §八 |
| 报告三档门禁 | `deepagent/synthesizer.py`、`deepagent/agents.py`（提示词段） | `tests/test_finding_schema.py`（reportable） | 方案 §八 |
| 威胁模型补全/覆盖账本 | `deepagent/threat_model.py`、`nodes/planner.py` | `tests/test_threat_model.py` | 方案 §八 |
| 红蓝裁决 | `deepagent/redblue.py`、`nodes/executor.py`(`_rb_run_tool`) | `tests/test_redblue.py` | 方案 §十 |
| 两套对抗票合并（P3.1） | `deepagent/finding.py`(`combined_verdict/apply_bundle`)、`nodes/executor.py` | `tests/test_verification_bundle.py` | 方案 §十一 |
| 确证引擎/前置条件 | `deepagent/confirm.py` | `tests/test_confirm.py` | 方案 §八 |

## 3. 知识（P1）

| 能力 | 代码/数据 | 测试 | 文档 |
|---|---|---|---|
| 登录口字典 | `deepagent/login_surfaces.py`、`knowledge/reference/login-surfaces.yaml` | `tests/test_login_surfaces.py` | 方案 §八 |
| 内置弱口令字典 | `knowledge/reference/wordlists/password.txt`（1786 行） | `tests/test_creds_bundled.py` | 方案 §八 |
| 蝉知主题读技能 | `deepagent/skills/chanzhi-admin-theme-read/SKILL.md` | `tests/test_skill_lib.py` | 方案 §八 |
| 后台枚举技能 | `deepagent/skills/admin-console-enum/SKILL.md` | 同上 | 方案 §八 |

## 4. 评测（P2）

| 能力 | 代码 | 测试/用例 | 文档 |
|---|---|---|---|
| 六用例矩阵 | `langGraph/eval/cases.py` | `tests/test_eval_cases.py`（纯函数 3 条） | 方案 §九 |
| 用例运行器 | `langGraph/eval/run_cases.py`（`--case all/fast/slow/<name>`） | — | 方案 §九 |
| 一键冒烟 | `langGraph/scripts/check.py`（pytest + fast；`--slow` 全量） | — | 方案 §九 |

## 5. 当前状态（2026-12-05 22:50）

- `python -m pytest tests -q`：**818 passed**（约 31s）。
- `python -m eval.run_cases --case fast`：**3/3 PASS**。
- `chanzhi-hint`（真实跑）：**PASS 110.9s**，`flag_in_report=True`、`by_confirm=confirm_file_read`。
- `chanzhi-nohint`：**不稳定**（模型可能 1 轮就 `rounds_exhausted`，或绕过 confirm 直接
  `http_request` 读到 flag）；作为指标用例，fast 档不含它。
- 已知 flake：`tests/test_http_cookie_persist.py` 全量偶发 `WinError 10053`（本地测试服务线程竞争），单跑稳定。

## 6. 工具与入口

- 服务：`python -m deepagent.chat_server --host 127.0.0.1 --port 8012`（开发期）；
  正式用 `python scripts/serve.py --port 8012 --restart`（自带指纹校验，防止跑旧代码）。
- 前端：`/`（`deepagent/web/`），旧版 `/legacy`。
- 会话数据：`deepagent/data/sessions/<sid>/`（session/report/facts/answers/consents/events）。
