# 评测框架使用说明（eval/）

目标：让「改完代码效果如何」变成可复现、可比较的数字，而不是靠单次跑测的印象。
固定靶场、固定 goal、固定轮次，重复 N 次，输出成功率 / 轮次 / 工具调用 / 耗时 / 成本。

## 组成

| 文件 | 作用 |
| --- | --- |
| `eval/targets.yaml` | 靶场清单与判据（goal、answers、health、expect） |
| `eval/health.py` | 跑前基线体检：可达性、登录、脏数据（500）判定 |
| `eval/cost.py` + `eval/pricing.yaml` | 按 tokens 估算单次成本（币种 CNY） |
| `eval/run_eval.py` | 批量跑：WS 连 8012 → 逐目标跑 → 汇总 → 写结果 |
| `eval/scorecard.py` | 跨批次对比：最近一次、与上次差值、历史趋势 |
| `eval/results/` | 每次运行的 `<时间戳>-<tag>.json` 与 `.md` |

本地靶场（随仓库提供，无外部依赖）：

```powershell
python _local_chanzhi.py --port 28935      # 蝉知 CMS 模拟
python _local_frameworks.py 28940          # 框架识别模拟
python _local_pickle_lab.py 28950          # 非 PHP：pickle 存储型反序列化
```

三者的首页都可访问、基线干净；`targets.yaml` 里默认把它们设为 `enabled: true`。

## 跑一次评测

```powershell
# 1) 先体检：脏了/没起会直接告诉你，避免把环境问题记成能力问题
python -m eval.run_eval --health-only

# 2) 全量跑（读 targets.yaml 里 enabled 的目标）
python -m eval.run_eval --tag baseline

# 3) 只跑一个目标 / 换成远端新实例
python -m eval.run_eval --only pickle-28950
python -m eval.run_eval --only php-deser-nss --url http://node4.anna.nssnode.cn:24310/
```

常用参数：

- `--tag`：批次名，写进结果文件，也是 scorecard 的 x 轴。
- `--only <id>`：只跑某个目标；`--url` 只允许配合 `--only`（防止整批指向同一实例）。
- `--wait-clean 120`：基线不干净时最多等 120 秒（等实例重置），超时则跳过。
- `--health-only`：只体检不跑 agent。
- `--no-health`：跳过体检（不推荐；仅在你确定实例状态时用）。
- `--repeat N`：覆盖重复次数。

退出码：`0` 全部通过；`1` 有失败；`3` 全部被跳过（实例不可用/脏）。

## 判据怎么算通过

`targets.yaml` 的 `expect`：

- `artifact_regex`：`goal_artifact.token` 必须匹配（一般是 `NSSCTF{...}`）。命中才算 PASS。
- `stop_any`：可接受的 `stop_reason`（如 `goal_achieved`），不写则不校验。
- `must_log`：服务端日志必须出现的特征串（用于没有 flag 的流程型靶场）。

被跳过的运行（基线脏、不可达、登录失败）记为 `skipped`，**不计入**能力失败；
`pass_rate_effective` 只在「实际跑起来的次数」上算通过率。

## 成本

`eval/pricing.yaml` 是每百万 tokens 的单价（默认 CNY 2 / 8 / 0.5）。
`run_once` 用本次运行的 `tokens.in/out/cache` 估算 `cost`，汇总里给中位数。
只用于横向比较，不是账单。

## 接入新靶场

本地 mock（推荐先加这类，零外部依赖）：

1. 写一个 `_local_xxx.py`：首页 200 且带一个固定特征串（`health.expect_text` 用）；
2. 设计「写入只存、读取才触发」的链，flag 放在服务目录下、形如 `NSSCTF{...}`；
3. 在 `targets.yaml` 加条目：`url`、`goal`（真实用户措辞，不要写提示）、`health`、`expect`。

远端实例（容易跑脏的 PHP 靶场）：

1. 复制 `templates.php-deser-nss` 到 `targets` 下，填 `url` 与登录凭据；
2. 保留 `require_clean: true` 与 `dirty_status: [500]`——基线 500 说明之前被写脏，评测会跳过；
3. 实例重置后再跑：`--only <id> --wait-clean 120`。

## 已知限制

- 体检只做一次 GET（可选登录），不校验业务数据形状；深度体检请自己加 `expect_text`。
- 串行执行，不做并发；批量跑请预留时间（单目标通常 3–8 分钟）。
- 依赖 8012 的 WS 服务已启动（`python scripts/serve.py`）。
- 实例脏了不会自动重置：scorecard 会显示 `blocked_reasons=baseline_dirty`，需要手工重置。

## 已知行为（不是 bug）

- 卡点问题会即时回答：评测客户端收到 `question` 事件就按 `answers` 回一条 answer
  （一次来多个问题会逐个回答），否则服务端会停在 interaction_pause 等 30 分钟。
- consent 批准后服务端会 `deferred_consent_resume` 自动续跑一次，所以一次评测
  可能观察到两个 `done`；结果取最后一个（含最终报告与 artifact）。
- 因此「done 之后还有事件」是正常的，客户端在 done 后仍会监听 120 秒再收工。

