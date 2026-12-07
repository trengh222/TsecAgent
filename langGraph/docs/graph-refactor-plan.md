# graph.py 精简方案（4944 行 / 118 个 def）

## 现状测量

| 指标 | 数值 |
|---|---|
| 总行数 | 4944 |
| 顶层函数 | 80+ |
| 类方法 | 37（`DeepAgentGraph` 从 1881 行开始） |
| 单节点最大 | `_planner_node` 1964–2732（约 770 行）、`_executor_node` 3005–3280（275）、`_reflector_node` 3281–3757（476） |
| 内联提示词 | `_JSON_TEMPLATE` 2403 起 + `prompt_static` 2448 起（约 200+ 行纯文本，占全文件 4%） |
| 碎片 hints | 20+ 个 `*_hint` 函数，最后都拼进同一段 prompt |

## 目标结构（按“是否便于单测”切，不按业务猜）

```
deepagent/
  graph.py                  # 只剩：DeepAgentGraph 节点编排 + 状态流转（约 1800–2200 行）
  graph/
    __init__.py
    prompts.py              # _JSON_TEMPLATE、prompt_static、原则 1–20（纯常量，~350 行）
    hint_builders.py        # 所有 *_hint / *_view 渲染函数（~450 行）
    scenarios.py            # _load_scenarios/_scenario_hits/_apply_llm_scenarios/_fallback_scenarios（~400 行）
    questions.py            # _apply_llm_questions/_fallback_questions/_render_questions_view（~180 行）
    coverage.py             # _plan_pending_cases/_scenarios_open/_coverage_stop_reason/_maybe_converge_rounds（~150 行）
    surface_glue.py         # _goal_target_url/_surface_from_result/_surface_merge_results（约 90 行，可直接并入 surface_facts.py）
    route_ledger.py         # _url_grammar/_task_urls/_update_route_stats/_route_grammar_hint（~200 行）
    evidence.py             # pending_verifications / evidence_gaps / suspected_streak（~250 行）
    skill_loader.py         # _skill_* / _pick_skill_files / _fetch_skill_payloads / _fetch_ctf_payloads / _fetch_surface_hint（4451–4810，~360 行）
    planner_prompt.py       # 由 _planner_node 前半段抽出 build_prompt(state, ctx)（~500 行）
    reflector_prompt.py     # 由 _reflector_node 抽出 build_prompt + 解析（~350 行）
```

`graph.py` 保留：`__init__`、`_build_graph`、`_planner_node`（校验+解析）、`_executor_node`（预检/分道/注入）、`_reflector_node`（调用 builder + 合并）、`_summarizer_node`、`_should_continue`、`run`。

## 提示词精简（比拆文件收益更大）

现在每轮 prompt 里拼了 20+ 段 hint，重复度高：

1. **合并为 3 段**：
   - `facts_hint` = 攻击面事实 + 预扫确定性种子 + 动作路由（surface_facts / scan_seeds / param_hunt.candidates）
   - `plan_hint` = 场景 + 链 + 卡点问题 + 基础测试矩阵 + 待验证/证据缺口
   - `steer_hint` = 用户回答/强制转向/反沉迷
2. **删重复规则**：软404 判据、session 规则、证据分级在 prompt_static 与 hints 各出现 2–3 次，只保留 prompt_static 一处。
3. **按需加载**：`_fetch_skill_payloads`/`_fetch_ctf_payloads`/`_fetch_surface_hint` 只在命中方向时加载（已是），但 `_scenario_recognition_hint` 每轮都跑——改为首轮一次并缓存到 `state.planner.skill_stats`。
4. **预算**：合并后单轮 prompt 预计从 34k–41k 降到 22k–26k 字符，同时减少 cache miss。

## 分三步执行（每步都可独立回滚）

**Phase 1（纯搬迁，零行为变化）**
- 搬 `skill_loader`、`scenarios`、`questions`、`coverage`、`surface_glue`、`evidence`、`route_ledger` 到 `graph/` 包，`graph.py` 顶部 import。
- 用 `from .graph.xxx import *` 之外显式导入，避免循环依赖（这些模块只依赖 context/logger/surface_facts）。
- 验证：`ast.parse` + 现有测试（310）全绿；`graph.py` 行数应降到 ~3000。

**Phase 2（提示词集中）**
- 抽 `prompts.py`（JSON 模板 + static 原则）与 `hint_builders.py`（合并 3 段）。
- 改 `_planner_node` 只调用 `build_planner_prompt(state, ...)`。
- 验证：本地 28935 跑一轮，对比 prompt_chars 与行为（应无回归）。

**Phase 3（节点瘦身）**
- `_planner_node` 拆 `build_prompt` / `parse_plan` / `apply_plan`；`_reflector_node` 拆 `build_prompt` / `parse_reflection`。
- 目标：`_planner_node` ≤180 行、`_reflector_node` ≤120 行。
- 验证：全量测试 + 本地 28935 对话式验收（卡点提问→回答→续跑→flag）。

## 收益

| 项 | 现在 | 之后 |
|---|---|---|
| graph.py | 4944 行 | ~2000 行 |
| 单文件最大函数 | 770 行 | ≤200 行 |
| 单轮 prompt | 34k–41k 字符 | 22k–26k |
| 可单测单元 | 少数 | 每个 `graph/*.py` 独立可测 |

## 风险与约束

- `graph.py` 里大量函数被测试直接 monkeypatch（`_scenario_hits`、`_coverage_stop_reason`、`_fit_prompt_budget` 等），搬迁时要保留 `graph.py` 中的同名 re-export，否则测试断。
- `_planner_node` 里的变量名被 hints 直接引用，抽 builder 时用 dataclass/字典传参，避免 40 个位置参数。
- `skill_loader` 依赖 `Path(__file__).parents[1]/knowledge`，搬到 `graph/` 后相对层级变深一层，需改 `parents` 索引。
