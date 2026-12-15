"""持久化上下文对象 - 对抗灾难性遗忘"""

from pydantic import BaseModel, Field, ConfigDict
from typing import List, Dict, Any, Optional
from datetime import datetime

_MAX_EXECUTION_HISTORY = 200
_MAX_REFLECTION_LOG = 100
_MAX_FAILURE_PATTERNS = 500


class STEExperience(BaseModel):
    """Strategy-Tactics-Example 经验结构"""
    strategy: str
    tactics: List[str]
    example: str
    applicable_scenarios: List[str]
    created_at: datetime = Field(default_factory=datetime.now)


class PlannerContext(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    # Strix P0：五态覆盖账本 / 预算计数 / 运行起点（executor 与 planner 共用）
    coverage_states: Dict[str, Any] = Field(default_factory=dict)
    budget_used: Dict[str, Any] = Field(default_factory=dict)
    run_started_at: float = 0.0

    # P0：假设账本 / 滚动状态卡 / 观测层（planner 与 reflector 共享）
    hypotheses: List[Dict[str, Any]] = Field(default_factory=list)
    state_brief: str = ""
    observations: List[Dict[str, Any]] = Field(default_factory=list)
    param_diffs: List[Dict[str, Any]] = Field(default_factory=list)
    forced_unauth: List[str] = Field(default_factory=list)
    # 存储型 sink 链进度：0=未开始 1=已读写入函数源码 2=已写入并触发
    deser_stage: int = 0
    # 登录前 401/403 的接口状态（登录后回放用）与响应里泄露的凭据候选
    http_status_map: Dict[str, int] = Field(default_factory=dict)
    leaked_creds: List[Dict[str, Any]] = Field(default_factory=list)
    sink_attempts: int = 0

    planning_history: List[Dict[str, Any]] = Field(default_factory=list)
    rejected_strategies: Dict[str, str] = Field(default_factory=dict)
    long_term_goals: List[str] = Field(default_factory=list)
    latest_reflection: Optional[Dict[str, Any]] = None
    previous_plan: Optional[Dict[str, Any]] = None

    # 渗透测试方向追踪
    current_vuln_focus: Optional[str] = None          # 当前正在测试的漏洞/方向
    stalled_directions: List[str] = Field(default_factory=list)  # 已判定无进展的方向
    force_pivot: bool = False                          # 反思器触发：强制切换方向

    # OWASP Top10 测试队列与结果
    top10_queue: List[str] = Field(default_factory=list)   # 待测方向（按优先级排列）
    confirmed_vulns: List[Dict[str, Any]] = Field(default_factory=list)   # 已确认漏洞（有确定性证据）
    suspected_vulns: List[Dict[str, Any]] = Field(default_factory=list)   # 疑似漏洞（证据不足，不上报）
    findings: List[Dict[str, Any]] = Field(default_factory=list)   # Finding schema（Layer 3，含证据卡/置信度）

    # P1 影子模式：编排器给出的计划与旧 planner 的差异统计（不改执行）
    shadow_stats: Dict[str, Any] = Field(default_factory=dict)

    # P2 接管：子代理任务累计尝试次数（(工具,方法,路径) -> n），防无限重排
    subagent_attempts: Dict[str, int] = Field(default_factory=dict)

    # 子代理产出：agent -> {planned, executed, ok, confirmed}
    subagent_stats: Dict[str, Dict[str, int]] = Field(default_factory=dict)

    # 子代理运行结果（P5）：每条 AgentResult.to_dict()，最多保留 50 条
    subagent_results: List[Dict[str, Any]] = Field(default_factory=list)

    # 子代理建议的后续任务（AgentResult.next），planner 下一轮并入任务队列
    subagent_next: List[Dict[str, Any]] = Field(default_factory=list)

    # root 下发的子代理名单（plan JSON 的 delegate），独立回合优先执行
    delegations: List[str] = Field(default_factory=list)

    # 已完成的方向（confirmed 后标记为完成，自动推进到下一个方向）
    completed_directions: List[str] = Field(default_factory=list)

    # 当前方向的已尝试 payload 记录（避免重复，供 LLM 参考）
    tried_payloads: List[str] = Field(default_factory=list)   # 已尝试的 payload 摘要

    # ── 「引用即验证」待闭环清单 ──────────────────────────────────
    # 反思里写下的字面值（表单预填 value / token / 验证码等）是真实从目标
    # 读到的证据，必须下一轮原样重放一次；没用掉就换方向等于把发现丢掉。
    # 每项: {"token": 字面值, "kind": form_value|token, "round": 登记轮次,
    #        "focus": 当时方向, "tries": 已错过的轮数（≥2 自动放弃）}
    pending_verifications: List[Dict[str, Any]] = Field(default_factory=list)

    # 每个方向连续 suspected 的轮数：第一次 suspected 不推进停滞计数，
    # 给同一发现留第二轮闭环机会（否则刚看到证据就被 pivot 推走）
    suspected_streak: Dict[str, int] = Field(default_factory=dict)

    # ── 证伪第三态（INCONCLUSIVE）的补证缺口 ──────────────────────
    # 证伪者判"证据链缺环"时（输出被截断 / 缺无 Cookie 基线 / 缺响应体），
    # 这里记下"缺什么"，下一轮 Planner 必须排任务补上，而不是把这个方向丢掉。
    # 每项: {"note": 缺什么, "focus": 方向, "round": 登记轮次, "tries": 已错过轮数}
    evidence_gaps: List[Dict[str, Any]] = Field(default_factory=list)

    # 本会话短期禁用的方向：被 stall/零增益判定后加入，候选池耗尽才解禁。
    # 没有这一层，force_pivot 就只是日志——Planner 下一轮照样选回同一方向。
    banned_directions: List[str] = Field(default_factory=list)
    # 本轮"作战简报"：目标画像 / 能力缺口 / 单一攻击链假设
    target_brief: Dict[str, Any] = Field(default_factory=dict)
    # 确定性测绘结论（prescan 产出的入口/表单/指纹/软404基线），thinking 之前注入
    surface_inventory: str = ""

    # ── 攻击面事实层 + LLM 解释层（方案 v2，附录 C）──────────────────
    # surface: 服务端归一的事实（routes/forms/params/tech/soft404），
    #          结构见 deepagent/surface_facts.py；场景与链必须引用这里的路由。
    surface: Dict[str, Any] = Field(default_factory=dict)
    # scenarios: Planner(LLM) 产出的场景标签，服务端校验后落库。
    # 每项: {"name", "status": observed|testing|tested|blocked|out_of_scope,
    #        "entries": [/path...], "angles": [...], "evidence": [...],
    #        "confidence": low|medium|high, "source": llm|fallback}
    scenarios: List[Dict[str, Any]] = Field(default_factory=list)
    scenario_stats: Dict[str, int] = Field(
        default_factory=lambda: {"llm": 0, "fallback": 0, "downgraded": 0}
    )
    # chains: LLM 维护的结构化利用链（校验/合并逻辑见 deepagent/chain.py）
    chains: List[Dict[str, Any]] = Field(default_factory=list)
    # 停止原因：coverage_complete | blocked_by_user | rounds_exhausted | goal_achieved
    stop_reason: str = ""
    # 是否继续下一轮（planner 在硬门禁命中时置 False；reflector 也会写同名状态）
    should_continue: bool = True
    # 目标物（flag/凭证/webshell 等"打通即达成"的实物）机器实证：
    # 只要某轮工具原始输出里出现了 flag 形态的串，就记在这里，报告据此写"已拿到"，
    # 路由据此直接收尾——不能把"有没有打通"交给 LLM 判（2026-11-26 实测：工具已
    # 读到 NSSCTF{...}，reflector 仍判 no_finding、stop_reason 落到 blocked_by_user）。
    # 结构: {"token": "NSSCTF{...}", "tool": "http_request", "url": "...",
    #        "round": 3, "excerpt": "...原文片段..."}
    goal_artifact: Dict[str, Any] = Field(default_factory=dict)
    auth_session: str = ""
    forced_surface: bool = False
    # 已用哪个 session 补测绘过；换成新验证会话（如恢复的 user_cookie → 登录后的 auth）时
    # 必须重新补测绘，否则后台动作路由进不了 surface，param_hunt 永远没有输入。
    forced_surface_session: str = ""
    source_audit: Dict[str, Any] = Field(default_factory=dict)  # 源码审计摘要（版本/未鉴权 action/sink）
    # ── POP gadget 升级（反序列化 confirmed 后）────────────────────
    # 由 gadget_scan 工具写入：{ok, root, candidates:[{id,class,entry,sink,payload,...}]}
    gadget_scan: Dict[str, Any] = Field(default_factory=dict)
    gadget_tried: List[str] = Field(default_factory=list)  # 已试过的候选 id（防重复写库）
    gadget_scan_requested: bool = False  # 已排过 gadget_scan，避免每轮重复扫源码
    gadget_scan_attempts: int = 0  # 已排过几次（执行失败时允许重试一次）
    gadget_scan_root: str = ""  # 已确认存在的本地源码路径（跨轮复用）
    gadget_pending: str = ""  # 已排期、待执行的候选 id；执行后才计入 tried
    gadget_pending_emit: int = 0  # 同一候选被重复下发次数（计划被调用两次时兜底）
    # ── 写脏防护（二段式）────────────────────────────────────────
    # 第一阶段：写入只走 confirm_deser（完整行形状，含全部字段）；
    # 第二阶段：confirmed 后按预算试候选，每次写前校验基线、写后校验完整性——
    # 触发端从可读变 5xx/不可解析即熔断（store_dirty），冻结一切存储型写入。
    store_dirty: bool = False  # 触发端已被写脏（基线不可用），冻结写入、转只读链
    deser_confirmed: bool = False  # 已有 CONFIRMED 反序列化，进入候选升级阶段
    deser_write_budget: int = 3  # confirmed 后还允许的写入次数（每候选一次）
    store_writes: int = 0  # 累计已执行的存储型写入次数（观测用）
    # 子代理独立会话（P0）：name -> AgentSession dict；跨 root 轮次保留 tried/findings
    agent_sessions: Dict[str, Any] = Field(default_factory=dict)
    # root 编排（P1）：spawn 队列 / 目标 / 收尾请求
    agent_spawn_queue: List[Dict[str, Any]] = Field(default_factory=list)
    # 派发预算：已派发 (代理, 目标) 指纹、每轮计数、每代理累计计数
    agent_spawn_keys: List[str] = Field(default_factory=list)
    agent_spawn_round: Dict[str, int] = Field(default_factory=dict)
    agent_spawn_counts: Dict[str, int] = Field(default_factory=dict)
    agent_goals: Dict[str, str] = Field(default_factory=dict)
    scan_finished: Dict[str, Any] = Field(default_factory=dict)
    # ── GoalSpec（P3）：goal 的结构化单元（id/agent/steps/success/attempts/parent）──
    # pending→running→done|failed|blocked；failed 可带 parent 重新 spawn，最多 2 次尝试。
    goal_specs: Dict[str, Any] = Field(default_factory=dict)
    goal_spec_seq: int = 0
    # goal→TaskSpec：root 在 GoalSpec.steps 里给的显式工具调用，按代理挂起；
    # 代理下一轮先执行这些步骤（工具不在其工具集则丢弃），再回落到自己的计划。
    agent_steps: Dict[str, Any] = Field(default_factory=dict)
    # 链自动推进的重复抑制：`类|url|param` -> 已下发次数（同一入口最多 2 次，
    # 避免每轮都把同一条 confirm_* 插到队首、白耗轮次）。
    vuln_advance_counts: Dict[str, int] = Field(default_factory=dict)
    # ── 动态子代理与交接（P0）────────────────────────────────────
    # 动态技能代理：spawn 时指定的 skills（校验后存入 GoalSpec），由 SkillAgent 用 LLM 规划。
    agent_skills: Dict[str, Any] = Field(default_factory=dict)
    # 子代理间交接单：{"id","from","to","vuln_class","target","url","method","param",
    #   "file","line","sink","source","evidence","payload_hint","status","created_at"}
    # 源码审计/代理发现指向另一类漏洞或另一代理时写入，chain 与对应代理消费。
    handoffs: List[Dict[str, Any]] = Field(default_factory=list)
    handoff_seq: int = 0
    # code_audit 工具的最近一次扫描结果（PHP+Python 源码审计）
    code_audit_scan: Dict[str, Any] = Field(default_factory=dict)
    # 卡点提问（P1 ask_user 机制；P0 先落数据，便于报告与前端复用）
    user_questions: List[Dict[str, Any]] = Field(default_factory=list)
    user_answers: List[Dict[str, Any]] = Field(default_factory=list)
    # 卡点登记（P0 卡点隔离）：一个"等用户回答"的卡点只挂住对应用例/场景，
    # 其余用例继续跑；用户回答经 steering 回来时由 _resolve_blockers 只解锁这一条。
    # 每项: {"id", "question_id", "case_id", "direction", "scenario", "desc",
    #        "round", "status": open|resolved, "resolved_round", "answer"}
    question_blockers: List[Dict[str, Any]] = Field(default_factory=list)
    # 已到手的账密（弱口令命中后由服务端登记，后续轮直接复用，不再重复爆破）
    # 每项: {"user", "pass", "url", "session", "round"}
    credentials: List[Dict[str, Any]] = Field(default_factory=list)
    # 从本轮响应/历史证据里提取到的 JWT（AuthAgent 据此排 confirm_jwt 弱校验确证）
    # 每项: {"token", "url", "tool", "round"}
    jwt_tokens: List[Dict[str, Any]] = Field(default_factory=list)
    # 停滞收敛（5.3）：连续多轮"没有新证据"且不存在待用户回答的卡点时，
    # 把剩余轮次跑完只是重复空转（每轮 planner+reflector ≈1.5–2 万 token）。
    # converged 由 _maybe_converge_rounds 置位，_should_continue 据此确定性收尾。
    converged: bool = False
    # 有卡点问题在等用户回答：本次运行挂起，回答后从该链的 blocked_at 继续
    suspended: bool = False
    converge_note: str = ""
    # ── 本轮焦点（服务端从利用链推导，见 focus.py）────────────────────
    focus: Dict[str, Any] = Field(default_factory=dict)   # {chain_id,next_node,...}
    focus_tried: List[str] = Field(default_factory=list)  # 已试过的焦点节点 key
    # 链级预算：每条链已经占用过多少轮"焦点"（超过 CHAIN_ROUND_BUDGET 就降权，
    # 让位给别的链；只降权不硬禁，避免唯一的链被冻死）
    chain_rounds: Dict[str, int] = Field(default_factory=dict)
    # 焦点链的"卡住"历史：每轮追加 "chain_id|blocked_at"，用于判定
    # "同一链同一卡点连续 N 轮没推进" → 强制换链（2026-12-03 线上实测：
    # blocked_at=后台会话 连挂 5 轮，链级预算早超了仍在打同一条）。
    focus_history: List[str] = Field(default_factory=list)
    # 弱口令因时间预算被截断（未命中/未锁定）→ 服务端改为问用户要凭据，
    # 不再自动追加一轮同样的大字典（2026-12-03 线上实测：两轮各 450 次、共 518 秒）。
    cred_budget_hit: bool = False
    cred_budget_asked: bool = False
    # ── 同轮交互暂停（S5，见 interaction.py）──────────────────────
    # reflector 判定"要问用户"时不收尾，而是挂起在同一张图里等回答；
    # pause_state: ""（未发生）/ waiting / resumed / timeout / skip。
    pause_count: int = 0
    pause_state: str = ""
    # ── 知识绑定（known_chain 结果缓存，见 knowledge_binding.py）────
    known_chains: List[Dict[str, Any]] = Field(default_factory=list)
    # ── 敏感动作确认（见 consent.py）──────────────────────────────
    # 键=类别（brute 弱口令 / shell webshell / fuzz 批量请求），
    # 值={status: approved|limited|denied, cap: 上限, note, qid, round}。
    # 不在表里的类别一律视为"未批准"：执行前会被摘出本轮并生成确认提问，
    # 用户回答后才放行（默认先问后做，不再静默爆破）。
    consents: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    # ── 已经问过的问题（跨轮/跨 run 去重）────────────────────────
    # 2026-12-02 实测：同一件事换个 blocked_at 措辞就会再问一遍，用户只能反复点跳过。
    # 这里存"问过的文本"，_fallback_questions / consent 生成新问题前会做语义相似度比对。
    asked_texts: List[str] = Field(default_factory=list)


    # ── 路由语法族账本（P0 强制层）───────────────────────────────
    # 键 = 语法族签名（query:m,c,a / pathinfo:3 / rewrite:2 / plain）
    # 值 = {"tries": 累计请求数, "ok": 非 404 数}
    # 同族连续 404 会被判死：进提示词禁止清单，并在执行前直接跳过。
    route_stats: Dict[str, Dict[str, int]] = Field(default_factory=dict)
    dead_routes: List[str] = Field(default_factory=list)   # 已判死的语法族
    seen_urls: List[str] = Field(default_factory=list)     # 已请求过的唯一 URL（增益基线）
    last_gain: int = 0                                     # 上一轮信息增益
    zero_gain_streak: int = 0
    # 目标连续不可达的轮数：端口关闭/拒绝/超时，连续两轮就收尾，别把剩余轮次空烧。
    unreachable_rounds: int = 0
    # 连续 no_finding 轮数：用于轮数收敛（默认轮数跑满太贵，目标没料时应早收）
    no_finding_streak: int = 0
    # 连续未产出 confirmed 的轮数（suspected/no_finding 都算），用于轮数收敛
    unproductive_streak: int = 0                              # 连续 0 增益轮数

    # ── skill 手册命中度量（P1）──────────────────────────────────
    # 服务端每轮把手册块注入 Planner 提示词，但"注入了"不等于"用上了"。
    # skill_blocks 记录最近一次注入的块 id（文件#块id），skill_stats 累计
    # injected / used（used = 块首行 payload 原样出现在本轮任务参数里）。
    skill_blocks: List[str] = Field(default_factory=list)
    skill_stats: Dict[str, int] = Field(default_factory=lambda: {"injected": 0, "used": 0})

    # 目标分析：根据 URL 特征筛选出的适用方向（为空表示全部方向适用）
    applicable_directions: Optional[List[str]] = None

    # 威胁建模（§4）：首轮强制产出，后续轮作为攻击面切分的种子输入
    # 结构: {
    #   "assets": ["高价值资产描述", ...],                    # 资产清单
    #   "trust_boundaries": [{"name","desc"}, ...],          # 信任边界
    #   "entry_points": [{"id":"EP1","url","method","params":[...],
    #                     "auth_required":bool,"reachable":bool}, ...]  # 入口点
    #   "counterexamples": ["反例假设（自认安全、待证伪的点）", ...],
    # }
    threat_model: Optional[Dict[str, Any]] = None
    threat_model_failures: int = 0   # 首轮威胁模型无效的连续次数（Layer 2b 门禁用）

    # ── 链自动推进（P0，Layer 2a）────────────────────────────────
    # executor 在拿到认证会话后按链的 blocked_at/next 生成的确定性任务；
    # 下一轮 planner 必须把它们排在最前面（注入后清空，只执行一次）。
    deterministic_tasks: List[Dict[str, Any]] = Field(default_factory=list)

    # ── 计划驱动流程 ──────────────────────────────────────────────
    # 首轮规划确定的总思考轮数（后续轮次按此推进，末轮自动收尾总结）
    total_rounds: Optional[int] = None
    # 测试文档：首轮生成，中间轮修订增补（directions[].cases[].status: pending/done/found/failed）
    test_plan: Optional[Dict[str, Any]] = None
    # 利用链进度：跨轮要素沉淀（源码片段/关键接口/序列化点/绕过的正则等），
    # 注入 Planner 提示词让多步利用的下一跳基于已有要素，而非从头重新探测
    chain_notes: List[str] = Field(default_factory=list)
    # 确定性 confirm 的负证据账本："url|param|value" → verdict（refuted/inconclusive）
    # chain.note_trial 写、_is_refuted 读；缺字段会让已证伪任务每轮重复排。
    chain_trials: Dict[str, str] = Field(default_factory=dict)
    # 覆盖账本："path?param" → 已尝试次数；untried_params 由执行历史统计
    used_route_params: Dict[str, int] = Field(default_factory=dict)
    shape_stats: Dict[str, Dict[str, int]] = Field(default_factory=dict)
    untried_params: List[str] = Field(default_factory=list)
    # 覆盖账本："path?param" → 已尝试次数；untried_params 由执行历史统计
    used_route_params: Dict[str, int] = Field(default_factory=dict)
    untried_params: List[str] = Field(default_factory=list)

    # ── 组合利用工作记忆（多漏洞联动核心）─────────────────────
    # 攻击资产面板：跨轮累积的结构化资产——已到手的"牌"
    # 每项: {"kind": endpoint|param|source-code|credential|cookie|filter-rule|
    #         injection-primitive|file-read-primitive|rce-primitive|other,
    #        "desc": 一句话描述, "evidence": 原文证据片段, "round": 轮次}
    assets: List[Dict[str, Any]] = Field(default_factory=list)
    # 未破门槛：阻碍利用链推进的关卡（过滤规则/权限限制/二次校验等），
    # Planner 每轮必须为每个门槛安排突破尝试任务
    # 每项: {"desc": 一句话描述, "evidence": 原文证据, "round": 轮次}
    blockers: List[Dict[str, Any]] = Field(default_factory=list)
    # 证据原文库：服务端自动从每轮执行结果提取的高价值证据原文（防摘要丢细节）
    # 每项: {"id": 递增编号, "kind": 证据类型, "content": 原文摘录, "round": 轮次}
    evidence_vault: List[Dict[str, Any]] = Field(default_factory=list)

    # ── 侦察种子（主动扫描 + 被动 OSINT，任务开始前服务端自动执行）────
    # kind: tech|cve-match|exposure|info（nuclei）、port（nmap）、directory（ffuf）、
    #       subdomain|historical-url|dns-record（被动 OSINT）
    # 每项: {"kind", "desc": 一句话, "evidence": 原文, "covered": false(未验证)/true(已并入测试)}
    # Planner 每轮可见：优先利用种子规划任务，禁止重复扫描已覆盖项
    scan_seeds: List[Dict[str, Any]] = Field(default_factory=list)


class ReflectorContext(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    reflection_log: List[Dict[str, Any]] = Field(default_factory=list)
    validated_patterns: List[Dict[str, Any]] = Field(default_factory=list)
    persistent_insights: List[STEExperience] = Field(default_factory=list)
    failure_patterns: Dict[str, int] = Field(default_factory=dict)

    # 停滞检测：连续无实质进展的轮次计数
    stall_counter: int = 0
    last_focus: Optional[str] = None   # 上一轮记录的 vuln_focus，用于检测方向是否切换

    def add_reflection(self, reflection: Dict[str, Any]) -> None:
        """追加反思记录，超出上限时丢弃最旧的。"""
        self.reflection_log.append(reflection)
        if len(self.reflection_log) > _MAX_REFLECTION_LOG:
            self.reflection_log = self.reflection_log[-_MAX_REFLECTION_LOG:]

    def record_failure(self, error: str) -> None:
        """累计失败模式，超出上限时清理低频条目。"""
        self.failure_patterns[error] = self.failure_patterns.get(error, 0) + 1
        if len(self.failure_patterns) > _MAX_FAILURE_PATTERNS:
            # 保留出现次数最多的一半
            sorted_items = sorted(self.failure_patterns.items(), key=lambda x: x[1], reverse=True)
            self.failure_patterns = dict(sorted_items[: _MAX_FAILURE_PATTERNS // 2])

    def tick_stall(self, has_new_finding: bool, current_focus: Optional[str],
                   stall_threshold: int = 8) -> bool:
        """更新停滞计数器，返回是否应触发 pivot。

        - 方向切换后重置计数器
        - 有新发现时重置计数器
        - 连续 stall_threshold 轮无新发现且方向未变 → 触发 pivot
        """
        if current_focus != self.last_focus:
            self.stall_counter = 0
            self.last_focus = current_focus
            return False
        if has_new_finding:
            self.stall_counter = 0
            return False
        self.stall_counter += 1
        return self.stall_counter >= stall_threshold


class ExecutorContext(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    execution_history: List[Dict[str, Any]] = Field(default_factory=list)
    last_result: Optional[Dict[str, Any]] = None
    # session_id -> {"type": "python"|"shell", "created_at": float}
    active_sessions: Dict[str, Any] = Field(default_factory=dict)

    def add_results(self, results: List[Dict[str, Any]]) -> None:
        """追加执行结果，超出上限时丢弃最旧的。"""
        self.execution_history.extend(results)
        if len(self.execution_history) > _MAX_EXECUTION_HISTORY:
            self.execution_history = self.execution_history[-_MAX_EXECUTION_HISTORY:]
        if results:
            self.last_result = results[-1]

    def register_session(self, session_id: str, session_type: str) -> None:
        import time
        self.active_sessions[session_id] = {
            "type": session_type,
            "created_at": time.time(),
        }

    def remove_session(self, session_id: str) -> None:
        self.active_sessions.pop(session_id, None)


class DeepAgentState(BaseModel):
    """LangGraph 状态对象"""
    model_config = ConfigDict(arbitrary_types_allowed=True)

    messages: List[Dict[str, Any]] = Field(default_factory=list)
    current_goal: str = ""
    session_id: str = ""
    execution_round: int = 0

    planner: PlannerContext = Field(default_factory=PlannerContext)
    reflector: ReflectorContext = Field(default_factory=ReflectorContext)
    executor: ExecutorContext = Field(default_factory=ExecutorContext)

    current_tasks: List[Dict[str, Any]] = Field(default_factory=list)
    current_results: List[Dict[str, Any]] = Field(default_factory=list)

    should_continue: bool = True
    veto_triggered: bool = False
    compression_needed: bool = False
    final_report: Optional[str] = None  # 收尾节点生成的总结报告
    # 收尾形态："full"=完整报告（真的跑完了）；"brief"=对话式小结（还在等用户/没有结论）。
    # 旧实现无论停在哪儿都生成八节报告，用户看完一轮就要读一篇文档（2026-12-04 反馈）。
    report_kind: str = "full"
