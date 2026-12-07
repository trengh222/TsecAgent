// TsecAgent 前端主逻辑：会话列表 + WS 事件状态机 + 卡片/时间线渲染。
// 事件协议见 deepagent/chat_server.py（session_state/start/scan_*/test_plan/progress/
// question/answer_ack/delta/delta_end/done/interrupted/error/suspended）。
import { WSClient } from "./ws.js";
import { el, esc, md, STATUS_LABEL } from "./render.js";

const $ = (s) => document.querySelector(s);
const stream = $("#stream");
const WELCOME_HTML = $("#welcome") ? $("#welcome").outerHTML : "";
const input = $("#input");
const sendBtn = $("#send");
const stopBtn = $("#stopBtn");
const runPill = $("#runPill");
const connPill = $("#conn");
const titleEl = $("#title");

const LS_KEY = "tsec.sessions.v1";
const state = {
  sid: null,
  busy: false,
  runFlow: null,      // 当前运行的容器：测绘条 + 轮次卡 + 报告卡都在里面
  scanCard: null,
  planCard: null,
  tlCard: null,
  rounds: new Map(),  // round -> 轮次卡
  reportLive: null,   // 正在流式写入的报告块
  reportBody: null,
  questions: new Map(), // qid -> element
};

// ── 会话列表 ────────────────────────────────────────────────────────────────
function loadSessions() {
  try { return JSON.parse(localStorage.getItem(LS_KEY) || "[]"); } catch { return []; }
}
function saveSessions(list) {
  localStorage.setItem(LS_KEY, JSON.stringify(list.slice(0, 40)));
}
function touchSession(sid, title) {
  const list = loadSessions().filter((s) => s.sid !== sid);
  list.unshift({ sid, title: title || "新任务", ts: Date.now() });
  saveSessions(list);
  renderSessions();
}
function renderSessions() {
  const box = $("#sessions");
  box.innerHTML = "";
  for (const s of loadSessions()) {
    const n = el("div", "sess" + (s.sid === state.sid ? " active" : ""), s.title || s.sid);
    n.title = s.sid;
    n.onclick = () => switchSession(s.sid, s.title);
    box.appendChild(n);
  }
}

// ── 连接 ────────────────────────────────────────────────────────────────────
let ws = null;
function connect() {
  ws?.close();
  ws = new WSClient(state.sid, {
    onOpen: () => setConn(true),
    onClose: () => { setConn(false); setBusy(false); },
    onEvent: onEvent,
  });
  ws.connect();
}
function setConn(on) {
  connPill.textContent = on ? "已连接" : "未连接";
  connPill.classList.toggle("on", on);
}
function setBusy(b) {
  state.busy = b;
  stopBtn.disabled = !b;
  sendBtn.classList.toggle("follow", b);
  sendBtn.title = b ? "追问（会插入当前任务）" : "发送（Enter）";
  runPill.textContent = b ? "运行中" : "空闲";
  runPill.className = "pill" + (b ? " run" : "");
  const box = $("#composerState");
  if (box) box.textContent = b ? "运行中：输入会作为补充要求插入当前任务" : "";
  updateSendState();
}

// ── 输入框：自增高 + 发送按钮可用态 ────────────────────────────────────────
function autosize() {
  input.style.height = "auto";
  input.style.height = Math.min(input.scrollHeight || 44, 200) + "px";
}
function updateSendState() {
  const has = !!input.value.trim();
  sendBtn.disabled = !has || !ws;
  sendBtn.classList.toggle("empty", !has);
}

function switchSession(sid, title) {
  state.sid = sid;
  state.planCard = state.tlCard = state.reportLive = state.reportBody = null;
  state.statusEl = null;
  state.questions.clear();
  stream.innerHTML = WELCOME_HTML;
  titleEl.textContent = title || sid;
  renderSessions();
  setBusy(false);
  connect();
}

function newSession() {
  const sid = "s_" + Date.now().toString(36);
  touchSession(sid, "新任务");
  switchSession(sid, "新任务");
}
$("#newChat").onclick = newSession;

// ── 发送 ────────────────────────────────────────────────────────────────────
function send() {
  const text = input.value.trim();
  if (!text) return;
  if (!ws) return;
  const ok = state.busy
    ? ws.send({ type: "steer", content: text })
    : ws.send({ type: "goal", goal: text, thread_id: state.sid, max_iterations: Number($("#maxIter").value) });
  if (!ok) { toast("连接未就绪，稍后重试"); return; }
  if (state.busy) {
    addMsg("user", text);
    addSys("已把补充要求插入当前任务（steering），下一轮规划会带上。");
  } else {
    $("#welcome")?.remove();
    addMsg("user", text);
    setBusy(true);
    touchSession(state.sid, text.slice(0, 24));
    titleEl.textContent = text.slice(0, 40);
  }
  input.value = "";
  autosize();
  updateSendState();
  input.focus();
}
sendBtn.onclick = send;
input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); }
});
input.addEventListener("input", () => { autosize(); updateSendState(); });
stopBtn.onclick = () => {
  ws?.send({ type: "interrupt" });
  addSys("已请求停止当前任务…");
};
$("#clearMem").onclick = () => {
  if (!confirm("清空服务端本会话记忆（历史 + 待答问题）？")) return;
  ws?.send({ type: "clear_memory" });
};

// ── 渲染基元 ────────────────────────────────────────────────────────────────
function addMsg(kind, text) {
  if (kind === "agent") return addAgent(text);
  const n = el("div", "msg " + kind);
  n.textContent = text;
  stream.appendChild(n);
  scroll();
  return n;
}

// agent 回复：头像 + 气泡（markdown），用于追问回答 / 本轮小结 / 无报告的收尾
function addAgent(text, label) {
  const row = el("div", "msg agent");
  row.appendChild(el("div", "avatar", "A"));
  const bubble = el("div", "bubble");
  if (label) bubble.appendChild(el("div", "label", label));
  const body = el("div", "md");
  body.innerHTML = md(text || "");
  bubble.appendChild(body);
  row.appendChild(bubble);
  stream.appendChild(row);
  scroll();
  return row;
}
function addSys(text) {
  const n = el("div", "msg sys", text);
  stream.appendChild(n);
  scroll();
  return n;
}
function scroll() { stream.scrollTop = stream.scrollHeight; }
function toast(text) {
  const n = addSys(text);
  setTimeout(() => n.remove(), 4000);
}
function card(cls) {
  const c = el("div", "card " + (cls || ""));
  (state.runFlow || stream).appendChild(c);
  scroll();
  return c;
}

// —— 上次运行快照（服务端 run_state）：刷新/重开后立刻知道"上次跑到哪" ——
function renderSnapshot(s) {
  const c = el("div", "snap-strip");
  c.appendChild(el("span", "ic", "↺"));
  const main = el("div", "snap-main");
  const bits = [];
  if (s.target) bits.push(String(s.target));
  if (s.stop_reason) bits.push(`上次停止：${s.stop_reason}`);
  if (s.rounds) bits.push(`${s.rounds} 轮`);
  if (s.report_chars) bits.push(`报告 ${s.report_chars} 字`);
  main.appendChild(el("div", "t", bits.join(" · ") || "有上次运行记录"));
  if (s.questions && s.questions.length) {
    main.appendChild(el("div", "meta dim",
      `待答问题 ${s.questions.length} 条：` + s.questions.map((q) => q.id || "").join(" / ")));
  }
  c.appendChild(main);
  const btn = el("button", "ghost", "看上次报告");
  btn.onclick = async () => {
    try {
      const r = await fetch(`/api/sessions/${encodeURIComponent(state.sid)}/state`);
      const j = await r.json();
      if (j.has_report) toast(`上次报告约 ${j.report_chars} 字；可直接问"把上次报告发我"`);
      else toast("上次没有落盘报告");
    } catch { toast("读取失败"); }
  };
  c.appendChild(btn);
  stream.prepend(c);
  scroll();
}

// —— 测绘条：与轮次卡同属一条运行流，不再单独开时间线 ——
function renderScan(d) {
  if (!state.scanCard) {
    const c = el("div", "scan-strip");
    c.appendChild(el("span", "ic", "◎"));
    c.appendChild(el("span", "title", "测绘"));
    c.appendChild(el("span", "meta dim", "进行中"));
    (state.runFlow || stream).appendChild(c);
    state.scanCard = c;
    scroll();
  }
  const c = state.scanCard;
  const meta = c.querySelector(".meta");
  if (d.phase === "run") {
    c.dataset.target = d.target || "";
    meta.textContent = d.target ? `正在测 ${d.target}` : "进行中";
  } else if (d.phase === "seed") {
    c.classList.add("done");
    c.querySelector(".ic").textContent = "✓";
    meta.textContent = `种子 ${d.count ?? "?"} 条` + (d.reused ? "（复用上次测绘）" : "");
  }
  scroll();
}

// —— 运行状态条：当前在做什么（规划/执行/复核/等待）—— 放在运行流顶部 ——
const NODE_LABEL = {
  planner: "正在规划本轮任务",
  executor: "正在执行任务",
  executor_mid: "正在执行任务",
  reflector: "正在复核结果",
  summarizer: "正在总结",
  compressor: "正在压缩上下文",
  pause: "等你的回答",
};
function setRunStatus(text, meta) {
  if (!state.runFlow) return;
  if (!state.statusEl) {
    const n = el("div", "run-status");
    n.appendChild(el("span", "dot"));
    n.appendChild(el("span", "st", ""));
    n.appendChild(el("span", "dim", ""));
    state.runFlow.appendChild(n);
    state.statusEl = n;
  }
  state.statusEl.querySelector(".st").textContent = text || "运行中";
  state.statusEl.querySelector(".dim").textContent = meta || "";
}
function clearRunStatus() {
  state.statusEl?.remove();
  state.statusEl = null;
}

// ── 事件 ────────────────────────────────────────────────────────────────────
function onEvent(d) {
  switch (d.type) {
    case "session_state":
      if (d.has_history) {
        // 服务端有历史（含落盘的事件流）：清空视图，等随后回放重建
        if (!state.busy) stream.innerHTML = "";
        state.planCard = state.tlCard = null;
        state.runFlow = null;
        state.rounds = new Map();
        state.questions = new Map();
        state.statusEl = null;
        state.scanCard = null;
      } else {
        state.planCard = state.tlCard = null;
        state.runFlow = null;
        state.rounds = new Map();
        if (d.snapshot && d.snapshot.has_snapshot) renderSnapshot(d.snapshot);
      }
      break;
    case "start": {
      const flow = el("div", "run-flow");
      const head = el("div", "run-head");
      head.appendChild(el("span", "tag", d.run_id ? "run " + String(d.run_id).slice(-6) : "run"));
      head.appendChild(el("span", "", d.resumed ? "继续上次任务" : "开始新任务"));
      if (d.resumed) head.appendChild(el("span", "tag resume", "已续跑"));
      flow.appendChild(head);
      stream.appendChild(flow);
      state.runFlow = flow;
      state.scanCard = null;
      state.planCard = state.tlCard = state.reportLive = state.reportBody = null;
      state.rounds = new Map();
      state.statusEl = null;
      setBusy(true);
      setRunStatus("正在启动…", "");
      scroll();
      break;
    }
    case "scan_start":
      renderScan({ target: d.target, phase: "run" });
      setRunStatus("正在测绘攻击面", d.target || "");
      break;
    case "scan_seeds": {
      renderScan({ count: d.count, reused: d.reused, phase: "seed" });
      setRunStatus("测绘完成", `${d.count ?? "?"} 条种子`);
      break;
    }
    case "test_plan":
      renderPlan(d);
      break;
    case "tool_start":
      toolRow(roundCard(d.round), d, "start");
      setRunStatus(`执行 ${d.tool || "任务"}`, d.round != null ? `第 ${d.round} 轮` : "");
      break;
    case "tool_end":
      toolRow(roundCard(d.round), d, "end");
      break;
    case "progress":
      setRunStatus(NODE_LABEL[d.node] || "运行中", d.round != null ? `第 ${d.round} 轮` : "");
      renderProgress(d);
      break;
    case "question":
      for (const q of d.questions || []) renderQuestion(q, d);
      break;
    case "answer_ack":
    case "answer_saved":
      markAnswered(d.id, d.answer, d.type === "answer_ack");
      // S5：服务端同一轮内被唤醒（run 还在跑，不是新开一次 run）
      if (d.inline) {
        addSys("↩ 已回到同一轮：agent 从卡点继续（没有重新测绘）。");
        scroll();
      }
      break;
    case "suspended":
      addSys("⏸ 已挂起：回答上面的问题后会从该链继续（不需要重跑）。");
      break;
    case "delta":
      appendDelta(d.text);
      break;
    case "delta_end":
      finalizeDelta();
      break;
    case "done":
      renderDone(d);
      break;
    case "interrupted":
      clearRunStatus();
      addSys("任务已停止。" + (d.message || ""));
      setBusy(false);
      break;
    case "error":
      clearRunStatus();
      addSys("错误：" + (d.message || "未知错误"));
      setBusy(false);
      break;
    case "memory_cleared":
      clearRunStatus();
      stream.innerHTML = "";
      state.runFlow = state.scanCard = state.planCard = state.reportLive = null;
      state.rounds = new Map();
      addSys("会话记忆已清空。");
      setBusy(false);
      break;
    case "steer_ack":
      break;
    default:
      break;
  }
}

// ── 轮次卡片（S2）：一轮 = 一张卡，卡里是工具行 + 结论 ──────────────────────
function roundCard(round) {
  state.rounds = state.rounds || new Map();
  const key = String(round ?? "?");
  let c = state.rounds.get(key);
  if (c) return c;

  c = card("round");
  const head = el("div", "round-head");
  head.appendChild(el("h3", null, `第 ${key} 轮`));
  const badge = el("span", "meta dim", "进行中");
  head.appendChild(badge);
  c.appendChild(head);
  const body = el("div", "body");
  c.appendChild(body);
  const tools = el("div", "tools");
  body.appendChild(tools);
  const tail = el("div", "round-tail");
  body.appendChild(tail);
  head.onclick = () => c.classList.toggle("collapsed");
  c._tools = tools; c._tail = tail; c._badge = badge; c._toolRows = new Map();
  state.rounds.set(key, c);
  scroll();
  return c;
}

// 工具输出美化：看起来是 JSON 就缩进，否则原样（截断保护在服务端已做）
function pretty(text) {
  const t = String(text || "").trim();
  if (!t) return "";
  if (t.startsWith("{") || t.startsWith("[")) {
    try { return JSON.stringify(JSON.parse(t), null, 2); } catch { /* 不是完整 JSON */ }
  }
  return t;
}

function toolRow(c, evt, phase) {
  let row = c._toolRows.get(evt.id);
  if (!row) {
    row = el("div", "tool-row pending");
    row.appendChild(el("span", "ic", "○"));
    const main = el("div", "tool-main");
    main.appendChild(el("span", "tn", evt.tool || "tool"));
    main.appendChild(el("span", "ta", evt.args || ""));
    row.appendChild(main);
    row.appendChild(el("span", "tb", "待执行"));
    const detail = el("div", "tool-detail");
    row.appendChild(detail);
    row._detail = detail;
    row.onclick = (e) => { e.stopPropagation(); row.classList.toggle("open"); };
    c._toolRows.set(evt.id, row);
    c._tools.appendChild(row);
    scroll();
  }
  if (phase === "start") {
    if (evt.desc) row._detail.textContent = evt.desc;
    return row;
  }

  const ok = evt.ok !== false;
  row.classList.remove("pending", "running");
  row.classList.add(ok ? "ok" : "fail");
  row.querySelector(".ic").textContent = ok ? "✓" : "✗";
  const b = evt.brief || {};
  const bits = [];
  if (b.status !== undefined) bits.push(String(b.status));
  if (b.len !== undefined) bits.push(`${b.len}B`);
  if (b.elapsed !== undefined) bits.push(`${b.elapsed}s`);
  if (evt.facts_added) bits.push(`+${evt.facts_added} 事实`);
  if (b.proxy_error) bits.push("代理错误");
  if (b.error) bits.push(String(b.error).slice(0, 40));
  row.querySelector(".tb").textContent = bits.join(" · ") || (ok ? "完成" : "失败");

  const detail = [];
  if (evt.desc) detail.push(evt.desc);
  if (b.url) detail.push(b.url);
  if (evt.preview) detail.push("── 输出 ──\n" + pretty(evt.preview));
  row._detail.textContent = detail.join("\n");
  return row;
}

function renderRoundProgress(d) {
  const c = roundCard(d.round);
  const node = d.node || "";
  c._badge.textContent = d.stop_reason && d.stop_reason !== "running" ? d.stop_reason : (node || "进行中");

  if (d.reasoning) {
    if (!c._think) {
      const t = el("div", "think");
      const head = el("div", "think-head");
      head.appendChild(el("span", "spin"));
      head.appendChild(el("span", "chev", "▾"));
      head.appendChild(el("span", null, "思考过程"));
      const nodeTag = el("span", "chip", "");
      head.appendChild(nodeTag);
      const body = el("div", "think-body");
      head.onclick = () => t.classList.toggle("collapsed");
      t.appendChild(head);
      t.appendChild(body);
      if (c._tools && c._tools.parentNode) c._tools.parentNode.insertBefore(t, c._tools);
      else c._tail.appendChild(t);
      c._think = t; c._thinkBody = body; c._thinkNode = nodeTag;
    }
    c._thinkNode.textContent = node || "reasoning";
    c._thinkBody.textContent = String(d.reasoning).slice(0, 4000);
    // 有结论后默认折叠（还在跑时展开，方便看实时进展）
    if (d.summary) {
      c._think.classList.add("collapsed");
      c._think.querySelector(".spin")?.remove();
    }
  }
  if (d.summary) {
    if (!c._sum) { c._sum = el("div", "round-summary"); c._tail.appendChild(c._sum); }
    c._sum.innerHTML = md(String(d.summary).slice(0, 4000));
  }
  if (Array.isArray(d.key_findings) && d.key_findings.length) {
    if (!c._find) { c._find = el("div", "findings"); c._tail.appendChild(c._find); }
    c._find.innerHTML = "";
    for (const f of d.key_findings.slice(0, 6)) {
      const lvl = String(f.level || f.severity || "").toLowerCase();
      const row = el("div", "finding " + (lvl.includes("confirm") ? "confirmed" : ""));
      row.textContent = `• ${f.title || f.description || f.vuln_type || String(f)}`;
      c._find.appendChild(row);
    }
  }
  if (d.focus && d.focus.next_node) {
    if (!c._focus) { c._focus = el("div", "meta dim"); c._tail.appendChild(c._focus); }
    c._focus.textContent = `本轮焦点：${d.focus.next_node}` +
      (d.focus.rounds_spent != null ? `（该链已用 ${d.focus.rounds_spent}/${d.focus.round_budget ?? "?"} 轮）` : "");
  }
  if (d.stop_reason && d.stop_reason !== "running") runPill.textContent = d.stop_reason;
  scroll();
}

function timelineCard() {          // 兼容旧调用（错误流等），单卡承载
  state.tlCard = state.tlCard || (() => {
    const c = card("timeline");
    c.appendChild(el("h3", null, "事件"));
    c.appendChild(el("div", "body"));
    c._body = c.querySelector(".body");
    return c;
  })();
  return state.tlCard;
}
function tlItem(c, cls, text) {
  const row = el("div", "tl " + cls);
  row.appendChild(el("span", "dot"));
  row.appendChild(el("span", "t", text));
  c._body.appendChild(row);
  scroll();
}

function renderPlan(d) {
  if (!state.planCard) {
    state.planCard = card("plan");
    const head = el("div", "card-head");
    head.appendChild(el("h3", null, "测试文档"));
    const toggle = el("span", "meta dim", "展开 ▾");
    head.appendChild(toggle);
    state.planCard.appendChild(head);
    state.planCard.appendChild(el("div", "body"));
    head.onclick = () => {
      state.planCard.classList.toggle("collapsed");
      toggle.textContent = state.planCard.classList.contains("collapsed") ? "展开 ▾" : "收起 ▴";
    };
    state.planCard.classList.add("collapsed");
    try {
      const flow = state.runFlow;
      if (flow && state.planCard.parentNode === flow) {
        const anchor = flow.querySelector(".run-status") || flow.querySelector(".scan-strip");
        if (anchor && anchor.nextSibling) flow.insertBefore(state.planCard, anchor.nextSibling);
        else if (anchor) flow.appendChild(state.planCard);
        else if (flow.firstChild) flow.insertBefore(state.planCard, flow.firstChild);
      }
    } catch { /* 忽略：顺序不对也不影响可用 */ }
  }
  const body = state.planCard.querySelector(".body");
  body.innerHTML = "";
  const dirs = d.plan?.directions || [];
  const cases = dirs.reduce((n, x) => n + (x.cases || []).length, 0);
  body.appendChild(el("div", "meta dim",
    `第 ${d.round ?? "?"} / ${d.total_rounds ?? "?"} 轮 · 方向 ${dirs.length} 个 · 用例 ${cases} 条`));
  for (const dir of dirs.slice(0, 12)) {
    const h = el("div", "case", "");
    h.appendChild(el("span", "st", dir.id || ""));
    h.appendChild(el("span", null, dir.title || ""));
    body.appendChild(h);
    for (const c of (dir.cases || []).slice(0, 8)) {
      const st = String(c.status || "pending");
      const row = el("div", "case " + st);
      row.appendChild(el("span", "st", STATUS_LABEL[st] || st));
      row.appendChild(el("span", null, `${c.id ? c.id + " " : ""}${c.desc || ""}${c.blocked_by ? `（卡在 ${c.blocked_by}）` : ""}`));
      body.appendChild(row);
    }
  }
  scroll();
}

function renderProgress(d) {
  renderRoundProgress(d);
}

function renderQuestion(q, evt) {
  const qid = String(q.id || "");
  if (!qid || state.questions.has(qid)) return;
  const kind = String(q.kind || "").toLowerCase();
  const cls = kind === "consent" || kind === "scope" ? "consent" : "question";
  const c = card(cls);
  c.classList.add("flash");
  setTimeout(() => c.classList.remove("flash"), 2600);
  const head = el("div", "q-head");
  head.appendChild(el("span", "q-kind", {
    consent: "需要授权", scope: "范围确认", credential: "需要凭据",
    param: "需要参数", generic: "需要补充", budget: "口令预算",
  }[kind] || "需要补充"));
  if (q.consent_class) head.appendChild(el("span", "tag", `类别 ${q.consent_class}`));
  if (q.cap) head.appendChild(el("span", "tag", `上限 ${q.cap} 次`));
  head.appendChild(el("span", "meta dim", qid));
  c.appendChild(head);
  c.appendChild(el("div", "q", q.question || "需要你补充前提"));
  const meta = [];
  if (q.reason) meta.push("原因：" + q.reason);
  if (q.next_step) meta.push("回答后：" + q.next_step);
  if (q.case_id || q.scenario) meta.push("影响范围：" + [q.case_id && "用例 " + q.case_id, q.scenario && "场景 " + q.scenario].filter(Boolean).join(" / "));
  if (meta.length) c.appendChild(el("div", "meta", meta.join("\n")));

  const opts = el("div", "opts");
  for (const opt of (q.options || []).slice(0, 5)) {
    const b = el("button", "btn small", opt);
    b.onclick = () => answer(qid, opt, c);
    opts.appendChild(b);
  }
  c.appendChild(opts);
  const ta = el("textarea");
  ta.rows = 2;
  ta.placeholder = "或用文字补充（账号/口令、Cookie、URL、参数…）";
  c.appendChild(ta);
  const sendOne = el("button", "btn small primary", "提交");
  sendOne.onclick = () => { const v = ta.value.trim(); if (v) answer(qid, v, c); };
  const row = el("div", "submit-row");
  row.appendChild(sendOne);
  c.appendChild(row);
  state.questions.set(qid, c);
  scroll();
  try { c.scrollIntoView({ block: "center", behavior: "smooth" }); } catch { /* 忽略 */ }
}

function answer(qid, text, node) {
  if (!ws?.send({ type: "answer", id: qid, answer: text })) { toast("连接断开，回答未发送"); return; }
  markAnswered(qid, text, true);
}

function markAnswered(qid, text, ack) {
  const n = state.questions.get(qid);
  if (!n) return;
  if (n.querySelector(".answered")) return;
  n.classList.add("answered");
  n.querySelector(".opts")?.remove();
  const line = el("div", "answered", `${ack ? "已提交" : "已记录"}：${text}`);
  n.appendChild(line);
}

function renderFindings(list) {
  const c = card("findings-strip");
  c.appendChild(el("div", "fs-head", "发现清单 · 机器判定（报告只认 L1/L2）"));
  const tiers = [
    ["漏洞（已确认 L1/L2）", (f) => f.reportable],
    ["疑似（L3，不进漏洞节）", (f) => !f.reportable && f.confidence !== "L4"],
    ["已排除（L4）", (f) => f.confidence === "L4"],
  ];
  for (const [name, pred] of tiers) {
    const rows = list.filter(pred);
    if (!rows.length) continue;
    c.appendChild(el("div", "fs-tier", name + " · " + rows.length));
    for (const f of rows) {
      const cls = f.reportable ? "ok" : (f.confidence === "L4" ? "no" : "maybe");
      const row = el("div", "fs-row " + cls);
      row.appendChild(el("span", "fs-badge", f.confidence || "?"));
      row.appendChild(el("span", "fs-title", f.title || f.vuln_type || ""));
      row.appendChild(el("span", "fs-meta",
        [f.url, f.param ? "param=" + f.param : "", f.verification ? "对抗验证：" + f.verification : ""]
          .filter(Boolean).join(" · ")));
      c.appendChild(row);
    }
  }
}

function renderDone(d) {
  finalizeDelta();
  if (d.findings && d.findings.length) renderFindings(d.findings);
  const isBrief = d.report_kind === "brief";
  if (d.final_report && isBrief) {
    // 小结：对话式收尾（还在等用户 / 没有结论）——直接当 agent 回复，不用报告卡
    addAgent(d.final_report, "本轮小结");
    if (d.suspended) addSys("⏸ 等你回答上面的问题，回答后从卡点继续。");
  } else if (d.final_report) {
    const c = card("report");
    const head = el("div", "report-head");
    head.appendChild(el("h3", null, "最终报告"));
    const tools = el("div", "report-tools");
    const copyBtn = el("button", "ghost", "复制");
    copyBtn.onclick = async () => {
      try { await navigator.clipboard.writeText(d.final_report); toast("报告已复制"); }
      catch { toast("复制失败，可手动选中"); }
    };
    const dlBtn = el("button", "ghost", "下载 .md");
    dlBtn.onclick = () => {
      const blob = new Blob([d.final_report], { type: "text/markdown;charset=utf-8" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `report-${state.sid || "session"}.md`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 3000);
    };
    tools.appendChild(copyBtn);
    tools.appendChild(dlBtn);
    head.appendChild(tools);
    c.appendChild(head);
    const body = el("div", "body md");
    body.innerHTML = md(d.final_report);
    c.appendChild(body);
    if (d.goal_artifact?.token) {
      c.appendChild(el("div", "artifact", "🎯 已拿到目标物：" + d.goal_artifact.token));
    }
    if (d.suspended) {
      c.appendChild(el("div", "suspended", "⏸ 已挂起，等待你的回答（回答后自动从卡点继续）"));
    }
  } else if (d.summary) {
    // 追问回答 / 没有报告的收尾：也是 agent 回复，不是"结论卡"
    addAgent(d.summary, d.mode === "chat" ? "追问回答" : (d.mode === "progress" ? "情况汇报" : ""));
  }
  clearRunStatus();
  if (d.mode === "chat") runPill.className = "pill";
  if (d.stop_reason) {
    runPill.textContent = d.stop_reason;
    runPill.className = "pill " + (d.stop_reason === "goal_achieved" ? "done" : "bad");
  }
  if (state.runFlow) {
    const foot = el("div", "run-foot");
    foot.appendChild(el("span", "tag", d.stop_reason || "结束"));
    const bits = [];
    if (d.duration) bits.push(`${Math.round(d.duration / 1000)}s`);
    if (d.report_chars) bits.push(`报告 ${d.report_chars} 字`);
    if (d.metrics?.rounds) bits.push(`${d.metrics.rounds} 轮`);
    if (bits.length) foot.appendChild(el("span", "meta dim", bits.join(" · ")));
    state.runFlow.appendChild(foot);
    state.runFlow = null;
  }
  setBusy(false);
  scroll();
}

// ── 流式报告 ────────────────────────────────────────────────────────────────
function appendDelta(text) {
  if (!text) return;
  if (!state.reportLive) {
    const c = card("report");
    c.appendChild(el("h3", null, "报告（生成中）"));
    const body = el("div", "body live");
    c.appendChild(body);
    state.reportLive = c;
    state.reportBody = body;
    state._deltaBuf = "";
  }
  state._deltaBuf += text;
  state.reportBody.textContent = state._deltaBuf;
  scroll();
}

function finalizeDelta() {
  if (!state.reportLive) return;
  const body = state.reportBody;
  body.classList.remove("live");
  body.innerHTML = md(state._deltaBuf || "");
  state.reportLive = null; state.reportBody = null; state._deltaBuf = "";
  scroll();
}

// ── 启动 ────────────────────────────────────────────────────────────────────
(function boot() {
  const list = loadSessions();
  const qsid = new URLSearchParams(location.search).get("s");
  const sid0 = qsid || list[0]?.sid || ("s_" + Date.now().toString(36));
  const t0 = qsid ? ("会话 " + sid0) : (list[0]?.title || "新任务");
  state.sid = sid0;
  touchSession(sid0, t0);
  switchSession(sid0, t0);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { input.focus(); }
  });
  autosize();
  updateSendState();
})();
