# -*- coding: utf-8 -*-
"""动态子代理（LLM 技能）、handoff 交接与源码审计（PHP+Python）的测试。"""
import asyncio
import os
from types import SimpleNamespace

import pytest


def _planner(**kw):
    base = dict(
        param_diffs=[], auth_session="", surface={}, findings=[],
        agent_sessions={}, agent_spawn_queue=[], agent_spawn_keys=[],
        agent_spawn_round={}, agent_spawn_counts={}, agent_goals={},
        goal_specs={}, goal_spec_seq=0, handoffs=[], handoff_seq=0,
        subagent_results=[], subagent_next=[], chain_trials={},
        vuln_advance_counts={}, gadget_scan_root="", gadget_scan_requested=False,
        leaked_creds=[], credentials=[], agent_steps={},
        source_audit=None, gadget_scan=None, tree={}, target="http://t/",
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _state(pl, goal="http://t/ 拿 flag"):
    return SimpleNamespace(planner=pl, goal=goal, session_id="t1",
                           execution_round=1, current_tasks=[])


# ── 技能库 ──────────────────────────────────────────────────────────────────

def test_skill_registry_loads_and_validates():
    from deepagent.subagents import skill_registry
    names = skill_registry.names()
    assert "path-traversal" in names and "graphql" in names
    valid, errors = skill_registry.validate(["path-traversal", "graphql", "path-traversal"])
    assert valid == ["path-traversal", "graphql"] and not errors
    _, errors = skill_registry.validate(["nope"])
    assert errors and "nope" in errors[0]
    _, errors = skill_registry.validate(["path-traversal"] * 0 + skill_registry.names()[:6])
    assert any(str(skill_registry.MAX_SKILLS) in e for e in errors)
    tools = skill_registry.tools_for(["path-traversal"])
    assert "confirm_file_read" in tools
    doc = skill_registry.prompt_for(["path-traversal"])
    assert "path-traversal" in doc and "## 技能" in doc
    catalog = skill_registry.catalog()
    assert "path-traversal:" in catalog


def test_spawn_validates_skills_and_creates_dynamic_spec():
    from deepagent.subagents import orchestrator_tools as orch
    pl = _planner()
    state = _state(pl)
    out = orch.spawn(state, agent="api-reviewer", goal="把接口读一遍",
                     skills=["path-traversal"])
    assert out["spawned"] and out["skills"] == ["path-traversal"]
    spec = pl.goal_specs[out["spec_id"]]
    assert spec["kind"] == "dynamic" and spec["skills"] == ["path-traversal"]
    assert pl.agent_spawn_queue[-1]["skills"] == ["path-traversal"]
    bad = orch.spawn(state, agent="x", goal="y", skills=["no-such-skill"])
    assert not bad["spawned"] and "no-such-skill" in bad["error"]
    listing = orch.handle(state, {"tool": "list_subagent_skills", "arguments": {}})
    assert listing["ok"] and any(r["name"] == "graphql" for r in listing["skills"])


def test_spawn_rejects_unknown_agent_without_skills_and_autofills_skill_name():
    from deepagent.subagents import orchestrator_tools as orch
    from deepagent.subagents import skill_registry
    pl = _planner()
    state = _state(pl)
    unknown = orch.spawn(state, agent="pathprobe", goal="验证路径穿越")
    assert not unknown["spawned"] and "skills" in unknown["error"]
    assert unknown["available_skills"] == skill_registry.names()
    assert pl.agent_spawn_queue == [] and not pl.goal_specs

    auto = orch.spawn(state, agent="path-traversal", goal="验证路径穿越")
    assert auto["spawned"] and auto["skills"] == ["path-traversal"]
    spec = pl.goal_specs[auto["spec_id"]]
    assert spec["kind"] == "dynamic" and spec["skills"] == ["path-traversal"]
    assert pl.agent_spawn_queue[-1]["skills"] == ["path-traversal"]

    builtin = orch.spawn(state, agent="recon", goal="看一下静态目录")
    assert builtin["spawned"] and builtin["skills"] == []
    assert pl.goal_specs[builtin["spec_id"]]["kind"] == "builtin"


def test_skill_agent_plan_via_fake_llm(monkeypatch):
    from deepagent.subagents.skill_agent import SkillAgent

    class _FakeGw:
        def names(self):
            return ["http_request", "confirm_file_read", "spawn_agent"]

        def signature(self, tool):
            return {"properties": {"url": {}, "param": {}}}

    async def _fake_llm(llm, prompt, **kw):
        assert "path-traversal" in prompt
        return ('{"tasks": ['
                '{"tool": "confirm_file_read", "arguments": {"url": "http://t/dl", "param": "f"}, '
                '"belief": "尝试目录穿越"},'
                '{"tool": "spawn_agent", "arguments": {"agent": "x"}}'
                ']}')

    monkeypatch.setattr("deepagent.graph_support._llm_invoke_with_retry", _fake_llm)
    ag = SkillAgent("reader", ["path-traversal"], gateway=_FakeGw(), llm=object())
    assert "spawn_agent" not in ag.tools and "confirm_file_read" in ag.tools
    tasks = asyncio.run(ag.aplan(_state(_planner()), limit=2))
    assert len(tasks) == 1 and tasks[0].tool == "confirm_file_read"
    assert tasks[0].arguments["param"] == "f"


def test_skill_agent_tool_catalog_supports_gateway_signature():
    from deepagent.subagents.skill_agent import _tool_catalog

    class _ToolGatewayStyle:
        def signature(self, tool):
            if tool == "http_request":
                return {"url": {"required": True, "kind": "str", "default": ""},
                        "method": {"required": False, "kind": "str", "default": "GET"}}
            if tool == "confirm_file_read":
                return {"properties": {"url": {}, "param": {}}}
            return {}

    text = _tool_catalog(_ToolGatewayStyle(), ["http_request", "confirm_file_read", "think"])
    assert "- http_request(url, method)" in text
    assert "- confirm_file_read(url, param)" in text
    assert "- think" in text


def test_orchestrator_agent_for_creates_dynamic_agent():
    from deepagent.subagents.orchestrator import Orchestrator
    from deepagent.subagents.skill_agent import SkillAgent

    class _FakeGw:
        def names(self):
            return ["http_request"]

    orch = Orchestrator(gateway=_FakeGw(), llm=object())
    ag = orch.agent_for("api-reviewer", skills=["graphql"])
    assert isinstance(ag, SkillAgent) and ag.name == "api-reviewer"
    assert orch.agent_for("sqli") is not None
    assert orch.agent_for("code_audit") is not None
    assert orch.agent_for("nobody") is None


# ── 源码审计（PHP+Python）───────────────────────────────────────────────────

def test_audit_scan_php_and_python(tmp_path):
    from deepagent import audit
    (tmp_path / "Api.php").write_text(
        "<?php\nclass Api {\n  public function run() {\n"
        "    $c = $_GET['cmd'];\n    system($c);\n  }\n}\n", encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "import pickle, subprocess\n"
        "def load(data):\n    return pickle.loads(data)\n"
        "def run(c):\n    subprocess.check_output(c, shell=True)\n", encoding="utf-8")
    out = audit.scan(str(tmp_path), limit=12)
    assert out["ok"] and out["php_files"] == 1 and out["python_files"] == 1
    classes = {c["vuln_class"] for c in out["candidates"]}
    assert {"cmdi", "deser"} <= classes
    cmdi = [c for c in out["candidates"] if c["vuln_class"] == "cmdi"]
    assert any(c["to"] == "rce" and c["source"] for c in cmdi)
    assert any(c["file"].endswith("Api.php") and c["line"] == 5 for c in cmdi)


def test_audit_scan_missing_root(tmp_path):
    from deepagent import audit
    out = audit.scan(str(tmp_path / "nope.zip"))
    assert not out["ok"] and out["candidates"] == []


# ── handoff 与 chain ────────────────────────────────────────────────────────

def test_handoff_add_dedupe_mark():
    from deepagent.subagents import handoffs
    pl = _planner()
    a = handoffs.add(pl, from_agent="code_audit", vuln_class="sqli", to="sqli",
                     url="http://t/q", param="id", source="code_audit")
    b = handoffs.add(pl, from_agent="code_audit", vuln_class="sqli", to="sqli",
                     url="http://t/q", param="id", source="code_audit")
    assert a["id"] == b["id"] and len(pl.handoffs) == 1
    assert handoffs.pending(pl, to="sqli")
    assert "sqli" in handoffs.render(pl)
    handoffs.mark(pl, a["id"], "scheduled")
    assert handoffs.pending(pl) == []


def test_chain_handoff_tasks_maps_to_confirm():
    from deepagent import chain
    from deepagent.subagents import handoffs
    pl = _planner(auth_session="auth")
    handoffs.add(pl, from_agent="code_audit", vuln_class="sqli", to="sqli",
                 url="/api/query", param="id")
    handoffs.add(pl, from_agent="code_audit", vuln_class="upload", to="file",
                 url="/upload", param="")
    tasks = chain.handoff_tasks(pl, goal="http://t/")
    assert [t["tool"] for t in tasks] == ["confirm_sqli", "confirm_upload"]
    assert tasks[0]["arguments"]["url"] == "http://t/api/query"
    assert tasks[0]["arguments"]["param"] == "id"
    assert tasks[0]["arguments"]["session"] == "auth"
    assert all(h["status"] == "scheduled" for h in pl.handoffs)
    assert chain.handoff_tasks(pl, goal="http://t/") == []


def test_chain_handoff_waits_for_auth_and_keeps_source_only():
    from deepagent import chain
    from deepagent.subagents import handoffs
    pl = _planner(auth_session="", gadget_scan_root="", gadget_scan_requested=False)
    handoffs.add(pl, from_agent="code_audit", vuln_class="sqli", to="sqli",
                 url="http://t/q", param="id")
    handoffs.add(pl, from_agent="code_audit", vuln_class="cmdi", to="rce",
                 file="app/a.php", line=3, sink="command_exec", param="")
    assert chain.handoff_tasks(pl, goal="http://t/") == []
    assert handoffs.pending(pl)


def test_code_audit_agent_creates_handoffs():
    from deepagent.subagents.code_audit import CodeAuditAgent
    pl = _planner()
    ag = CodeAuditAgent()
    out = {"ok": True, "root": "/tmp/x", "language": "php", "php_files": 1,
           "python_files": 0, "total": 2,
           "candidates": [
               {"id": "c1", "vuln_class": "cmdi", "to": "rce", "file": "a.php",
                "line": 3, "sink": "command_exec", "evidence": "system($c);"},
               {"id": "c2", "vuln_class": "deser", "to": "deser", "file": "b.php",
                "line": 9, "sink": "unserialize", "evidence": "unserialize($x);"},
           ]}
    task = SimpleNamespace(tool="code_audit_scan", arguments={})
    ag._after_result(_state(pl), task, None, out)
    assert pl.code_audit_scan["total"] == 2
    assert {(h["vuln_class"], h["to"]) for h in pl.handoffs} == {
        ("deser", "deser"), ("cmdi", "rce")}
    assert all(h["from_agent"] == "code_audit" for h in pl.handoffs)


def test_rce_agent_plans_from_handoff_and_param_diff():
    from deepagent.subagents import handoffs
    from deepagent.subagents.rce import RceAgent
    pl = _planner()
    handoffs.add(pl, from_agent="code_audit", vuln_class="cmdi", to="rce",
                 url="http://t/run", param="cmd")
    tasks = RceAgent().plan(_state(pl))
    assert tasks and tasks[0].tool == "confirm_cmdi"
    assert tasks[0].arguments["url"] == "http://t/run"
    pl2 = _planner(param_diffs={"k": {"signal": "cmdi", "url": "http://t/x",
                                       "param": "c", "method": "POST"}})
    tasks2 = RceAgent().plan(_state(pl2))
    assert tasks2 and tasks2[0].arguments["method"] == "POST"


# ── RCE 独立化：不属于 injection 族，其它漏洞可升级 ─────────────────────────

def test_injection_does_not_spawn_cmdi_child():
    from deepagent.subagents.injection import InjectionAgent
    pl = _planner(param_diffs=[
        {"signal": "cmdi", "url": "http://t/run", "param": "cmd"},
        {"signal": "sql", "url": "http://t/q", "param": "id"},
    ])
    assert InjectionAgent().plan(_state(pl)) == []
    assert {q["agent"] for q in pl.agent_spawn_queue} == {"sqli"}


def test_rce_agent_is_builtin_and_accepts_legacy_alias():
    from deepagent.subagents.orchestrator import Orchestrator
    from deepagent.subagents.rce import RceAgent
    orch = Orchestrator()
    assert any(a.name == "rce" for a in orch.agents)
    assert isinstance(orch.agent_for("rce"), RceAgent)
    assert isinstance(orch.agent_for("cmdi"), RceAgent)


def test_rce_agent_escalates_from_other_vulnerabilities():
    from deepagent.subagents import handoffs
    from deepagent.subagents.rce import RceAgent
    pl = _planner()
    # SSTI/SQLi 等 confirmed 后 escalate 到 rce：url+param → confirm_cmdi
    handoffs.escalate(pl, from_agent="ssti", vuln_class="ssti",
                      url="http://t/s", param="tpl")
    # 已落地的 webshell 入口 → webshell_exec
    handoffs.escalate(pl, from_agent="file", vuln_class="upload",
                      url="http://t/upload/shell.php", param="cmd", method="POST")
    # 上传入口本身不是 webshell → 跳过、保持 pending
    handoffs.escalate(pl, from_agent="file", vuln_class="upload",
                      url="http://t/upload", param="file", method="POST")
    tasks = RceAgent().plan(_state(pl), limit=4)
    tools = [t.tool for t in tasks]
    assert tools == ["confirm_cmdi", "webshell_exec"]
    assert tasks[0].arguments["param"] == "tpl"
    assert tasks[1].arguments["method"] == "POST"
    assert any(h["status"] == "pending" and h["url"] == "http://t/upload"
               for h in pl.handoffs)


def test_chain_leaves_rce_handoffs_for_rce_agent():
    from deepagent import chain
    from deepagent.subagents import handoffs
    pl = _planner(auth_session="auth")
    handoffs.escalate(pl, from_agent="sqli", vuln_class="sqli",
                      url="http://t/q", param="id")
    assert chain.handoff_tasks(pl, goal="http://t/") == []
    assert handoffs.pending(pl, to="rce")
    assert chain.vuln_advance_tasks(pl) == []


def test_file_agent_escalates_upload_confirmed_to_rce():
    from deepagent.subagents.file import FileAgent
    pl = _planner()
    task = SimpleNamespace(tool="confirm_upload",
                           arguments={"url": "http://t/upload", "field": "file",
                                      "method": "POST"})
    out = {"verdict": "confirmed", "url": "http://t/upload", "evidence": "ok",
           "vuln_type": "文件上传"}
    FileAgent()._after_result(_state(pl), task, None, out)
    rows = [h for h in pl.handoffs if h["to"] == "rce"]
    assert len(rows) == 1 and rows[0]["vuln_class"] == "upload"
    assert rows[0]["param"] == "file" and rows[0]["method"] == "POST"


def test_signal_agent_escalates_confirmed_to_rce():
    from deepagent.subagents.injection_family import SstiAgent
    pl = _planner()
    task = SimpleNamespace(tool="confirm_ssti",
                           arguments={"url": "http://t/s", "param": "tpl"})
    out = {"verdict": "confirmed", "url": "http://t/s", "param": "tpl",
           "evidence": "7*7=49"}
    SstiAgent()._after_result(_state(pl), task, None, out)
    rows = [h for h in pl.handoffs if h["to"] == "rce"]
    assert len(rows) == 1 and rows[0]["vuln_class"] == "ssti"
    # 未 confirmed 的同一明确证据不会写 handoff
    pl2 = _planner()
    SstiAgent()._after_result(_state(pl2), task, None, {"verdict": "refuted"})
    assert pl2.handoffs == []


# ── 纯源码 handoff 的入口推导 ───────────────────────────────────────────────

def test_handoff_derives_source_only_endpoint_from_source_audit():
    from deepagent.subagents import handoffs
    pl = _planner(source_audit={
        "actions": [{"file": "app/controller/Api.php", "action": "list",
                     "line": 10, "method": "GET", "path": "/api/list"}],
        "sinks": [{"file": "app/controller/Api.php:20", "line": 20,
                   "sink": "sql", "param": "q",
                   "snippet": "mysqli_query($conn, $_GET['q'])"}],
    })
    row = handoffs.add(pl, from_agent="code_audit", vuln_class="sqli", to="sqli",
                       file="app/controller/Api.php", line=20, sink="sql",
                       param="", evidence="", source="code_audit")
    handoffs.derive_endpoint(pl, row)
    assert row["url"] == "/api/list"
    assert row["param"] == "q"
    assert row["method"] == "GET"


def test_handoff_derives_deser_post_write_endpoint():
    from deepagent.subagents import handoffs
    pl = _planner(source_audit={
        "actions": [
            {"file": "app/Api.php", "action": "update", "line": 5,
             "method": "POST", "path": "/api/update"},
            {"file": "app/Api.php", "action": "list", "line": 30,
             "method": "GET", "path": "/api/list"},
        ],
        "deser": [{"file": "app/Api.php", "line": 12,
                   "writes": [{"method": "POST", "path": "/api/update",
                               "action": "update"}],
                   "triggers": [{"method": "GET", "path": "/api/list",
                                 "action": "list"}]}],
        "sinks": [{"file": "app/Api.php:12", "line": 12, "sink": "unserialize",
                   "param": "data", "snippet": "unserialize($_POST['data'])"}],
    })
    row = handoffs.add(pl, from_agent="code_audit", vuln_class="deser", to="deser",
                       file="app/Api.php", line=12, sink="unserialize",
                       param="", evidence="", source="code_audit")
    handoffs.derive_endpoint(pl, row)
    assert row["url"] == "/api/update"
    assert row["method"] == "POST"
    assert row["param"] == "data"


def test_handoff_derives_param_from_evidence_without_source_audit():
    from deepagent.subagents import handoffs
    pl = _planner(source_audit=None)
    row = handoffs.add(pl, from_agent="code_audit", vuln_class="sqli", to="sqli",
                       file="app/Api.php", line=3, sink="sql", param="",
                       evidence="mysqli_query($conn, $_GET['q'])",
                       source="code_audit")
    handoffs.derive_endpoint(pl, row)
    assert row["param"] == "q"
    assert row["url"] == ""


def test_chain_handoff_schedules_derived_source_only():
    from deepagent import chain
    from deepagent.subagents import handoffs
    pl = _planner(auth_session="auth", source_audit={
        "actions": [{"file": "app/controller/Api.php", "action": "list",
                     "line": 10, "method": "GET", "path": "/api/list"}],
        "sinks": [{"file": "app/controller/Api.php:20", "line": 20,
                   "sink": "sql", "param": "q", "snippet": ""}],
    })
    row = handoffs.add(pl, from_agent="code_audit", vuln_class="sqli", to="sqli",
                       file="app/controller/Api.php", line=20, sink="sql",
                       param="", evidence="", source="code_audit")
    tasks = chain.handoff_tasks(pl, goal="http://t/")
    assert [t["tool"] for t in tasks] == ["confirm_sqli"]
    assert tasks[0]["arguments"]["url"] == "http://t/api/list"
    assert tasks[0]["arguments"]["param"] == "q"
    assert row["status"] == "scheduled"


def test_rce_agent_derives_source_only_handoff_entry():
    from deepagent.subagents import handoffs
    from deepagent.subagents.rce import RceAgent
    pl = _planner(auth_session="auth", source_audit={
        "actions": [
            {"file": "app/Api.php", "action": "run", "line": 5,
             "method": "POST", "path": "/api/run"},
            {"file": "app/Api.php", "action": "list", "line": 30,
             "method": "GET", "path": "/api/list"},
        ],
        "sinks": [{"file": "app/Api.php:10", "line": 10,
                   "sink": "command_exec", "param": "cmd",
                   "snippet": "system($_POST['cmd'])"}],
    })
    handoffs.add(pl, from_agent="code_audit", vuln_class="cmdi", to="rce",
                 file="app/Api.php", line=10, sink="command_exec", param="",
                 evidence="", source="code_audit")
    tasks = RceAgent().plan(_state(pl), limit=1)
    assert tasks and tasks[0].tool == "confirm_cmdi"
    assert tasks[0].arguments["url"] == "http://t/api/run"
    assert tasks[0].arguments["param"] == "cmd"
    assert tasks[0].arguments["method"] == "POST"


def test_audit_extracts_param_from_sink_window():
    from deepagent import audit
    out = audit._analyze("<?php system($_GET['cmd']); ?>", "php", limit=5)
    assert any(c["vuln_class"] == "cmdi" and c["param"] == "cmd"
               and c["method"] == "GET" for c in out)
    out2 = audit._analyze(
        "import pickle\ndef h():\n    return pickle.loads(request.form['data'])\n",
        "python", limit=5)
    assert any(c["vuln_class"] == "deser" and c["param"] == "data"
               and c["method"] == "POST" for c in out2)


# ── 编排提示词：技能目录与动态代理引导 ─────────────────────────────────────

def test_orchestrator_prompt_injects_skill_catalog(monkeypatch):
    import json
    from deepagent.context import DeepAgentState
    from deepagent.graph import DeepAgentGraph

    monkeypatch.setenv("AGENT_ROOT_ORCHESTRATOR", "1")
    captured = []
    ex = object.__new__(DeepAgentGraph)
    ex.llm = None
    ex.max_iterations = 4
    ex._kb_cache = {}
    ex._skill_cache = {}
    ex._skill_raw_cache = {}
    ex._skill_block_cache = {}
    ex._skill_cache2 = {}
    ex._last_skill_blocks = []
    ex.steering = []
    ex._steering_consumed = 0
    ex.tools = {}
    monkeypatch.setattr(ex, "_build_planner_summary", lambda *a, **k: "summary")
    monkeypatch.setattr(ex, "_fetch_knowledge_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_ctf_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_surface_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_skill_bootstrap_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_skill_payloads", lambda *a, **k: "")

    async def _fake(*a, **k):
        captured.append(a[1] if len(a) > 1 else k.get("prompt", ""))
        return json.dumps({"plan_mode": "update", "total_rounds": 1,
                           "tasks": [], "reasoning": "无任务"})

    monkeypatch.setattr("deepagent.graph_support._llm_invoke_with_retry", _fake)
    st = DeepAgentState(current_goal="http://127.0.0.1:28960/ 渗透测试", messages=[])
    st.execution_round = 1
    asyncio.run(ex._planner_node(st))
    assert captured
    prompt = captured[0]
    assert "[技能目录]" in prompt
    assert "path-traversal" in prompt
    assert "动态技能代理" in prompt
    assert "json={'data': p}" in prompt
    assert "不要写占位符" in prompt


def test_skill_registry_keywords_and_match():
    from deepagent.subagents import skill_registry as s

    s.load_all(force=True)
    assert s.get("path-traversal")["keywords"]
    assert s.match_skills("扫描发现 /static 目录，尝试路径穿越读取文件")[0] == "path-traversal"
    assert s.match_skills("普通的登录页") == []
    for name in ("jwt", "nosql-injection", "file-inclusion", "mass-assignment",
                 "open-redirect", "ldap-injection", "xslt-injection", "crlf-injection",
                 "password-reset", "host-header-injection", "prototype-pollution",
                 "cache-deception", "cloud-metadata"):
        assert s.get(name), name
        assert s.get(name)["tools"]
    assert len(s.names()) >= 21
    assert "jwt" in s.match_skills("登录返回 JWT token，疑似 alg=none 可伪造")
    assert "nosql-injection" in s.match_skills("接口使用 MongoDB 查询，尝试 $ne 绕过")
    assert "file-inclusion" in s.match_skills("模板参数疑似本地文件包含 LFI")
    assert "prototype-pollution" in s.match_skills("JSON 合并参数疑似 __proto__ 原型污染")
    assert "cloud-metadata" in s.match_skills("SSRF 探测 169.254.169.254 云元数据 IMDS")
    assert "host-header-injection" in s.match_skills("X-Forwarded-Host 导致重置链接投毒")
    assert "cache-deception" in s.match_skills("cache deception 缓存键绕过")
    assert "password-reset" in s.match_skills("忘记密码 验证码 OTP 找回密码")


def test_orchestrator_prompt_forces_dynamic_skill_when_keywords_hit(monkeypatch):
    import json
    from deepagent.context import DeepAgentState
    from deepagent.graph import DeepAgentGraph

    monkeypatch.setenv("AGENT_ROOT_ORCHESTRATOR", "1")
    captured = []
    ex = object.__new__(DeepAgentGraph)
    ex.llm = None
    ex.max_iterations = 4
    ex._kb_cache = {}
    ex._skill_cache = {}
    ex._skill_raw_cache = {}
    ex._skill_block_cache = {}
    ex._skill_cache2 = {}
    ex._last_skill_blocks = []
    ex.steering = []
    ex._steering_consumed = 0
    ex.tools = {}
    monkeypatch.setattr(ex, "_build_planner_summary", lambda *a, **k: "summary")
    monkeypatch.setattr(ex, "_fetch_knowledge_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_ctf_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_surface_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_skill_bootstrap_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_skill_payloads", lambda *a, **k: "")

    async def _fake(*a, **k):
        captured.append(a[1] if len(a) > 1 else k.get("prompt", ""))
        return json.dumps({"plan_mode": "update", "total_rounds": 1,
                           "tasks": [], "reasoning": "无任务"})

    monkeypatch.setattr("deepagent.graph_support._llm_invoke_with_retry", _fake)
    st = DeepAgentState(current_goal="http://127.0.0.1:3000/ 渗透测试", messages=[])
    st.execution_round = 1
    st.planner.surface_inventory = "routes: /static /static/js/main.js 目录穿越"
    asyncio.run(ex._planner_node(st))
    assert captured and "本轮强制：动态技能代理" in captured[0]
    assert 'skills":["path-traversal"]' in captured[0]
    # 已派过该动态技能后不再强制
    st2 = DeepAgentState(current_goal="http://127.0.0.1:3000/ 渗透测试", messages=[])
    st2.execution_round = 1
    st2.planner.surface_inventory = "routes: /static"
    st2.planner.goal_specs = {"G1": {"id": "G1", "kind": "dynamic", "skills": ["path-traversal"]}}
    asyncio.run(ex._planner_node(st2))
    assert "本轮强制：动态技能代理" not in captured[-1]


def test_planner_marks_llm_and_system_task_origin(monkeypatch):
    import json
    from deepagent.context import DeepAgentState
    from deepagent.graph import DeepAgentGraph

    monkeypatch.setenv("AGENT_ROOT_ORCHESTRATOR", "1")
    ex = object.__new__(DeepAgentGraph)
    ex.llm = None
    ex.knowledge_router = None
    ex.max_iterations = 4
    ex._kb_cache = {}
    ex._skill_cache = {}
    ex._skill_raw_cache = {}
    ex._skill_block_cache = {}
    ex._skill_cache2 = {}
    ex._last_skill_blocks = []
    ex.steering = []
    ex._steering_consumed = 0
    ex.tools = {}
    monkeypatch.setattr(ex, "_build_planner_summary", lambda *a, **k: "summary")
    monkeypatch.setattr(ex, "_fetch_knowledge_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_ctf_payloads", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_surface_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_skill_bootstrap_hint", lambda *a, **k: "")
    monkeypatch.setattr(ex, "_fetch_skill_payloads", lambda *a, **k: "")

    async def _fake(*a, **k):
        return json.dumps({
            "plan_mode": "init", "total_rounds": 3,
            "tasks": [{"tool": "http_request",
                       "arguments": {"url": "http://127.0.0.1:28935/", "method": "GET"},
                       "description": "root 自主请求"}],
            "reasoning": "init",
        })

    monkeypatch.setattr("deepagent.graph_support._llm_invoke_with_retry", _fake)
    st = DeepAgentState(current_goal="http://127.0.0.1:28935/ 渗透测试", messages=[])
    st.execution_round = 0
    asyncio.run(ex._planner_node(st))
    tasks = st.current_tasks
    sys_tasks = [t for t in tasks if t.get("tool") == "http_surface" and t.get("_origin") == "system"]
    llm_tasks = [t for t in tasks if t.get("tool") == "http_request" and t.get("_origin") == "llm"]
    assert sys_tasks, f"缺少系统测绘任务: {tasks}"
    assert llm_tasks, f"缺少 LLM 来源标记: {tasks}"

