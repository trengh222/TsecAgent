"""「改行为 + 扩测绘」接线测试。

覆盖三件事，都是本轮新增的"思考前确定性信息"：
1. 首页测绘（`_surface_inventory_sync`）能从 HTML 里抽标题/模块/表单参数，
   并识别"任意路径都回首页"的软 404 站点；
2. `_planner_node` 会把 `kind=inventory` 的预扫种子灌进
   `state.planner.surface_inventory`，渲染进提示词；
3. `target_brief` 每轮落库，`blocked_by_prereq` 时提示词里出现"前提未补齐"告警。
"""

from __future__ import annotations

import asyncio
import json

import httpx

from deepagent import chat_server
from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph

HOME_HTML = """
<html><head><title>企业门户系统</title>
<meta name="generator" content="chanzhi 7.7"></head>
<body>
<a href="/index.php?m=user&f=login">登录</a>
<a href="/index.php?m=forum&f=index">论坛</a>
<a href="/index.php?m=blog&f=index">博客</a>
<form action="/index.php?m=user&f=login" method="post">
  <input name="account"><input name="password"><input name="referer">
</form>
</body></html>
"""

PROBE_HTML = HOME_HTML  # 软 404：未知路径也回首页，长度几乎一致

PLAN = {
    "plan_mode": "init",
    "total_rounds": 3,
    "tasks": [
        {"tool": "http_request", "arguments": {"method": "GET", "url": "http://t/"}, "description": "取首页"},
    ],
    "reasoning": "先画像",
    "vuln_focus": "A01-访问控制",
    "target_brief": {
        "profile": {"product": "chanzhi", "version": "7.7", "framework": "php"},
        "capabilities": {"identity": "none", "source_access": False},
        "hypothesis": {"chain": "后台模板写 webshell", "prereq": "admin", "status": "blocked_by_prereq"},
    },
}


def _fake_client_factory(home: str, probe: str):
    class _Resp:
        def __init__(self, text: str):
            self.text = text
            self.content = text.encode("utf-8")
            self.status_code = 200
            self.headers = {"server": "nginx/1.14.2", "x-powered-by": "PHP/5.6.40"}
            self.cookies = {"frontsid": "abc"}

    class _Client:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url):
            return _Resp(probe if "/__probe_" in url else home)

    return _Client


def test_surface_inventory_sync_extracts_signals(monkeypatch):
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(HOME_HTML, PROBE_HTML))

    text = chat_server._surface_inventory_sync("http://127.0.0.1:8099/")

    assert "标题: 企业门户系统" in text
    assert "generator: chanzhi 7.7" in text
    assert "模块(m=): blog,forum,user" in text
    assert "表单参数: account,password,referer" in text
    assert "软404探测" in text and "任意路径都回首页" in text


def test_surface_inventory_sync_reports_distinct_404(monkeypatch):
    monkeypatch.setattr(httpx, "Client", _fake_client_factory(HOME_HTML, "not found"))

    text = chat_server._surface_inventory_sync("http://127.0.0.1:8099/")

    assert "与首页不同" in text


def _planner(monkeypatch, captured: list) -> DeepAgentGraph:
    ex = object.__new__(DeepAgentGraph)
    ex.llm = None
    ex.max_iterations = 3
    ex._kb_cache = {}
    ex._skill_cache = {}
    ex._skill_raw_cache = {}
    ex._skill_block_cache = {}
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

    async def _fake_llm(*a, **k):
        captured.append(a[1] if len(a) > 1 else k.get("prompt", ""))
        return json.dumps(PLAN, ensure_ascii=False)

    monkeypatch.setattr("deepagent.graph_support._llm_invoke_with_retry", _fake_llm)
    return ex


def test_planner_ingests_inventory_and_stores_brief(monkeypatch):
    captured: list = []
    ex = _planner(monkeypatch, captured)
    st = DeepAgentState(current_goal="http://127.0.0.1:8099/", messages=[])
    st.execution_round = 0
    st.planner.applicable_directions = ["A01-访问控制"]
    st.planner.scan_seeds = [
        {"kind": "inventory", "desc": "标题: 企业门户系统\ngenerator: chanzhi 7.7", "evidence": ""},
        {"kind": "url", "desc": "http://127.0.0.1:8099/admin", "evidence": ""},
    ]
    # 上一轮留下的简报（首轮为空，所以这里预置）：验证 blocked_by_prereq 的告警
    st.planner.target_brief = {
        "profile": {"product": "chanzhi", "version": "7.7"},
        "capabilities": {"identity": "none"},
        "hypothesis": {"chain": "后台模板写 webshell", "prereq": "admin", "status": "blocked_by_prereq"},
    }

    asyncio.run(ex._planner_node(st))

    # 种子灌进 state，并渲染进提示词
    assert "chanzhi 7.7" in st.planner.surface_inventory
    assert "chanzhi 7.7" in captured[0]
    # 简报落库
    assert st.planner.target_brief["hypothesis"]["status"] == "blocked_by_prereq"
    # 前提未补齐 → 提示词给出强制补前提的告警
    assert "前提未补齐" in captured[0]


def test_planner_brief_absent_keeps_hint_empty(monkeypatch):
    captured: list = []
    plan_without_brief = {k: v for k, v in PLAN.items() if k != "target_brief"}
    ex = _planner(monkeypatch, captured)
    monkeypatch.setattr(
        "deepagent.graph_support._llm_invoke_with_retry",
        lambda *a, **k: _no_brief(a, k, captured, plan_without_brief),
    )
    st = DeepAgentState(current_goal="http://127.0.0.1:8099/", messages=[])
    st.planner.applicable_directions = ["A01-访问控制"]

    asyncio.run(ex._planner_node(st))

    assert st.planner.target_brief == {}
    assert "作战简报" not in captured[0]


async def _no_brief(a, k, captured, plan):
    captured.append(a[1] if len(a) > 1 else k.get("prompt", ""))
    return json.dumps(plan, ensure_ascii=False)



def test_round0_injects_recon_tools(monkeypatch):
    """第 1 轮在模型任务前确定性插入 http_surface / known_chain。"""
    captured: list = []
    ex = _planner(monkeypatch, captured)
    st = DeepAgentState(current_goal="http://target.example:8080/", messages=[])
    st.execution_round = 0
    st.planner.applicable_directions = ["A03-SQL注入"]
    # 补前提就是 cred_spray（敏感动作）：没有批准会被 consent 闸门摘走，
    # 本用例验证的是"确定性注入"本身，故预置允许。
    st.planner.consents = {"brute": {"status": "approved", "cap": 900}}

    asyncio.run(ex._planner_node(st))

    tools = [str(t.get("tool")) for t in st.current_tasks]
    # 首轮先确定性测绘，再身份获取兜底，最后才是模型自己的任务
    assert "http_surface" in tools
    assert "known_chain" in tools
    assert "http_request" in tools
    # PLAN 的 hypothesis.prereq=admin → 必须带一条补前提的登录任务
    assert any("补前提" in str(t.get("description") or "") for t in st.current_tasks)


def test_prereq_blocked_injects_identity_task(monkeypatch, tmp_path):
    """hypothesis=blocked_by_prereq 且 prereq 含 admin → 必须生成弱口令探测任务。

    2026-11-27 P0 改动：补前提不再走"3 端点×3 口令的 execute_python 脚本"，
    而是交给 cred_spray 工具（产品默认口令 + 大字典，遇锁定/验证码即停）。
    2026-11-29：用户删掉 engagement.yaml 白名单后，默认档位就是 large / 900 次
    （能力不再随白名单回落），这里断言该默认值。
    """
    from deepagent import scope

    monkeypatch.setattr(scope, "_SCOPE_FILE", tmp_path / "no-engagement.yaml")
    scope.reset_cache()
    captured: list = []
    ex = _planner(monkeypatch, captured)
    st = DeepAgentState(current_goal="http://target.example:8080/", messages=[])
    st.execution_round = 2  # 非首轮，避免与 recon 注入混在一起
    st.planner.applicable_directions = ["A03-SQL注入"]

    # 第一遍：没有敏感动作批准 → 爆破任务被 consent 闸门拦下并生成确认提问，
    # 本轮就地收尾（用户要求"先问后做"，2026-12-01 的修复）。
    asyncio.run(ex._planner_node(st))
    assert all(t.get("tool") != "cred_spray" for t in (st.current_tasks or []))
    _cons_qs = [q for q in (st.planner.user_questions or [])
                if isinstance(q, dict) and q.get("kind") == "consent"]
    assert _cons_qs and _cons_qs[0]["consent_class"] == "brute"
    assert st.should_continue is False

    # 第二遍：用户允许后（上限 900）→ 回到原来的行为：补前提任务排在第一位
    st2 = DeepAgentState(current_goal="http://target.example:8080/", messages=[])
    st2.execution_round = 2
    st2.planner.applicable_directions = ["A03-SQL注入"]
    st2.planner.consents = {"brute": {"status": "approved", "cap": 900}}
    asyncio.run(ex._planner_node(st2))

    tasks = st2.current_tasks
    assert tasks[0]["tool"] == "cred_spray"
    assert "补前提" in tasks[0]["description"]
    args = tasks[0]["arguments"]
    assert args["mode"] == "large" and args["max_attempts"] == 900
    assert args["session"] == "auth"


def test_prereq_missing_but_chain_mentions_admin_still_injects(monkeypatch):
    """模型只写 status=blocked_by_prereq、没写 prereq，但链路提到后台 → 仍要补前提任务。"""
    captured: list = []
    ex = _planner(monkeypatch, captured)
    st = DeepAgentState(current_goal="http://target.example:8080/", messages=[])
    st.execution_round = 2
    st.planner.applicable_directions = ["A03-SQL注入"]
    # 补前提 = cred_spray（敏感动作），未批准会被闸门拦下；这里验证注入逻辑本身
    st.planner.consents = {"brute": {"status": "approved", "cap": 900}}

    plan = {
        "reasoning": "先验证后台弱口令",
        "vuln_focus": "A03-SQL注入",
        "target_brief": {
            "profile": {"product": "chanzhi", "version": "7.7"},
            "capabilities": {"identity": "none"},
            "hypothesis": {"chain": "\u5f31\u53e3\u4ee4\u767b\u5f55\u540e\u53f0\u540e\u4e0a\u4f20 getshell", "status": "blocked_by_prereq"},
        },
        "tasks": [{"tool": "http_request", "arguments": {"method": "GET", "url": "http://target.example:8080/"}, "description": "\u6293\u9996\u9875"}],
    }
    monkeypatch.setattr(
        "deepagent.graph_support._llm_invoke_with_retry",
        lambda *a, **k: _plan_reply(a, k, plan),
    )
    asyncio.run(ex._planner_node(st))
    assert any("\u8865\u524d\u63d0" in str(t.get("description") or "") for t in st.current_tasks)


async def _plan_reply(a, k, plan):
    return json.dumps(plan, ensure_ascii=False)
