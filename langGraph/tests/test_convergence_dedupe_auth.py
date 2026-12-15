"""5.3 停滞收敛 + 5.4 形状去重/会话判定 的回归测试。

对应 2026-11-27 两个真实目标的实测问题：
  · 连续 10 轮没有新证据仍跑到轮数上限，30 万 token 换零结论 → 需要确定性收敛；
  · 换取值重打同一形状（同方法+路径+参数名、响应完全一样）不断烧轮次 → 需要形状闸门；
  · 登录页 200 + Set-Cookie 就被当成"已登录"，后台其实仍 302 → 需要回访验证。
"""

import asyncio
from types import SimpleNamespace

import pytest

from deepagent.context import DeepAgentState
from deepagent.graph import DeepAgentGraph
from deepagent.graph_support import (
    _SHAPE_MAX_TRIES,
    _STOP_NO_FINDING,
    _maybe_converge_rounds,
    _request_shape,
)
from deepagent.nodes.executor import (
    _admin_page_ok,
    _http_sig,
    _landing_candidates,
    _login_verdict,
    _origin_of,
    _result_sig,
    _safe_urljoin,
    _shape_gate,
)


def _graph(max_iterations: int = 10) -> DeepAgentGraph:
    g = object.__new__(DeepAgentGraph)
    g.max_iterations = max_iterations
    return g


def _state(**planner) -> DeepAgentState:
    st = DeepAgentState(current_goal="对 http://t.local 做渗透测试")
    for k, v in planner.items():
        setattr(st.planner, k, v)
    return st


def _task(url="http://t.local/a.php?x=1", desc="探测", tool="http_request"):
    return {"tool": tool, "description": desc, "arguments": {"method": "GET", "url": url}}


# ── 形状归一 ────────────────────────────────────────────────────────────────

def test_request_shape_drops_values_keeps_param_names():
    a = _request_shape(_task("http://t.local/admin.php?m=ui&f=download&theme=abc"))
    b = _request_shape(_task("http://t.local/admin.php?theme=xyz&f=download&m=ui"))
    assert a == b
    assert "abc" not in a and "xyz" not in a
    # 形状只保留"参数名集合"，取值与出现顺序都不算新形状
    assert a.endswith("?f,m,theme")


def test_request_shape_normalizes_method_and_path():
    a = _request_shape({"tool": "http_request",
                        "arguments": {"method": "post", "url": "http://t.local//a//b/"}})
    assert a.startswith("POST ")
    assert "//a//b" not in a


def test_request_shape_ignores_unrelated_tools():
    assert _request_shape({"tool": "knowledge_search",
                           "arguments": {"query": "CVE-2021"}}) == ""
    assert _request_shape({"tool": "http_request", "arguments": {}}) == ""


def test_python_shape_normalizes_literals():
    """同一脚本换一个字面量重跑 → 同形状（2026-11-29：形状闸门原来只覆盖 HTTP）。"""
    code_a = (
        "import requests\n"
        "print(requests.get('http://t.local/admin.php?m=ui&f=dl&theme=safe64').text)\n"
    )
    code_b = code_a.replace("safe64", "safe65")
    a = _request_shape({"tool": "execute_python", "arguments": {"code": code_a}})
    b = _request_shape({"tool": "execute_python", "arguments": {"code": code_b}})
    assert a and a == b and a.startswith("PYTHON ")
    # 结构不同（多了步骤）→ 不同形状，不能被误拦
    code_c = (
        "import requests\n"
        "r = requests.get('http://t.local/a')\n"
        "print(r.status_code, len(r.text))\n"
    )
    c = _request_shape({"tool": "execute_python", "arguments": {"code": code_c}})
    assert c != a
    # 数字差异同样归一（端口/ID 递增是典型的"换个值再跑"）
    d = _request_shape({"tool": "execute_python",
                        "arguments": {"code": "port = 8081\nprint(port)"}})
    e = _request_shape({"tool": "execute_python",
                        "arguments": {"code": "port = 8082\nprint(port)"}})
    assert d == e and "8081" not in d and "8082" not in e


def test_request_shape_uses_body_param_names():
    a = _request_shape({"tool": "http_request", "arguments": {
        "method": "POST", "url": "http://t.local/login", "data": {"user": "a", "pwd": "b"}}})
    b = _request_shape({"tool": "http_request", "arguments": {
        "method": "POST", "url": "http://t.local/login", "data": {"pwd": "zzz", "user": "yyy"}}})
    assert a == b and "pwd" in a and "user" in a


# ── 形状闸门 ────────────────────────────────────────────────────────────────

def test_shape_gate_skips_after_identical_signatures():
    task = _task("http://t.local/a.php?x=1")
    shape = _request_shape(task)
    store = {shape: {"same": _SHAPE_MAX_TRIES, "sig": (200, 512), "n": 5}}
    skip = _shape_gate(task, store)
    assert skip and skip["same"] == _SHAPE_MAX_TRIES and skip["sig"] == (200, 512)


def test_shape_gate_allows_when_signature_changed():
    task = _task("http://t.local/a.php?x=1")
    store = {_request_shape(task): {"same": 0, "sig": (200, 1), "n": 1}}
    assert _shape_gate(task, store) is None


def test_shape_gate_never_blocks_core_requests():
    task = _task("http://t.local/admin.php?m=ui&f=downloadtheme&theme=X", desc="核心利用：读取 flag")
    store = {_request_shape(task): {"same": 99, "sig": (200, 27)}}
    assert _shape_gate(task, store) is None


def test_http_sig_reads_nested_status_and_falls_back_to_text_len():
    assert _http_sig({"output": {"data": {"status": 302, "text": "abc"}}}) == (302, 3)
    assert _http_sig({"output": {"status": 200, "len": 27}}) == (200, 27)
    assert _http_sig({"output": {"status": 0}}) is None


def test_result_sig_for_python_output():
    """execute_python 没有状态码：用输出正文的 crc32+长度当签名。"""
    a = _result_sig({"success": True, "output": {"stdout": "ok 1\n"}})
    b = _result_sig({"success": True, "output": {"stdout": "ok 1\n"}})
    c = _result_sig({"success": True, "output": {"stdout": "ok 2\n"}})
    assert a is not None and a == b and a != c
    # 空输出也算一种签名（跑了但什么都没打印，重复 4 次同样是空转）
    assert _result_sig({"success": True, "output": {"stdout": "  \n"}}) == (0, 0)
    assert _result_sig({"success": True, "output": {"status": 200, "len": 27}}) == (200, 27)
    assert _result_sig({}) is None


def test_shape_gate_blocks_repeated_python_script():
    """同一脚本换一个字面量重跑、输出一模一样 → 形状闸门必须能掐（原来只拦 HTTP）。"""
    code = ('import requests\nr = requests.get("http://t.local/a.php?m=ui&f=dl&theme=%s")\n'
            'print(len(r.text))')
    task = {"tool": "execute_python", "description": "跑脚本确认参数",
            "arguments": {"code": code % "safe64"}}
    shape = _request_shape(task)
    store = {shape: {"same": _SHAPE_MAX_TRIES,
                     "sig": _result_sig({"output": {"stdout": "3912"}}), "n": 5}}
    skip = _shape_gate(task, store)
    assert skip and skip["shape"] == shape
    # 输出变了（真探到新东西）→ 计数归零，闸门放行
    assert _shape_gate(task, {shape: {"same": 0, "sig": (1, 1)}}) is None


# ── 登录判定 ────────────────────────────────────────────────────────────────

def test_login_verdict_success_on_redirect_to_admin():
    assert _login_verdict(method="POST", url="http://t.local/admin.php?m=user&f=login",
                          status=301, location="/admin.php?m=admin&f=index",
                          body="", cookie_set=True) == "success"


def test_login_verdict_failure_on_redirect_back_to_login():
    assert _login_verdict(method="POST", url="http://t.local/login",
                          status=302, location="/login?err=1",
                          body="", cookie_set=True) == "failure"


def test_login_verdict_failure_on_error_text_even_with_cookie():
    assert _login_verdict(method="POST", url="http://t.local/login",
                          status=200, location="", body="密码错误，请重试", cookie_set=True) == "failure"


def test_login_verdict_success_on_welcome_text():
    assert _login_verdict(method="POST", url="http://t.local/login",
                          status=200, location="", body="欢迎您，管理员 退出", cookie_set=True) == "success"


def test_login_verdict_unknown_for_plain_page():
    assert _login_verdict(method="GET", url="http://t.local/about",
                          status=200, location="", body="hello", cookie_set=False) == "unknown"


def test_admin_page_ok_rejects_login_page():
    """admin 路径的登录页 200 不是后台页，不能据此把未登录会话记成已认证。"""
    login_body = '<form><input name="f"><input type="password" name="p"></form>'
    assert _admin_page_ok("http://t.local/admin.php?m=user&f=login", 200, login_body) is False
    assert _admin_page_ok("http://t.local/admin.php?m=admin&f=index", 200,
                          "<h1>管理后台</h1>") is True
    assert _admin_page_ok("http://t.local/admin.php?m=admin&f=index", 302, "") is False


# ── 停滞收敛 ────────────────────────────────────────────────────────────────

def _plan_with_pending():
    return {"objective": "x", "directions": [{"direction": "A01-访问控制", "cases": [
        {"id": "A01-1", "desc": "x", "status": "done"},
        {"id": "A01-2", "desc": "y", "status": "pending"},
        {"id": "A01-3", "desc": "z", "status": "pending"},
    ]}]}


def test_converge_marks_pending_cases_skipped_and_stops():
    st = _state(test_plan=_plan_with_pending(), no_finding_streak=4)
    st.execution_round = 4
    st.planner.total_rounds = 10

    assert _maybe_converge_rounds(st) is True
    assert st.planner.converged is True
    assert "停滞" in st.planner.converge_note
    statuses = [c["status"] for c in st.planner.test_plan["directions"][0]["cases"]]
    assert statuses == ["done", "skipped", "skipped"]


def test_converge_suppressed_while_waiting_for_user_answer():
    st = _state(test_plan=_plan_with_pending(), no_finding_streak=4,
                user_questions=[{"id": "Q1", "status": "pending", "question": "凭据?"}])
    st.execution_round = 4

    assert _maybe_converge_rounds(st) is False
    assert st.planner.converged is False


def test_converge_never_stops_after_a_confirmed_finding():
    st = _state(test_plan=_plan_with_pending(), no_finding_streak=5,
                confirmed_vulns=[{"vuln_type": "A01-访问控制"}])
    st.execution_round = 5

    assert _maybe_converge_rounds(st) is False


# ── 阈值语义（2026-12-01 上调）：4 连空窗 **或** 4 轮未确认，任一满足即触发 ──

def test_converge_fires_on_unproductive_rounds_alone():
    # 全是 suspected（0 连空窗），但已连续 4 轮没 confirmed → 也算停滞
    st = _state(test_plan=_plan_with_pending(), no_finding_streak=1,
                unproductive_streak=4)
    st.execution_round = 5

    assert _maybe_converge_rounds(st) is True


def test_converge_does_not_fire_below_both_thresholds():
    st = _state(test_plan=_plan_with_pending(), no_finding_streak=2,
                unproductive_streak=3)
    st.execution_round = 4

    assert _maybe_converge_rounds(st) is False


def test_converge_unproductive_streak_still_blocked_by_confirmed_finding():
    st = _state(test_plan=_plan_with_pending(), no_finding_streak=0,
                unproductive_streak=9, confirmed_vulns=[{"vuln_type": "A01"}])
    st.execution_round = 9

    assert _maybe_converge_rounds(st) is False


def test_converged_plan_summarizes_with_no_finding_stop_reason():
    st = _state(test_plan=_plan_with_pending(), converged=True)
    st.execution_round = 4

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == _STOP_NO_FINDING


# ── 指纹取值归一（5.4 剩余项）──────────────────────────────────────────────

def test_task_fingerprint_normalizes_ids_and_timestamps():
    from deepagent.graph_support import _task_fingerprint

    a = _task_fingerprint({"tool": "http_request", "arguments": {
        "url": "http://t.local/u?id=1001", "data": {"ts": 1732000000}}})
    b = _task_fingerprint({"tool": "http_request", "arguments": {
        "url": "http://t.local/u?id=1002", "data": {"ts": 1732000999}}})
    assert a == b
    assert "1001" not in a and "1732000000" not in a


def test_task_fingerprint_normalizes_uuid():
    from deepagent.graph_support import _task_fingerprint

    a = _task_fingerprint({"tool": "http_request", "arguments": {
        "url": "http://t.local/n/3f2504e0-4f89-11d3-9a0c-0305e82c3301"}})
    b = _task_fingerprint({"tool": "http_request", "arguments": {
        "url": "http://t.local/n/9a7b1c2d-1111-2222-3333-444455556666"}})
    assert a == b and "<uuid>" in a


def test_task_fingerprint_keeps_payload_differences():
    from deepagent.graph_support import _task_fingerprint

    a = _task_fingerprint({"tool": "http_request", "arguments": {
        "url": "http://t.local/a?theme=L2ZsYWc"}})
    b = _task_fingerprint({"tool": "http_request", "arguments": {
        "url": "http://t.local/a?theme=L2ZsYWd"}})
    # base64 载荷只有零星数字，不能被归一掉，否则"换 payload"会被误杀
    assert a != b


def test_task_fingerprint_keeps_small_numbers():
    from deepagent.graph_support import _task_fingerprint

    a = _task_fingerprint({"tool": "http_request", "arguments": {
        "url": "http://t.local/a?p=1"}})
    b = _task_fingerprint({"tool": "http_request", "arguments": {
        "url": "http://t.local/a?p=2"}})
    assert a != b


# ── 5.5 降噪：asyncio 子进程回退只 warning 一次 ────────────────────────────

def test_asyncio_fallback_warns_only_once(monkeypatch):
    import importlib

    te = importlib.import_module("deepagent.mcp.executors.TerminalExecutor")

    ex = object.__new__(te.TerminalExecutor)
    ex._popen_capture = lambda args, cwd, timeout: {
        "success": True, "stdout": "ok", "stderr": "", "exit_code": 0,
    }

    events = []
    fake = SimpleNamespace(
        warning=lambda ev, **kw: events.append(("warning", ev)),
        debug=lambda ev, **kw: events.append(("debug", ev)),
    )
    monkeypatch.setattr(te, "logger", fake)

    async def _boom(*_a, **_k):
        raise PermissionError("[WinError 5] 拒绝访问。")

    monkeypatch.setattr(te.asyncio, "create_subprocess_exec", _boom)
    monkeypatch.setitem(te._ASYNCIO_FALLBACK_NOTICE, "done", False)

    r1 = asyncio.run(ex._execute_subprocess("echo hi", ".", 5))
    r2 = asyncio.run(ex._execute_subprocess("echo hi", ".", 5))

    assert r1["stdout"] == "ok" and r2["stdout"] == "ok"
    # 第一次升 warning（能力降级要让人看见），第二次只 debug（不再刷屏）
    assert [e[0] for e in events] == ["warning", "debug"]


# ── 停止语义一致性：blocked_by_user 必须有真问题在等 ────────────────────────

def test_blocked_scenario_without_question_reports_rounds_not_blocked_by_user():
    """模型自己把场景标 blocked、却没有任何待回答问题 → 不能报 blocked_by_user。

    2026-11-29 e2e 实测：报告写"请回答上面的问题"，而问题列表是空的。
    """
    st = _state(scenarios=[{"id": "S1", "name": "文件读取", "status": "blocked"}])
    st.execution_round = 2
    st.planner.total_rounds = 2

    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "rounds_exhausted"


def test_pending_question_still_reports_blocked_by_user():
    st = _state(user_questions=[{"id": "Q1", "status": "pending", "question": "凭据?"}])
    st.execution_round = 2
    st.planner.total_rounds = 2
    assert _graph()._should_continue(st) == "summarize"
    assert st.planner.stop_reason == "blocked_by_user"


# ── 登录后回访/补测绘的目标：只从证据里取，不写死产品后台路径 ─────────────

def test_landing_candidates_prefer_server_given_location():
    """登录响应的 Location 是服务器自己说的落地页，必须排第一。"""
    cands = _landing_candidates(
        "http://h:8000/admin.php?m=user&f=login", "/admin.php?m=admin&f=index")
    assert cands[0] == "http://h:8000/admin.php?m=admin&f=index"


def test_landing_candidates_include_protected_routes_then_root():
    """测绘时被 302/401 拦下的入口排第二，站点根兜底；不出现写死的产品路径。"""
    surface = {"routes": [
        {"url": "/member/index", "status": 302},
        {"url": "/public", "status": 200},
        {"url": "/api/me", "status": 401},
    ]}
    cands = _landing_candidates("http://h:8000/login.php", "", surface)
    assert "http://h:8000/member/index" in cands
    assert "http://h:8000/api/me" in cands
    assert "http://h:8000/public" not in cands
    assert cands[-1] == "http://h:8000/"
    joined = " ".join(cands).lower()
    for _banned in ("m=admin&f=index", "/console/", "/manage/"):
        assert _banned not in joined, f"不应写死产品路径：{_banned}"


def test_landing_candidates_without_location_fall_back_to_login_and_root():
    cands = _landing_candidates("http://h:8000/login.php", "")
    assert cands == ["http://h:8000/login.php", "http://h:8000/"]


def test_origin_and_safe_urljoin_are_tolerant():
    assert _origin_of("http://h:8000/a/b?c=1") == "http://h:8000"
    assert _safe_urljoin("http://h:8000/", "/x") == "http://h:8000/x"
    assert _safe_urljoin("http://h:8000/", "javascript:void(0)") == ""


def _executor_with_tool(responder):
    from deepagent.nodes.executor import ExecutorMixin

    inst = object.__new__(ExecutorMixin)
    inst.tools = {"http_request": responder}
    inst._auth_landing = ""
    return inst


def _async(fn):
    """把同步响应函数包成协程——真实 http_request 工具是 async 的。"""
    async def _call(*a, **kw):
        return fn(*a, **kw)

    return _call


def test_verify_auth_session_proves_anonymous_is_blocked():
    """会话有效 = 匿名被拦（302 跳登录）+ 带 session 200 且不是登录页。

    证明不了"匿名拿不到"的公开页不能当作已登录证据。
    """
    def _tool(method="GET", url="", session="", follow=False, **kw):
        if not session:
            return {"ok": True, "status": 302, "headers": {"Location": "/login.php"},
                    "text": "", "len": 0}
        return {"ok": True, "status": 200, "headers": {},
                "text": "<html>会员中心｜退出登录</html>", "len": 400}

    inst = _executor_with_tool(_async(_tool))
    assert asyncio.run(inst._verify_auth_session("cred", "http://h/login.php")) is True
    assert inst._auth_landing == "http://h/"


def test_verify_auth_session_rejects_public_page():
    """匿名也能 200 的公开页 → 不能判定会话有效（旧实现 200 就算解锁）。"""
    def _tool(method="GET", url="", session="", follow=False, **kw):
        return {"ok": True, "status": 200, "headers": {},
                "text": "<html>欢迎访问本站</html>", "len": 300}

    inst = _executor_with_tool(_async(_tool))
    assert asyncio.run(inst._verify_auth_session("cred", "http://h/login.php")) is False
    assert inst._auth_landing == ""


# ── 认证态补测绘：验证会话变化必须重新测绘 ──────────────────────────────

def test_forced_surface_rearms_when_verified_session_changes():
    """续跑先记 user_cookie（错会话）补测绘，真实验证会话 auth 出现后必须重补。"""
    from types import SimpleNamespace
    from deepagent.nodes.executor import _forced_surface_target

    p = SimpleNamespace(auth_session="user_cookie", forced_surface=True,
                        forced_surface_session="user_cookie")
    assert _forced_surface_target(p, "auth") == "auth"
    assert _forced_surface_target(p, "user_cookie") == ""

    fresh = SimpleNamespace(auth_session="", forced_surface=False,
                            forced_surface_session="")
    assert _forced_surface_target(fresh, "") == ""
    assert _forced_surface_target(fresh, "cred") == "cred"
    assert _forced_surface_target(
        SimpleNamespace(auth_session="user_cookie", forced_surface=False,
                        forced_surface_session=""), "") == "user_cookie"


def test_forced_surface_url_prefers_protected_surface_route():
    """无登陆落地页时，抓 surface 里被 3xx/401/403 拦下的入口而不是站点根。"""
    from deepagent.nodes.executor import _forced_surface_url
    surface = {"routes": [
        {"url": "http://h/", "status": 200},
        {"url": "http://h/flag", "status": 403},
        {"url": "http://h/admin.php", "status": 301},
    ]}
    assert _forced_surface_url("http://h", "", surface) == "http://h/admin.php"
    assert _forced_surface_url("http://h", "http://h/home", surface) == "http://h/home"
    only_forbidden = {"routes": [{"url": "http://h/flag", "status": 403}]}
    assert _forced_surface_url("http://h", "", only_forbidden) == "http://h/flag"
    assert _forced_surface_url("http://h", "", {"routes": []}) == "http://h/"
    assert _forced_surface_url("", "", surface) == ""


def test_forced_surface_url_skips_soft404_and_uses_real_action_route():
    """续跑后 status 丢失且 /flag 是软404 → 不能抓 /flag，抓真实动作页。"""
    from deepagent.nodes.executor import _forced_surface_url, _landing_candidates
    surface = {"routes": [
        {"url": "/flag", "status": 403, "existence": "soft"},
        {"url": "/admin.php?m=admin&f=index", "existence": "real"},
        {"url": "/admin.php?m=user&f=login", "existence": "real"},
        {"url": "/public", "existence": "real"},
    ]}
    assert _forced_surface_url("http://h", "", surface) == "http://h/admin.php?m=admin&f=index"
    cands = _landing_candidates("http://h/login", "", surface)
    assert "http://h/flag" not in cands
    assert cands[0] == "http://h/login"


def test_merge_results_into_surface_extracts_admin_actions_immediately():
    """登录后自动抓取的后台首页链接必须立刻进 planner.surface（不等下一轮）。"""
    from deepagent.nodes.executor import _merge_results_into_surface
    html = ('<html><a href="/admin.php?m=admin&f=index">后台</a>'
            '<a href="/admin.php?m=ui&f=downloadtheme">下载主题</a></html>')
    planner = SimpleNamespace(surface={"target": "http://h/"})
    results = [{"task": {"tool": "http_request",
                         "arguments": {"url": "http://h/admin.php?m=admin&f=index"}},
                "output": {"status": 200, "text": html}}]
    assert _merge_results_into_surface(planner, results) == 1
    urls = [str(r.get("url") or "") for r in (planner.surface.get("routes") or [])]
    assert any("downloadtheme" in u for u in urls)
    assert _merge_results_into_surface(
        planner, [{"task": {"tool": "knowledge_search"}, "output": {}}]) == 0
    assert _merge_results_into_surface(planner, None) == 0
