"""``deepagent/capabilities.py`` 的单元测试：体检项可降级、结论可读、可缓存。"""
from types import SimpleNamespace

from deepagent import capabilities


def test_probe_collects_items_and_caches(monkeypatch):
    calls = {"n": 0}

    def fake_shell(timeout=6):
        calls["n"] += 1
        return {"ok": True}

    monkeypatch.setattr(capabilities, "check_shell", fake_shell)
    monkeypatch.setattr(capabilities, "check_knowledge", lambda: {"ok": True})
    monkeypatch.setattr(capabilities, "check_wordlist", lambda: {"ok": True})
    monkeypatch.setattr(capabilities, "check_http", lambda: {"ok": True})
    monkeypatch.setattr(capabilities, "check_llm", lambda: {"ok": True, "model": "x"})
    monkeypatch.setattr(capabilities, "LAST", {})
    r = capabilities.probe()
    assert r["missing"] == []
    assert "python" in r and r["llm"]["model"] == "x"
    capabilities.probe()                       # 命中缓存，不再探测
    assert calls["n"] == 1
    capabilities.probe(fresh=True)
    assert calls["n"] == 2


def test_summary_mentions_only_missing_items(monkeypatch):
    monkeypatch.setattr(capabilities, "probe", lambda fresh=False: {
        "shell": {"ok": False}, "knowledge": {"ok": True},
        "wordlist": {"ok": False}, "http": {"ok": True}, "llm": {"ok": True},
        "missing": ["shell", "wordlist"]})
    s = capabilities.summary()
    assert "子进程不可用" in s and "字典目录不存在" in s
    assert "知识库不可用" not in s
    assert "不是目标的问题" in s


def test_summary_all_good(monkeypatch):
    monkeypatch.setattr(capabilities, "probe", lambda fresh=False: {
        "shell": {"ok": True}, "knowledge": {"ok": True},
        "wordlist": {"ok": True}, "http": {"ok": True}, "llm": {"ok": True},
        "missing": []})
    s = capabilities.summary()
    assert "环境自检通过" in s


def test_check_llm_reads_env(monkeypatch):
    monkeypatch.setenv("LLM_MODEL", "deepseek-flash")
    monkeypatch.setenv("LLM_BASE_URL", "https://api.deepseek.com/v1")
    r = capabilities.check_llm()
    assert r["ok"] is True and r["model"] == "deepseek-flash"


def test_fallback_report_has_environment_section(monkeypatch):
    """兜底报告要带「环境与能力」段（能力缺失不能被读成目标没漏洞）。"""
    from deepagent.agents import ReporterAgent
    from deepagent import context as ctx

    monkeypatch.setattr(capabilities, "probe", lambda fresh=False: {
        "shell": {"ok": False}, "knowledge": {"ok": True},
        "wordlist": {"ok": True}, "http": {"ok": True}, "llm": {"ok": True},
        "missing": ["shell"]})
    planner = ctx.PlannerContext()
    planner.stop_reason = "rounds_exhausted"
    st = SimpleNamespace(
        current_goal="http://127.0.0.1:28935/ 渗透测试",
        execution_round=2, planner=planner, should_continue=False,
        recommendations=[], reflections=[],
        executor=SimpleNamespace(execution_history=[], last_result={}),
        reflector=SimpleNamespace(reflection_log=[], persistent_insights=[]),
    )
    report = ReporterAgent(llm=None).build_fallback_report(st)
    assert "## 环境与能力" in report and "子进程不可用" in report
