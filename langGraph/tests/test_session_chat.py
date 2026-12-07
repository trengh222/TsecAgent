"""会话内追问：路由 / 事实卡 / 续跑 goal / 会话状态落盘。

对应 2026-12-03 的修复：
- 「还有什么接口可以利用」不应被判成新测试任务（重新预扫）；
- 「继续测 mysql 那个点」不应被当成知识问答；
- 回答只能引用会话事实，事实里没有的要明说"没有记录"。
"""

import json
import os

import pytest

from deepagent import session_chat, session_state


@pytest.fixture()
def sessions_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SESSIONS_DIR", str(tmp_path))
    return tmp_path


def _snap(**kw):
    base = {
        "target": "http://127.0.0.1:28935",
        "stop_reason": "goal_achieved",
        "rounds": 4,
        "surface": {
            "routes": [
                {"url": "http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme", "method": "GET",
                 "existence": "real", "note": "后台动作"},
                {"url": "http://127.0.0.1:28935/index.php?m=user&f=login", "method": "GET",
                 "existence": "real", "note": "登录页"},
                {"url": "http://127.0.0.1:28935/noise/x", "method": "GET", "existence": "soft", "note": ""},
            ],
            "forms": [{"action": "http://127.0.0.1:28935/admin.php?m=user&f=login",
                       "method": "POST", "fields": ["account", "password"]}],
            "tech": ["PHP/5.6.40"],
            "soft404": {"baseline": 20786, "filtered": 12},
        },
        "chains": [{
            "id": "chain-1", "name": "蝉知后台文件读取",
            "blocked_at": "后台会话", "next": "确认 theme 参数",
            "nodes": [{"name": "登录后台", "status": "have"}, {"name": "读文件", "status": "unknown"}],
        }],
        "confirmed": [{"vuln_type": "file_read", "url": "/admin.php?m=ui&f=downloadtheme",
                       "param": "theme", "proof": "NSSCTF{local-param-hunt-ok}"}],
        "pending_questions": [{"id": "Q1", "question": "还有哪些接口没测？"}],
        "report_digest": "本次拿到 flag，后台动作 3 个。",
    }
    base.update(kw)
    return base


# ── 意图路由 ────────────────────────────────────────────────────────────────
def test_classify_new_url_is_test():
    r = session_chat.classify("帮我测一下 http://10.0.0.5:8080/", _snap())
    assert r["mode"] == "test" and r["target"].startswith("http://10.0.0.5")


def test_classify_new_bare_host_is_test():
    r = session_chat.classify("换成 node4.example.com:8081 试试", _snap())
    assert r["mode"] == "test"
    assert "node4.example.com:8081" in r["target"]


def test_classify_followup_question_is_answer_not_test():
    # 旧实现里"利用"命中测试词 → 被判成新任务并重新预扫
    r = session_chat.classify("还有什么接口可以利用", _snap())
    assert r["mode"] == "answer"


def test_classify_flag_question_is_answer():
    r = session_chat.classify("flag 是怎么拿到的", _snap())
    assert r["mode"] == "answer"


def test_classify_continue_words_is_continue():
    r = session_chat.classify("继续测 mysql 那个点", _snap())
    assert r["mode"] == "continue"


def test_classify_explicit_rescan_is_continue():
    r = session_chat.classify("重新扫一遍再打", _snap())
    assert r["mode"] == "continue" and r["reason"] == "explicit_rescan"


def test_classify_same_target_url_is_not_new_task():
    r = session_chat.classify("http://127.0.0.1:28935 还有哪些目录", _snap())
    assert r["mode"] == "answer"


def test_classify_without_session_is_legacy():
    assert session_chat.classify("sql 注入原理", {})["mode"] == "legacy"


# ── 事实卡 ──────────────────────────────────────────────────────────────────
def test_render_facts_lists_real_routes_and_skips_soft():
    text = session_chat.render_facts(_snap())
    assert "admin.php?m=ui&f=downloadtheme" in text
    assert "登录页" in text
    assert "noise/x" not in text          # 软404 不当入口
    assert "软404" in text and "20786" in text
    assert "蝉知后台文件读取" in text and "卡在" in text
    assert "NSSCTF{local-param-hunt-ok}" in text
    assert "Q1" in text


def test_render_facts_truncates():
    big = _snap()
    big["report_digest"] = "x" * 5000
    text = session_chat.render_facts(big, max_chars=1200)
    assert len(text) <= 1200
    assert "截断" in text


def test_answer_prompt_forbids_fabrication():
    prompt = session_chat.build_answer_prompt(_snap(), "还有什么接口可以利用")
    assert "会话事实" in prompt
    assert "没有记录" in prompt and "禁止编造" in prompt
    assert "还有什么接口可以利用" in prompt


def test_continue_goal_forbids_rescan_and_carries_user_text():
    goal = session_chat.build_continue_goal(_snap(), "继续测 mysql 那个点")
    assert "禁止重扫" in goal
    assert "http://127.0.0.1:28935" in goal
    assert "继续测 mysql 那个点" in goal


# ── 会话状态落盘 ────────────────────────────────────────────────────────────
def test_session_state_roundtrip(sessions_dir):
    assert session_state.load("s1") == {}
    session_state.save("s1", {"target": "http://a:1"})
    got = session_state.load("s1")
    assert got["target"] == "http://a:1" and got["version"] == 1
    session_state.clear("s1")
    assert session_state.load("s1") == {}


def test_remember_run_trims_and_sorts_routes(sessions_dir):
    surface = {
        "target": "http://a:1",
        "routes": [{"url": f"http://a:1/soft{i}", "existence": "soft"} for i in range(40)]
                  + [{"url": "http://a:1/real", "existence": "real", "method": "POST"}],
        "forms": [],
        "soft404": {"baseline": 9, "known": True},
        "stats": {"routes": 41, "real": 1, "soft": 40},
    }
    session_state.remember_run("s1", target="http://a:1", surface=surface,
                               chains=[], confirmed=[], report="r" * 3000,
                               seeds=[{"url": "http://a:1/x", "kind": "directory"}])
    got = session_state.load("s1")
    assert got["surface"]["routes"][0]["url"] == "http://a:1/real"      # real 排前面
    assert len(got["surface"]["routes"]) <= 120
    assert got["surface"]["soft404"]["baseline"] == 9
    assert len(got["report_digest"]) <= 1200
    assert got["seeds"][0]["url"] == "http://a:1/x"


def test_same_target_and_fresh(sessions_dir):
    session_state.save("s1", {"target": "http://a:1"})
    assert session_state.same_target("http://a:1/", "a:1")
    assert session_state.same_target("https://a:1", "http://a:1")
    assert not session_state.same_target("http://a:1", "http://a:2")
    assert session_state.fresh("s1", max_age=60)


def test_snapshot_returns_empty_without_state(sessions_dir):
    assert session_chat.snapshot("nope", with_facts=False) == {}

# ── 报告模式（2026-12-03）：用户要"上次的报告"时直接回成品 ─────────────────
def _route(snap, text):
    return session_chat.classify(text, snap)


def test_classify_report_words_go_to_report_mode(sessions_dir):
    snap = _snap()
    for t in ("把上次的报告发我", "总结一下这次测试", "导出一份报告"):
        r = _route(snap, t)
        assert r["mode"] == "report", t
        assert r["reason"] == "report_word"


def test_classify_report_wins_over_continue(sessions_dir):
    assert _route(_snap(), "把报告发我，然后继续测")["mode"] == "report"


def test_classify_followup_without_report_words_stays_answer(sessions_dir):
    assert _route(_snap(), "还有什么接口可以利用")["mode"] == "answer"


def test_session_state_saves_and_loads_full_report(sessions_dir):
    long_text = "## 报告" + ("漏洞详情。" * 500)
    assert session_state.remember_run("s1", target="http://t:1", report=long_text)
    assert session_state.load_report("s1") == long_text   # 完整落盘，不是 1200 字摘要
    snap = session_state.load("s1")
    assert snap["has_report"] is True and snap["report_digest"]
    # 会话状态文件本身不塞整篇报告（避免膨胀）
    assert long_text not in json.dumps(snap, ensure_ascii=False)


def test_session_state_load_report_missing_returns_empty(sessions_dir):
    assert session_state.load_report("nope") == ""


def test_report_bundle_returns_full_report_when_no_question(sessions_dir):
    session_state.remember_run("r1", target="http://t:1", report="# 上次报告 结论：拿到 flag")
    b = session_chat.report_bundle("r1", "把上次的报告发我")
    assert b["ok"] is True and b["asked"] is False
    assert "上次报告" in b["report"]
    text = session_chat.compose_report_summary(b)
    assert "上次报告" in text and "这是上一次运行的报告" in text


def test_report_bundle_missing_report_tells_user_to_run_first(sessions_dir):
    b = session_chat.report_bundle("empty-sid", "把报告发我")
    assert b["ok"] is False
    assert "还没有生成过报告" in b["missing_msg"]


def test_report_bundle_builds_prompt_when_user_asks_about_report(sessions_dir):
    session_state.remember_run("r2", target="http://t:1",
                               report="# 报告 已确认文件读取 theme=L2ZsYWc")
    b = session_chat.report_bundle("r2", "报告里那个文件读取的参数是什么")
    assert b["ok"] is True and b["asked"] is True
    assert "theme=L2ZsYWc" in b["prompt"]          # 报告内容进了提示词
    assert "只依据报告内容回答" in b["prompt"]
    # 有回答时：回答在前，整篇报告附后
    text = session_chat.compose_report_summary(b, "参数是 theme。")
    assert text.startswith("参数是 theme。")
    assert "theme=L2ZsYWc" in text


def test_report_bundle_falls_back_to_digest(sessions_dir):
    session_state.remember_run("r3", target="http://t:1", report="# 短报告")
    session_state.report_path_for("r3").unlink()          # 模拟只有摘要
    b = session_chat.report_bundle("r3", "把报告发我")
    assert b["ok"] is True and "短报告" in b["report"]


# ── 情况汇报（2026-12-06）：问进度/剩余/下一步/阻塞 → progress 路径 ──────────────

def test_progress_question_classification():
    for text in ("现在有什么进展", "进度怎么样了", "还剩什么没做", "下一步做什么",
                 "卡在哪里", "现在跑到哪了", "还有哪些没测"):
        r = session_chat.classify(text, _snap())
        assert r["mode"] == "progress", (text, r)


def test_progress_does_not_swallow_fact_questions():
    # 「还有哪些目录」是在问已发现的事实，不是问运行进度
    assert session_chat.classify("http://127.0.0.1:28935 还有哪些目录", _snap())["mode"] == "answer"
    assert session_chat.classify("继续测 mysql 那个点", _snap())["mode"] == "continue"
    assert session_chat.classify("把报告发我", _snap())["mode"] == "report"


def test_progress_brief_reads_events_and_state(sessions_dir, monkeypatch):
    from deepagent import event_log, session_state

    monkeypatch.setattr(event_log, "_dir", lambda: sessions_dir)
    session_state.save("p1", {"target": "http://127.0.0.1:28935", "stop_reason": "",
                              "chains": [{"next": "推进：后台模板编辑写入"}]})
    for ev in (
        {"type": "start", "mode": "task"},
        {"type": "tool_end", "tool": "http_request", "ok": True, "brief": "200"},
        {"type": "tool_end", "tool": "confirm_file_read", "ok": True, "brief": "confirmed"},
        {"type": "tool_end", "tool": "http_fuzz", "ok": False, "brief": "timeout"},
        {"type": "progress", "round": 2,
         "tasks": [{"tool": "confirm_file_read", "status": "待执行", "arguments": {"param": "theme"}},
                   {"tool": "http_request", "status": "blocked", "arguments": {"url": "/admin.php"}}],
         "summary": "第 2 轮：拿到会话，待确认主题下载"},
        {"type": "done"},
    ):
        event_log.append("p1", ev)

    brief = session_chat.progress_brief("p1")
    assert brief["ok"] is True
    assert brief["runs"] == 1 and brief["round"] == 2
    assert brief["tools_total"] == 3 and brief["tools_failed"] == 1
    assert brief["confirm_total"] == 1 and brief["confirm_hit"] == 1
    assert any("theme" in x for x in brief["pending"])
    assert any("blocked" in x for x in brief["blockers"])
    assert "推进：后台模板编辑写入" in brief["next"]
    text = session_chat.render_progress(brief)
    for seg in ("【当前进展】", "【已完成】", "【未完成】", "【下一步】", "【关键阻塞】", "数据来源"):
        assert seg in text


def test_progress_brief_without_data():
    brief = session_chat.progress_brief("no_such_session_for_progress")
    assert brief["ok"] is False
    text = session_chat.render_progress(brief)
    assert "还没有可汇报的数据" in text


def test_progress_status_and_artifact_dedupe(sessions_dir, monkeypatch):
    from deepagent import event_log, session_state

    monkeypatch.setattr(event_log, "_dir", lambda: sessions_dir)
    session_state.save("p2", {"target": "http://127.0.0.1:28935", "confirmed": []})
    session_state.save_report("p2", "拿到 NSSCTF{abcd}，再次确认 NSSCTF{abcd}，还是 NSSCTF{abcd}。")
    for ev in (
        {"type": "start", "mode": "task"},
        {"type": "progress", "round": 1, "tasks": [], "summary": "跑起来了"},
        {"type": "done", "stop_reason": "goal_achieved"},
    ):
        event_log.append("p2", ev)
    brief = session_chat.progress_brief("p2")
    assert brief["status"].startswith("已结束")
    assert brief["artifacts"] == ["NSSCTF{abcd}"]
    text = session_chat.render_progress(brief)
    assert "已结束" in text and "NSSCTF{abcd}" in text
