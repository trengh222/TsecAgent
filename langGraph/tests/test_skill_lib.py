"""技能库单测：加载/缺口/打分/展开。

这些用例保护的是"技能库能让模型少走弯路"这件事本身：
- 技能文件写坏了不能静默吞掉（要有 warning 且加载数量对得上）；
- 缺口识别错了会把模型带去错误的手册（比如明明有凭据却说缺的凭据）；
- 展开时占位符缺值必须跳过，绝不能编一个地址去发请求。
"""

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from deepagent import caido_facts, skill_lib
from deepagent.caido_facts import Fact


# ── 夹具 ────────────────────────────────────────────────────────────────────
class FakeStore:
    """只实现 skill_lib 用到的 all()。"""

    def __init__(self, facts=None):
        self._facts = list(facts or [])

    def all(self, type_: str = ""):
        if not type_:
            return list(self._facts)
        return [f for f in self._facts if f.type == type_]


def _planner(**kw):
    base = dict(credentials=[], auth_session="", surface={"routes": [], "forms": [], "stats": {}},
                chains=[], focus={}, scan_seeds=[], current_goal="")
    base.update(kw)
    return SimpleNamespace(**base)


def _fact(type_: str, **value):
    return Fact(type=type_, key=f"{type_}:k", value=value,
                evidence={"url": value.pop("url", "http://t/a.php")})


# ── 加载 ────────────────────────────────────────────────────────────────────
def test_loads_ten_skills_with_steps():
    items = skill_lib.load_all(force=True)
    ids = {i["id"] for i in items}
    assert len(items) >= 10
    assert {"confirm-session", "param-encoding-matrix", "soft404-baseline",
            "replay-request", "confirm-sqli"} <= ids
    for it in items:
        assert it["title"] and it["steps"], it["id"]
        assert it["steps"][0]["tool"]


def test_broken_skill_is_skipped(tmp_path, monkeypatch):
    good = tmp_path / "good-skill"
    good.mkdir()
    (good / "SKILL.md").write_text(
        "---\nid: good-skill\ntitle: 好的\nsteps:\n  - tool: http_request\n---\n正文\n",
        encoding="utf-8")
    bad = tmp_path / "bad-skill"
    bad.mkdir()
    # 没有 steps：应被跳过
    (bad / "SKILL.md").write_text("---\nid: bad-skill\ntitle: 坏的\n---\n正文\n", encoding="utf-8")
    monkeypatch.setattr(skill_lib, "SKILLS_DIR", tmp_path)
    skill_lib._CACHE.update({"items": [], "mtime": 0.0})
    try:
        items = skill_lib.load_all(force=True)
        assert [i["id"] for i in items] == ["good-skill"]
    finally:
        skill_lib._CACHE.update({"items": [], "mtime": 0.0})


def test_split_front_matter_without_header():
    meta, body = skill_lib._split_front_matter("just text")
    assert meta == {} and body == "just text"


def test_catalog_lists_ids():
    text = skill_lib.catalog(900)
    assert "confirm-session" in text and "param-encoding-matrix" in text
    assert len(text) <= 900


# ── 缺口识别 ────────────────────────────────────────────────────────────────
def test_gap_session_unverified_when_creds_without_session():
    p = _planner(credentials=[{"user": "admin", "pass": "12345"}])
    assert "session_unverified" in skill_lib.gap_codes(p, FakeStore())


def test_gap_auth_missing_from_blocked_text():
    p = _planner(chains=[{"blocked_at": "后台会话", "next": "登录后台"}])
    assert "auth_missing" in skill_lib.gap_codes(p, FakeStore())


def test_gap_param_unknown_needs_fact_and_focus_kind():
    p = _planner(focus={"next_kind": "file_read"})
    store = FakeStore([_fact("param", params=["theme"], url="http://t/admin.php")])
    assert "param_unknown" in skill_lib.gap_codes(p, store)


def test_gap_soft404_noise():
    p = _planner(surface={"routes": [], "forms": [], "stats": {"soft": 12}})
    assert "soft404_noise" in skill_lib.gap_codes(p, FakeStore())


def test_gap_no_facts_after_first_round():
    p = _planner()
    assert "no_facts" in skill_lib.gap_codes(p, FakeStore(), round_no=1)
    assert "no_facts" not in skill_lib.gap_codes(p, FakeStore(), round_no=0)


# ── 打分与提示 ──────────────────────────────────────────────────────────────
def test_match_puts_confirm_session_on_top():
    p = _planner(credentials=[{"user": "admin", "pass": "12345"}],
                 focus={"next_kind": "prereq"})
    hits = skill_lib.match(p, FakeStore(), limit=3)
    assert hits and hits[0]["id"] == "confirm-session"
    assert hits[0]["score"] > 0


def test_match_empty_when_nothing_lines_up():
    p = _planner()
    assert skill_lib.match(p, FakeStore(), limit=3) == []


def test_render_hint_contains_usage():
    p = _planner(credentials=[{"user": "admin", "pass": "12345"}])
    text = skill_lib.render_hint(p, FakeStore())
    assert "技能库" in text and "skill_get" in text
    assert "confirm-session" in text


# ── 展开 ────────────────────────────────────────────────────────────────────
def test_expand_fills_placeholders():
    steps = skill_lib.expand("param-encoding-matrix",
                             {"url": "http://t/a.php", "param": "theme", "session": "auth"})
    assert steps and steps[0]["tool"] == "response_diff"
    assert steps[0]["arguments"]["url"] == "http://t/a.php"
    assert steps[0]["arguments"]["param"] == "theme"


def test_expand_skips_steps_with_missing_placeholders():
    steps = skill_lib.expand("param-encoding-matrix", {"session": "auth"})
    assert steps == []


def test_expand_unknown_skill_returns_empty():
    assert skill_lib.expand("no-such-skill", {"url": "http://t/"}) == []


def test_describe_known_and_unknown():
    ok = skill_lib.describe("confirm-session")
    assert ok["ok"] and ok["steps"] and "verify_session" in [s["tool"] for s in ok["steps"]]
    bad = skill_lib.describe("no-such-skill")
    assert bad["ok"] is False and bad["available"]


def test_skill_tool_names_are_known():
    from deepagent import skill_lib as sl
    known = {
        "http_request", "http_fuzz", "http_surface", "probe_param", "verify_session",
        "enumerate_actions", "caido_replay", "flow_query", "response_diff", "cred_spray",
        "framework_probe", "webshell_exec", "filter_profile",
        "gadget_scan", "confirm_deser",
        "knowledge_search", "execute_python", "execute_shell", "browser_navigate",
        "confirm_file_read", "confirm_sqli", "confirm_idor", "confirm_upload",
        "skill_get",
    }
    for it in sl.load_all():
        for st in it["steps"]:
            assert st["tool"] in known, f"{it['id']} 用了未知工具 {st['tool']}"
