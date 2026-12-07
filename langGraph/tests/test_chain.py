# -*- coding: utf-8 -*-
"""chain：LLM 利用链的校验、合并、兜底与渲染（附录 C.4）。"""
from deepagent import chain as chain_lib
from deepagent import surface_facts as sf


def _surface():
    # 2026-11-29：无软404基线时目录 200 只能算 unknown；这里用"工具回抓验证过的入口"
    # 提供真实路由，另保留一条软404 噪声验证降级逻辑。
    s = sf.from_scan_seeds([
        {"kind": "directory", "desc": "/admin/ [200]",
         "evidence": "len=20785；疑似软404兜底页，需人工核实"},
    ])
    s2 = sf.from_tool_result({
        "ok": True, "url": "http://t/", "status": 200, "len": 20786,
        "server": "nginx", "soft_404": True, "soft_404_note": "probe 同构",
        "verified_entries": [{"url": "/index.php?m=user&f=login", "status": 200,
                              "len": 9850, "title": "登录"}],
    })
    s["routes"] = s2["routes"] + s["routes"]
    s["soft404"] = s2["soft404"]
    s["stats"] = sf.stats(s)
    return s


def _chain(**kw):
    raw = {
        "id": "c1",
        "name": "登录 → 后台 → 模板写 shell",
        "steps": [
            {"node": "后台登录页", "kind": "entry", "state": "have",
             "evidence": "GET /index.php?m=user&f=login 200/9850"},
            {"node": "后台会话", "kind": "prereq", "state": "missing",
             "evidence": "默认口令未试"},
            {"node": "模板写入", "kind": "sink", "state": "unknown"},
        ],
        "blocked_at": "后台会话",
        "next": "尝试弱口令并注册普通账号验证权限",
        "confidence": "medium",
    }
    raw.update(kw)
    return raw


def test_have_requires_traceable_evidence():
    ok = chain_lib.normalize_chain(_chain(), _surface(), [], [])
    assert ok is not None
    assert [s["state"] for s in ok["steps"]] == ["have", "missing", "unknown"]
    assert ok["blocked_at"] == "后台会话"

    bad = _chain(steps=[
        {"node": "后台", "kind": "sink", "state": "have", "evidence": "肯定能进"},
        {"node": "shell", "kind": "sink", "state": "missing"},
    ], blocked_at="")
    got = chain_lib.normalize_chain(bad, _surface(), [], [])
    assert got["steps"][0]["state"] == "unknown"
    assert "降级" in got["steps"][0]["note"]


def test_soft404_route_cannot_prove_have():
    raw = _chain(steps=[
        {"node": "后台目录", "kind": "surface", "state": "have",
         "evidence": "GET /admin/ 200"},
        {"node": "shell", "kind": "sink", "state": "missing"},
    ], blocked_at="")
    got = chain_lib.normalize_chain(raw, _surface(), [], [])
    assert got["steps"][0]["state"] == "unknown"
    assert "软404" in got["steps"][0]["note"]


def test_blocked_at_must_match_a_step():
    raw = _chain(blocked_at="拿 DB 凭据")
    got = chain_lib.normalize_chain(raw, _surface(), [], [])
    assert got["blocked_at"] == ""

    no_steps = {"name": "空链", "steps": []}
    assert chain_lib.normalize_chain(no_steps, _surface(), [], []) is None


def test_apply_updates_merges_by_id_and_upgrades_state():
    base = [chain_lib.normalize_chain(_chain(), _surface(), [], [])]
    res = chain_lib.apply_updates(
        base,
        [{"id": "c1", "name": "登录 → 后台", "steps": [
            {"node": "后台会话", "kind": "prereq", "state": "have",
             "evidence": "已确认：admin/admin 登录成功"},
        ], "next": "进后台找模板编辑"}],
        _surface(), [], [])
    assert res["accepted"] == 1 and res["rejected"] == 0
    merged = res["chains"][0]
    states = {s["node"]: s["state"] for s in merged["steps"]}
    assert states["后台会话"] == "have"
    assert len(merged["steps"]) == 3


def test_apply_updates_rejects_garbage_and_caps_count():
    res = chain_lib.apply_updates([], ["not-a-dict", {"steps": []}], _surface(), [], [])
    assert res["chains"] == [] and res["rejected"] == 2

    updates = [dict(_chain(), id=f"c{i}") for i in range(6)]
    res = chain_lib.apply_updates([], updates, _surface(), [], [], max_chains=4)
    assert len(res["chains"]) == 4


def test_fallback_from_confirmed_and_surface():
    out = chain_lib.fallback_chains(_surface(), [
        {"vuln_type": "SQL 注入", "proof_brief": "布尔盲注可区分真假"},
    ])
    assert out[0]["source"] == "fallback:confirmed"
    assert out[0]["steps"][0]["state"] == "have"

    out2 = chain_lib.fallback_chains(_surface(), [])
    assert out2[0]["source"] == "fallback:surface"
    assert out2[0]["steps"][0]["state"] == "have"


def test_render_and_blocked_lines():
    chains = [chain_lib.normalize_chain(_chain(), _surface(), [], [])]
    md = chain_lib.render_md(chains)
    assert "✅ 已有" in md and "❌ 缺失" in md and "卡点" in md
    lines = chain_lib.blocked_lines(chains)
    assert lines and "后台会话" in lines[0]
    assert chain_lib.summary(chains)["chains"] == 1
    assert "未形成可用利用链" in chain_lib.render_md([])
