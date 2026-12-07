# -*- coding: utf-8 -*-
"""5.1 语法族限流：参数变体豁免 + 关键动作豁免（2026-11-27）。

背景：旧实现把 query 参数名集合当语法族，`/admin.php?m=user&f=login`（`query:f,m`）与
`/admin.php?m=ui&f=downloadtheme&theme=X`（`query:f,m,theme`）被判成两个族，导致后者作为
"全新族"连续两轮被跳过——它恰好是链上最关键的利用请求。
"""
import json  # noqa: F401  （仅用于构造任务参数）
from types import SimpleNamespace

from deepagent.graph_support import (
    _grammar_gate,
    _is_param_variation,
    _known_path_keys,
    _route_grammar_hint,
    _task_is_core,
    _url_grammar,
    _url_path_key,
)

HOST = "http://10.0.0.5"


def _planner(routes=None, seen=None):
    return SimpleNamespace(
        surface={"routes": [{"url": u} for u in (routes or [])]},
        seen_urls=list(seen or []),
    )


def _task(url, desc="探测路由", tool="http_request"):
    return {
        "tool": tool,
        "arguments": {"method": "GET", "url": url},
        "description": desc,
    }


def _gate(task, planner, **kw):
    params = dict(known=set(), dead=set(), introduced=set(), budget=2,
                  core_used=0, core_quota=2)
    params.update(kw)
    return _grammar_gate(task, planner, **params)


# ── 路径键与"已见路径" ────────────────────────────────────────────────
def test_url_path_key_ignores_query_and_case():
    assert _url_path_key(f"{HOST}/admin.php?m=ui&f=downloadtheme") == "/admin.php"
    assert _url_path_key(f"{HOST}/Admin.PHP") == "/admin.php"
    assert _url_path_key(f"{HOST}/a//b/") == "/a/b"
    assert _url_path_key(f"{HOST}/") == "/"


def test_known_path_keys_from_surface_and_seen_urls():
    p = _planner(routes=[f"{HOST}/admin.php"], seen=[f"{HOST}/index.php?m=user&f=login"])
    assert _known_path_keys(p) == {"/admin.php", "/index.php"}


def test_param_variation_true_when_path_known():
    p = _planner(routes=[f"{HOST}/admin.php"])
    t = _task(f"{HOST}/admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc")
    assert _is_param_variation(t, p) is True


def test_param_variation_false_for_brand_new_path():
    p = _planner(routes=[f"{HOST}/admin.php"])
    assert _is_param_variation(_task(f"{HOST}/server-status?auto=1"), p) is False


# ── 网关判定 ──────────────────────────────────────────────────────────
def test_variation_runs_without_consuming_budget():
    p = _planner(routes=[f"{HOST}/admin.php"])
    t = _task(f"{HOST}/admin.php?m=ui&f=downloadtheme&theme=x", desc="补充探测")
    gate = _gate(t, p, introduced={"query:a", "query:b"}, budget=2)
    assert gate["action"] == "run"
    assert gate["status"] == "variation"
    assert gate["consume"] is False


def test_new_path_within_budget_consumes_one_slot():
    p = _planner()
    gate = _gate(_task(f"{HOST}/newdir/x.php?id=1"), p, introduced=set(), budget=2)
    assert gate["action"] == "run"
    assert gate["status"] == "new_within_budget"
    assert gate["consume"] is True


def test_new_path_over_budget_is_skipped():
    p = _planner()
    gate = _gate(_task(f"{HOST}/newdir/x.php?id=1"), p,
                 introduced={"query:a", "query:b"}, budget=2)
    assert gate["action"] == "skip"
    assert gate["status"] == "skipped_new"
    assert "额度已用完" in gate["error"]


def test_core_task_exempt_after_budget_exhausted():
    p = _planner()
    t = _task(f"{HOST}/admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc",
              desc="核心利用：读取 /flag")
    gate = _gate(t, p, introduced={"query:a", "query:b"}, budget=2,
                 core_used=0, core_quota=2)
    assert gate["action"] == "run"
    assert gate["status"] == "core_exempt"
    assert gate["core"] is True


def test_core_quota_exhausted_then_skip():
    p = _planner()
    t = _task(f"{HOST}/admin.php?m=ui&f=downloadtheme&theme=x", desc="关键：读取 flag")
    gate = _gate(t, p, introduced={"query:a", "query:b"}, budget=2,
                 core_used=2, core_quota=2)
    assert gate["action"] == "skip"
    assert gate["status"] == "skipped_new"


def test_dead_grammar_still_skipped():
    p = _planner()
    t = _task(f"{HOST}/a?x=1")
    gate = _gate(t, p, dead={_url_grammar(f"{HOST}/a?x=1")})
    assert gate["action"] == "skip"
    assert gate["status"] == "skipped_dead"


def test_variation_bypasses_dead_family_verdict():
    """路径已确认时，参数变体不该因为某个同形态族被判死而被拦。"""
    p = _planner(routes=[f"{HOST}/admin.php"])
    t = _task(f"{HOST}/admin.php?m=ui&f=downloadtheme&theme=x")
    dead = {_url_grammar(f"{HOST}/admin.php?m=ui&f=downloadtheme&theme=x")}
    gate = _gate(t, p, dead=dead)
    assert gate["action"] == "run"
    assert gate["status"] == "variation"


def test_task_is_core_signals():
    assert _task_is_core({"tool": "cred_spray", "description": ""}) is True
    assert _task_is_core({"tool": "http_request", "description": "读取 /flag"}) is True
    assert _task_is_core({"tool": "http_request", "description": "普通探测"}) is False


def test_grammar_hint_explains_parameter_variation():
    hint = _route_grammar_hint([], {}, ["query:f,m"])
    assert "参数值" in hint
    assert "不算新语法族" in hint
