"""``deepagent/knowledge_binding.py``：把已知链绑到本轮动作上。"""
from types import SimpleNamespace

from deepagent import knowledge_binding as kb


def _planner(routes=None, chains=None, auth_session="", credentials=None):
    return SimpleNamespace(
        surface={"routes": routes or []},
        known_chains=chains or [],
        auth_session=auth_session,
        credentials=credentials or [],
        focus={},
    )


def _route(url, existence="real"):
    return {"url": url, "existence": existence, "method": "GET"}


def test_capture_dedupes_and_trims():
    p = _planner()
    payload = {"chains": [
        {"name": "A", "entry": "`/admin.php?m=ui&f=downloadtheme`（theme 参数）",
         "prereq": "后台会话", "evidence": "safe64 编码 /flag"},
        {"name": "A", "entry": "dup"},
        {"name": "B", "entry": "/x"},
    ]}
    assert kb.capture(p, payload) == 2
    assert kb.capture(p, payload) == 0            # 二次调不重复加
    assert [c["name"] for c in p.known_chains] == ["A", "B"]


def test_capture_ignores_bad_payloads():
    p = _planner()
    assert kb.capture(p, None) == 0
    assert kb.capture(p, "{not json") == 0
    assert kb.capture(p, {"chains": "x"}) == 0


def test_bound_chains_matches_entry_to_surface_route():
    p = _planner(routes=[_route("http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme")],
                 chains=[{"name": "chanzhi 主题下载穿越",
                          "entry": "/admin.php?m=ui&f=downloadtheme（theme 参数）",
                          "evidence": "theme 传 safe64 编码的 /flag 后响应为 NSSCTF{...}"}])
    goods = kb.bound_chains(p)
    assert len(goods) == 1
    assert goods[0]["route"].startswith("http://127.0.0.1:28935/admin.php")
    assert "theme" in [x.lower() for x in goods[0]["params"]]


def test_bound_chains_empty_without_routes_or_entry_match():
    assert kb.bound_chains(_planner(chains=[{"name": "x", "entry": "/admin.php"}])) == []
    p = _planner(routes=[_route("http://h/index.php")],
                 chains=[{"name": "x", "entry": "/admin.php"}])
    assert kb.bound_chains(p) == []


def test_binding_view_mentions_probe_param_and_prereq_state():
    p = _planner(routes=[_route("http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme")],
                 chains=[{"name": "chanzhi 主题下载穿越",
                          "entry": "/admin.php?m=ui&f=downloadtheme（theme 参数）",
                          "prereq": "后台会话",
                          "evidence": "theme 传 safe64 编码的 /flag"}],
                 auth_session="auth")
    text = kb.binding_view(p)
    assert "知识绑定" in text
    assert "probe_param" in text and "theme" in text
    assert "已满足" in text                      # 有 session → 前提已满足
    assert kb.binding_view(_planner()) == ""     # 没有链时不留空段


def test_binding_view_marks_missing_prereq():
    p = _planner(routes=[_route("http://h/admin.php")],
                 chains=[{"name": "n", "entry": "/admin.php?id=1", "prereq": "登录"}])
    assert "未满足，先补前提" in kb.binding_view(p)
