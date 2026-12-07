# -*- coding: utf-8 -*-
"""param_hunt：入口 → 资源参数矩阵（确定性、限流、差分驱动加码）。

2026-11-29 第三次修正后，本模块**不再做产品语法识别**：入口判定只看"像不像
取资源的动作"（资源词根），参数只看资源参数名，编码按成本顺序、按响应差分加码。
测试也据此改写——不再断言 m/c/f/a 骨架，只断言"入口进没进矩阵、参数打没打对"。
"""
from deepagent import param_hunt as ph
from deepagent import surface_facts as sf


SURFACE = sf.empty_surface("http://t:27835")
SURFACE["routes"] = [
    {"url": "/admin.php?m=ui&f=downloadtheme", "method": "GET", "status": 200,
     "size": 21655, "existence": "real", "source": "surface:action",
     "note": "m=ui&f=downloadtheme"},
    {"url": "/admin.php?m=file&f=download", "method": "GET", "status": 200,
     "size": 21655, "existence": "real", "source": "surface:action",
     "note": "m=file&f=download"},
    {"url": "/index.php?m=user&f=login", "method": "GET", "status": 200,
     "size": 9850, "existence": "real", "source": "surface:verified", "note": ""},
    {"url": "/robots.txt", "method": "GET", "status": 200, "size": 0,
     "existence": "real", "source": "surface:html", "note": ""},
]


def test_safe64_matches_known_vector():
    # base64 的 URL 安全变体（+→-、/→_、去 =）
    assert ph.safe64("/flag") == "L2ZsYWc"


def test_action_routes_only_resource_actions():
    urls = {r["url"] for r in ph.action_routes(SURFACE)}
    assert "/admin.php?m=ui&f=downloadtheme" in urls
    assert "/admin.php?m=file&f=download" in urls
    # 登录页不是"取资源"入口，不进入矩阵
    assert not any("login" in u for u in urls)
    assert not any("robots" in u for u in urls)


def test_labels_are_raw_query_not_product_skeleton():
    routes = {r["url"]: r for r in ph.action_routes(SURFACE)}
    assert routes["/admin.php?m=ui&f=downloadtheme"]["label"] == "m=ui&f=downloadtheme"


def test_plan_tasks_builds_get_with_param_and_session():
    tasks = ph.plan_tasks(SURFACE, "http://t:27835", session="auth",
                          tried=set(), max_tasks=2)
    assert len(tasks) == 2
    first = tasks[0]
    assert first["tool"] == "http_request"
    assert first["arguments"]["method"] == "GET"
    assert first["arguments"]["session"] == "auth"
    assert "theme=" in first["arguments"]["url"] or "file=" in first["arguments"]["url"]
    assert "http://t:27835/admin.php?m=" in first["arguments"]["url"]


def test_plan_tasks_dedupes_and_caps_total():
    tried = set()
    tasks = ph.plan_tasks(SURFACE, "http://t:27835", tried=tried, max_tasks=ph.MAX_TOTAL)
    tasks2 = ph.plan_tasks(SURFACE, "http://t:27835", tried=tried, max_tasks=ph.MAX_TOTAL)
    assert tasks, "第一轮应产出任务"
    assert tasks2 == [], "同一 tried 集合下不应重复生成"
    assert len(tried) <= ph.MAX_TOTAL


def test_candidates_hint_lists_routes():
    hint = ph.candidates_hint(SURFACE)
    assert "参数矩阵" in hint
    assert "downloadtheme" in hint


# ── 本地蝉知 lab 复现的回归用例（入口/参数/编码的行为，不含产品分支）────────
# 后台首页（/admin.php?m=admin&f=index）里没带参数的动作 + 登录表单同路径参数，
# 旧版会把 account/password 贴到 editTemplate 上，downloadtheme 永远轮不到。
LAB = sf.empty_surface("http://127.0.0.1:28935")
LAB["routes"] = [
    {"url": "/admin.php?m=ui&f=editTemplate&module=common&file=header",
     "method": "GET", "status": 200, "size": 900, "existence": "real",
     "source": "surface:action", "note": "m=ui&f=editTemplate"},
    {"url": "/admin.php?m=ui&f=downloadtheme", "method": "GET", "status": 200,
     "size": 21655, "existence": "real", "source": "surface:action",
     "note": "m=ui&f=downloadtheme"},
    {"url": "/admin.php?m=file&f=download&file=readme.txt", "method": "GET",
     "status": 200, "size": 300, "existence": "real", "source": "surface:action",
     "note": "m=file&f=download"},
]
LAB["forms"] = [{"action": "/admin.php?m=user&f=login", "method": "POST",
                 "params": ["account", "password", "referer"]}]


def _route(query: str, path: str = "/admin.php") -> dict:
    return {"path": path, "query": query, "url": f"{path}?{query}"}


def test_derived_params_from_action_text():
    """参数名来自**动作文本里的资源词根**，没有产品对照表。"""
    assert ph.derived_params(_route("m=ui&f=downloadtheme"))[0] == "theme"
    assert ph.derived_params(_route("m=file&f=download"))[0] == "file"
    assert ph.derived_params(_route("m=ui&f=editTemplate"))[0] == "template"
    # 列表类动作不推导出资源参数
    assert ph.derived_params(_route("m=content&c=list")) == []


def test_encoding_family_is_cost_order_not_product_preference():
    order = [k for k, _ in ph.ordered_variants("/flag")]
    assert order == ["plain", "urlencode", "safe64", "base64"]
    assert dict(ph.ordered_variants("/flag"))["safe64"] == ph.safe64("/flag")


def test_first_round_is_cheap_plain_probes_only():
    """首轮前几条是"每个入口主参数 + 明文 + 首个 payload"：先建立基线。"""
    tasks = ph.plan_tasks(LAB, "http://127.0.0.1:28935", session="auth",
                          tried=set(), max_tasks=3)
    urls = [t["arguments"]["url"] for t in tasks]
    assert len(urls) == 3
    # 三条入口各一发，参数是各自推导出的主参数
    assert any("theme=" in u for u in urls), urls
    assert any("file=" in u for u in urls), urls
    assert any("editTemplate" in u for u in urls), urls
    for u in urls:
        assert "%2F" not in u and ph.safe64("/flag") not in u, u


def test_encoding_family_follows_plain_even_without_diff():
    """明文没有响应差异**不能**推出"参数被忽略"——编码族必须照常试。

    本地 lab 的 theme 参数就是这样：明文拿不到任何差异，只有一个特定编码
    形态才取到文件。若把编码族挂在"已观察到差异"的闸门上，这类目标永远试不出。
    """
    tried = set()
    tasks = ph.plan_tasks(LAB, "http://127.0.0.1:28935", tried=tried, max_tasks=12)
    urls = [t["arguments"]["url"] for t in tasks]
    theme_urls = [u for u in urls if "f=downloadtheme&theme=" in u]
    assert len(theme_urls) == 4, theme_urls          # 明文 + 3 种编码
    assert any("%2F" in u for u in theme_urls), theme_urls      # urlencode
    assert any("L2ZsYWc=" in u for u in theme_urls), theme_urls  # base64
    assert any(u.endswith("theme=L2ZsYWc") for u in theme_urls), theme_urls  # safe64


def test_accepted_param_gets_extra_payloads():
    """观察到"这个参数会改变响应"后，才为它铺开更多 payload。"""
    tried = set()
    ph.plan_tasks(LAB, "http://127.0.0.1:28935", tried=tried, max_tasks=12)
    key = ph.pair_key({"path": "/admin.php", "query": "m=ui&f=downloadtheme"}, "theme")
    tasks = ph.plan_tasks(LAB, "http://127.0.0.1:28935", tried=tried,
                          max_tasks=24, accepted={key})
    urls = [t["arguments"]["url"] for t in tasks]
    theme_urls = [u for u in urls if "f=downloadtheme&theme=" in u]
    assert theme_urls, urls
    # 被接受的参数补的是"其它 payload"，而不再重复已经打过的 /flag 族
    assert any("passwd" in u for u in theme_urls), theme_urls


def test_unaccepted_param_keeps_plain_payloads_after_encoding_family():
    """没被接受的参数：编码族之后只补明文 payload，不再烧"payload × 编码"全矩阵。"""
    tasks = ph.plan_tasks(LAB, "http://127.0.0.1:28935", tried=set(),
                          max_tasks=24, accepted=set())
    urls = [t["arguments"]["url"] for t in tasks]
    assert urls
    # 穿越序列出现在明文里（不是编码形态）
    assert any("/etc/passwd" in u for u in urls), urls
    assert not any("C9ldGMvcGFzc3dk" in u for u in urls), urls


def test_existing_resource_param_value_is_replaced():
    """入口自带资源参数要**换值**，不能追加同键（服务端取第一个值）。"""
    tasks = ph.plan_tasks(LAB, "http://127.0.0.1:28935", tried=set(), max_tasks=18)
    urls = [t["arguments"]["url"] for t in tasks]
    for u in urls:
        assert u.count("file=") <= 1, u
    probes = [u for u in urls if "f=download" in u and "file=readme.txt" not in u]
    assert probes, "至少要有一条探 file 本身的请求"


def test_login_form_params_never_leak_into_other_routes():
    tasks = ph.plan_tasks(LAB, "http://127.0.0.1:28935", tried=set(), max_tasks=18)
    for t in tasks:
        u = t["arguments"]["url"]
        assert "account=" not in u, u
        assert "password=" not in u, u


def test_surface_facts_ingests_actions_as_routes():
    result = {
        "ok": True, "url": "http://t:27835/admin.php?m=admin&f=index",
        "status": 200, "len": 24310, "soft_404": False,
        "actions": [{"url": "/admin.php?m=ui&f=downloadtheme",
                     "label": "m=ui&f=downloadtheme", "params": ["m", "f"]}],
    }
    s = sf.from_tool_result(result, target="http://t:27835")
    urls = {r["url"] for r in s["routes"]}
    assert "/admin.php?m=ui&f=downloadtheme" in urls
    assert ph.action_routes(s), "actions 应能被参数矩阵直接消费"


# ── 非蝉知语法的入口：不靠键表，靠"像不像取资源"────────────────────────
# YzmCMS 的三元组 ?m=&c=&a=、通用 ?op=、Spring 风格把动作放路径里。
YZCMS = sf.empty_surface("http://127.0.0.1:28940")
YZCMS["routes"] = [
    {"url": "/admin.php?m=content&c=badge&a=downloadfile&id=7", "method": "GET",
     "status": 200, "size": 900, "existence": "real", "source": "surface:action",
     "note": "m=content&c=badge&a=downloadfile"},
    {"url": "/admin.php?m=content&c=badge&a=list", "method": "GET", "status": 200,
     "size": 21000, "existence": "real", "source": "surface:action", "note": ""},
    {"url": "/tool.php?op=export&name=report", "method": "GET", "status": 200,
     "size": 1200, "existence": "real", "source": "surface:action", "note": ""},
    {"url": "/admin/file/download?file=readme.txt", "method": "GET", "status": 200,
     "size": 300, "existence": "real", "source": "surface:html", "note": ""},
    {"url": "/admin/user/list", "method": "GET", "status": 200, "size": 21000,
     "existence": "real", "source": "surface:html", "note": ""},
]


def test_action_routes_recognizes_non_chanzhi_entries():
    routes = {r["url"]: r for r in ph.action_routes(YZCMS)}
    key = "/admin.php?m=content&c=badge&a=downloadfile&id=7"
    assert key in routes, list(routes)
    # 标签保持原始 query，不归一成任何产品的骨架
    assert routes[key]["label"] == "m=content&c=badge&a=downloadfile&id=7"
    # 列表类动作与纯导航页不进矩阵
    assert not any("a=list" in u for u in routes)
    assert "/admin/user/list" not in routes


def test_action_routes_accept_value_words_and_path_actions():
    routes = {r["url"]: r for r in ph.action_routes(YZCMS)}
    assert "/tool.php?op=export&name=report" in routes
    assert "/admin/file/download?file=readme.txt" in routes


def test_triplet_route_hunts_resource_param_without_rewriting_selectors():
    tasks = ph.plan_tasks(YZCMS, "http://127.0.0.1:28940", tried=set(), max_tasks=12)
    urls = [t["arguments"]["url"] for t in tasks]
    hit = [u for u in urls if "c=badge" in u and "a=downloadfile" in u]
    assert hit, urls
    assert any("file=" in u for u in hit), hit
    # 动作选择器（m/c/a/id）永不被当成资源参数改写
    for u in urls:
        assert "c=/flag" not in u and "m=/flag" not in u and "a=../../" not in u, u


def test_path_action_route_gets_param_appended():
    tasks = ph.plan_tasks(YZCMS, "http://127.0.0.1:28940", tried=set(), max_tasks=18)
    path_urls = [u for u in (t["arguments"]["url"] for t in tasks)
                 if "/admin/file/download?" in u]
    assert path_urls, "路径动作路由也要进矩阵"
    assert any("readme.txt" not in u for u in path_urls), path_urls
