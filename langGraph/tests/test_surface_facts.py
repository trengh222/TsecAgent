# -*- coding: utf-8 -*-
"""surface_facts：预扫种子 / http_surface 结果 → 攻击面事实（只归一，不判断场景）。"""
from deepagent import surface_facts as sf


INVENTORY = "\n".join([
    "基线: 200 len=20786",
    "Server: nginx/1.14.2",
    "X-Powered-By: PHP/5.6.40",
    "标题: 蝉知企业门户",
    "generator: chanzhi7.7",
    "同源入口: /index.php，/admin.php",
    "可达入口: /index.php?m=user&f=login 200/9850 用户登录 | /data/ 200/0 目录",
    "表单: GET /index.php/search/",
    "表单参数: words, category",
    "软404探测: probe=200/20786 随机路径与首页同形",
    "语法族: query(?m=&f=)",
    "模块: user, search, article",
])


def test_inventory_seed_parses_facts():
    s = sf.from_scan_seeds([{"kind": "inventory", "desc": INVENTORY}], target="http://t:22293")
    assert s["server"] == "nginx/1.14.2"
    assert s["powered_by"] == "PHP/5.6.40"
    assert s["generator"] == "chanzhi7.7"
    assert s["title"] == "蝉知企业门户"
    assert s["soft404"]["known"] is True
    assert s["soft404"]["baseline"] == 20786
    assert s["grammar"] == "query(?m=&f=)"
    assert "user" in s["modules"]
    real = {r["url"] for r in s["routes"] if r["existence"] == "real"}
    assert "/index.php?m=user&f=login" in real
    # 任意路径回退首页，/data/ 也是 real（状态 200 且长度 0，和软404基线不同）
    assert s["forms"][0]["action"] == "/index.php/search/"
    assert s["forms"][0]["params"] == ["words", "category"]


def test_directory_seed_soft404_counted_but_collapsed_in_render():
    """2026-11-29：软404 噪声仍然登记（chain 要能判"同长兜底页不能证明 have"），
    但计入 filtered 且渲染时折叠——否则 253 条噪声会淹没 4 条真实路由。"""
    seeds = [
        {"kind": "directory", "desc": "/robots.txt [200]", "evidence": "len=0"},
        {"kind": "directory", "desc": "/admin/ [200]",
         "evidence": "len=20785；疑似软404兜底页，需人工核实"},
    ]
    s = sf.from_scan_seeds(seeds)
    by_url = {r["url"]: r for r in s["routes"]}
    # 没有软404基线时，200 也不能当"存在"
    assert by_url["/robots.txt"]["existence"] == "unknown"
    assert "未验证" in by_url["/robots.txt"]["note"]
    assert by_url["/admin/"]["existence"] == "soft"
    assert sf.stats(s)["soft"] == 1
    assert sf.stats(s)["soft_filtered"] == 1
    view = sf.render_prompt(s)
    assert "/admin/" not in view.split("完整结构在 planner.surface 状态里")[0]
    assert "1 条同长软404噪声已折叠" in view


def test_endpoint_and_js_seeds_are_unknown_routes():
    s = sf.from_scan_seeds([
        {"kind": "endpoint", "desc": "端点: /index.php/rss.xml（index.html）"},
        {"kind": "js-info", "desc": "JS 线索[comment]: 跳转 /index.php/user-login.html"},
        {"kind": "tech", "desc": "WAF Detection [info]"},
    ])
    urls = {r["url"]: r for r in s["routes"]}
    assert urls["/index.php/rss.xml"]["existence"] == "unknown"
    assert urls["/index.php/user-login.html"]["existence"] == "unknown"
    assert "WAF Detection" in s["tech"]


def test_tool_result_verified_entries_upgrade_to_real():
    s = sf.from_scan_seeds([
        {"kind": "directory", "desc": "/index.php?m=user&f=login [200]",
         "evidence": "len=20786；疑似软404兜底页，需人工核实"},
    ])
    # 软404 噪声仍登记但计入 filtered
    assert sf.stats(s)["soft"] == 1
    assert sf.stats(s)["soft_filtered"] == 1

    s2 = sf.from_tool_result({
        "ok": True, "url": "http://t/",
        "status": 200, "len": 20786,
        "server": "nginx/1.14.2", "generator": "chanzhi7.7",
        "soft_404": True, "soft_404_note": "probe 同构",
        "entries": ["/"],
        "verified_entries": [{"url": "/index.php?m=user&f=login", "status": 200,
                              "len": 9850, "title": "登录"}],
        "forms": [{"action": "/index.php?m=user&f=login", "method": "POST",
                   "params": ["account", "password"]}],
        "modules": ["user"],
    })
    merged = sf.merge(s, s2)
    by_url = {r["url"]: r for r in merged["routes"]}
    assert by_url["/index.php?m=user&f=login"]["existence"] == "real"
    assert by_url["/index.php?m=user&f=login"]["status"] == 200
    assert sf.stats(merged)["real"] >= 1
    assert merged["forms"][0]["params"] == ["account", "password"]


ADMIN_HTML = """
<html><body>
<a href="/admin.php?m=ui&f=downloadtheme">主题下载</a>
<a href="/admin.php?m=user&amp;f=edit">用户编辑</a>
<a href="index.php">首页</a>
</body></html>
"""


def test_actions_from_html_extracts_action_routes():
    """回归：_mk_route 的 method 是 keyword-only，位置传参会整段抛 TypeError。

    2026-11-27 真实目标上该错误出现 48 次，导致认证后页面的 ?m=&f= 动作路
    从未进入 surface，Planner 只能盲打 /admin.php。
    """
    s = sf.actions_from_html(ADMIN_HTML, "http://t:22293/admin.php?m=ui&f=index")
    urls = {r["url"]: r for r in s["routes"]}
    assert urls["/admin.php?m=ui&f=downloadtheme"]["method"] == "GET"
    assert urls["/admin.php?m=ui&f=downloadtheme"]["existence"] == "real"
    assert "m=ui&f=downloadtheme" in urls["/admin.php?m=ui&f=downloadtheme"]["note"]
    # &amp; 归一后与普通 & 同一条，不重复
    assert "/admin.php?m=user&f=edit" in urls
    assert s["stats"]["routes"] == len(s["routes"])


def test_actions_from_html_recognizes_non_chanzhi_syntax():
    """2026-11-29 第三次修正：抽取只记事实，是否值得做参数矩阵由 param_hunt 判定。"""
    html = """
    <html><body>
    <a href="/admin.php?m=content&c=badge&a=downloadfile&id=7">下载</a>
    <a href="/admin.php?m=content&c=badge&a=list">列表</a>
    <a href="/tool.php?op=export&name=report">导出</a>
    <a href="/admin/file/download?file=readme.txt">文件下载</a>
    <a href="/admin/user/list">用户</a>
    </body></html>
    """
    s = sf.actions_from_html(html, "http://t:28940/admin.php")
    urls = {r["url"] for r in s["routes"]}
    # 事实层：页面上带 query 的同源入口都记（不按产品语法挑）
    assert "/admin.php?m=content&c=badge&a=downloadfile&id=7" in urls
    assert "/tool.php?op=export&name=report" in urls
    assert "/admin/file/download?file=readme.txt" in urls
    assert "/admin.php?m=content&c=badge&a=list" in urls
    # 策略层：只有"像取资源"的入口进参数矩阵，列表页不烧预算
    from deepagent import param_hunt as ph
    hunted = {r["url"] for r in ph.action_routes(s)}
    assert "/admin.php?m=content&c=badge&a=downloadfile&id=7" in hunted
    assert "/tool.php?op=export&name=report" in hunted
    assert "/admin/file/download?file=readme.txt" in hunted
    assert not any("a=list" in u for u in hunted)
    assert "/admin/user/list" not in hunted


def test_render_prompt_states_soft404_and_routes():
    s = sf.from_scan_seeds([{"kind": "inventory", "desc": INVENTORY}])
    text = sf.render_prompt(s)
    assert "攻击面事实" in text
    assert "软404: 是" in text
    assert "existence=real" in text
    assert "/index.php?m=user&f=login" in text
    # 空事实不渲染，避免占提示词
    assert sf.render_prompt(sf.empty_surface()) == ""
