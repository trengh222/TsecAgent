# -*- coding: utf-8 -*-
"""威胁模型补全（Layer 2b）的单元测试：种子/合并/覆盖/绑定/报告。"""
from deepagent import threat_model as tm


def _surface():
    return {
        "routes": [
            {"url": "http://t:8080/", "method": "GET"},
            {"url": "http://t:8080/index.php?m=admin&f=index", "method": "GET"},
            {"url": "http://t:8080/static/app.js", "method": "GET"},
        ],
        "forms": [
            {"action": "http://t:8080/index.php?m=user&f=login", "method": "POST",
             "fields": ["account", "password"]},
        ],
    }


def test_seed_entry_points_dedup_and_filter():
    eps = tm.seed_entry_points(_surface())
    urls = [e["url"] for e in eps]
    paths = [e["path"] for e in eps]
    assert "http://t:8080/static/app.js" not in urls, "静态资源不应算入口"
    assert "/index.php" in paths
    assert len({(e["url"], e["method"]) for e in eps}) == len(eps)
    assert eps[0]["id"].startswith("EP")


def test_seed_marks_admin_entries_auth_required():
    eps = tm.seed_entry_points(_surface())
    admin = [e for e in eps if "admin" in e["url"]]
    assert admin and admin[0]["auth_required"] is True
    assert admin[0]["source"].startswith("surface")


def test_merge_keeps_seeded_entries_even_if_llm_omits():
    seeded = tm.seed_entry_points(_surface())
    llm = {"assets": ["后台"], "entry_points": [
        {"id": "EPX", "url": "http://t:8080/index.php?m=user&f=login",
         "method": "POST", "auth_required": False},
    ]}
    merged = tm.merge(llm, seeded)
    urls = [e["url"] for e in merged["entry_points"]]
    assert len(urls) >= len(seeded)
    assert merged["assets"] == ["后台"]
    login = [e for e in merged["entry_points"] if "f=login" in e["url"]]
    assert login and login[0]["id"] == "EPX", "LLM 已有条目应复用其 id"


def test_coverage_counts_only_http_like_tools():
    model = tm.merge(None, tm.seed_entry_points(_surface()))
    history = [
        {"task": {"tool": "http_request", "arguments": {"url": "http://t:8080/index.php?m=admin&f=index"}}},
        {"task": {"tool": "execute_python", "arguments": {"url": "http://t:8080/"}}},
    ]
    cov = tm.coverage(model, history)
    assert cov["total"] == len(model["entry_points"])
    # 同一个 /index.php 路径覆盖了多个入口（按路径计覆盖）
    assert cov["covered"] >= 1
    assert cov["uncovered"]
    assert cov["rate"] < 1.0


def test_coverage_full():
    model = tm.merge(None, tm.seed_entry_points(_surface()))
    history = [{"task": {"tool": "http_", "arguments": {"url": e["url"]}}}
               for e in model["entry_points"]]
    cov = tm.coverage(model, history)
    assert cov["uncovered"] == []
    assert cov["rate"] == 1.0


def test_bind_cases_sets_entry_id():
    model = tm.merge(None, tm.seed_entry_points(_surface()))
    plan = {"directions": [{"cases": [
        {"id": "A01-1", "target": "http://t:8080/index.php?m=user&f=login"},
        {"id": "A01-2", "target": "/"},
    ]}]}
    n = tm.bind_cases(model, plan)
    assert n == 2
    ids = [c.get("entry_id") for c in plan["directions"][0]["cases"]]
    assert all(ids)


def test_render_report_section_mentions_uncovered():
    model = tm.merge({"assets": ["后台"]}, tm.seed_entry_points(_surface()))
    text = tm.render_report_section(model, [])
    assert "测试范围（威胁模型）" in text
    assert "未覆盖入口" in text


def test_empty_model_is_safe():
    assert tm.coverage(None, []) == {"total": 0, "covered": 0, "uncovered": [], "rate": 0.0}
    assert tm.render_report_section(None, []) == ""
    assert tm.bind_cases(None, {"directions": []}) == 0


def test_seed_entry_points_supports_relative_routes():
    """surface 归一后 routes 是相对路径，种子必须用 target 补成绝对 URL。

    P1 验证时踩过：只认绝对 URL 会让种子静默变成空列表，
    结果 threat_model 永远建不起来（日志只有 missing_or_invalid）。
    """
    surface = {
        "target": "http://127.0.0.1:28935",
        "routes": [
            {"url": "/admin.php", "method": "GET"},
            {"url": "/index.php?m=user&f=login", "method": "GET"},
            {"url": "/static/app.css", "method": "GET"},
        ],
        "forms": [{"action": "/admin.php?m=user&f=login", "method": "POST"}],
    }
    seeded = tm.seed_entry_points(surface)
    urls = [e["url"] for e in seeded]
    assert "http://127.0.0.1:28935/admin.php" in urls
    assert all(u.startswith("http://") for u in urls)
    assert not any("static" in u for u in urls)
    admin = [e for e in seeded if e["url"].endswith("/admin.php")][0]
    assert admin["auth_required"] is True
