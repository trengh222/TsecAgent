# -*- coding: utf-8 -*-
"""登录面知识库（Layer 4）测试：产品匹配/后台优先/去重/与启发式合并。"""
from deepagent import cred_spray, login_surfaces as ls


def _surface():
    return {"routes": [{"url": "http://t:8080/", "method": "GET"}],
            "forms": [{"action": "http://t:8080/index.php?m=user&f=login",
                       "method": "POST", "fields": ["account", "password"]}]}


def test_match_product_by_alias():
    assert ls.match_product("蝉知 7.7") == "chanzhi"
    assert ls.match_product("WordPress") == "wordpress"
    assert ls.match_product("unknown-cms") is None


def test_entries_for_returns_front_and_back():
    ents = ls.entries_for("chanzhi")
    roles = {e["role"] for e in ents}
    assert roles == {"front", "back"}
    back = [e for e in ents if e["role"] == "back"][0]
    assert "admin.php" in back["path"] and back["fields"] == ["account", "password"]


def test_known_targets_back_first_and_absolute():
    targets = ls.known_targets(_surface(), "chanzhi")
    assert targets[0]["role"] == "back"
    assert targets[0]["url"].startswith("http://t:8080/admin.php")


def test_merge_dedupes_by_path():
    known = ls.known_targets(_surface(), "chanzhi")
    existing = [{"url": "http://t:8080/index.php?m=user&f=login"}]
    merged = ls.merge_targets(existing, known, limit=4)
    paths = [t["url"] for t in merged]
    assert len(paths) == len(set(paths))
    assert any("admin.php" in p for p in paths)


def test_find_login_targets_prefers_known_back_entry():
    targets = cred_spray.find_login_targets(_surface(), limit=3, product="chanzhi")
    urls = [t["url"] for t in targets]
    assert urls and "admin.php" in urls[0], "已知产品的后台登录口应排第一"
    assert targets[0].get("source", "").startswith("login-surface")


def test_find_login_targets_without_product_still_heuristic():
    targets = cred_spray.find_login_targets(_surface(), limit=3)
    assert targets, "无产品信息时仍要给出启发式候选"


def test_known_targets_absolute_even_when_routes_relative():
    """归一化 surface 的 routes 是相对路径：known_targets 必须用 target 拼绝对 URL。

    踩坑：origin 为空时退回相对路径，cred_spray 请求拼成 `:///admin.php?...`，
    900 组口令全部 status=0，报告却写"未命中"。
    """
    surface = {"target": "http://127.0.0.1:28935/",
               "routes": [{"url": "/index.php?m=user&f=login", "method": "GET"}]}
    got = ls.known_targets(surface, "chanzhi")
    assert got, "known_targets 不应返回空"
    assert all(t["url"].startswith("http://127.0.0.1:28935/") for t in got)
    assert got[0]["role"] == "back"  # 后台优先


def test_known_targets_skip_when_no_origin():
    assert ls.known_targets({"routes": [{"url": "/index.php"}]}, "chanzhi") == []
