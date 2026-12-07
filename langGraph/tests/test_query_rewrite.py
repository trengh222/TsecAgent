"""中文检索改写（query rewrite）的回归测试。

背景：默认 embedding 是英文模型，中文 query 的相似度长期 <0.05，
knowledge_search 在实网 run 中表现为"恒空"。修复方式是把中文安全术语
确定性地改写成英文关键词，再与原始 query 一起检索、按相似度合并。

覆盖：
1. rewrite_query 的术语映射与无中文短路；
2. expand_queries 的"改写优先、原 query 兜底"；
3. KnowledgeRouter.search 的双路检索合并与去重；
4. KnowledgeExecutor.search 会把 rewritten_query 透出给 Agent。
"""

from __future__ import annotations

import asyncio

from deepagent.knowledge.router import KnowledgeRouter, expand_queries, rewrite_query


def test_rewrite_query_maps_chinese_terms():
    out = rewrite_query("SQL注入 时间盲注 与 验证码绕过")
    assert "sql injection" in out
    assert "authentication bypass captcha login" in out
    # 中文字符必须被清掉，避免又送回英文 embedding
    assert not any("\u4e00" <= ch <= "\u9fff" for ch in out)


def test_rewrite_query_keeps_english_only():
    q = "ssrf cloud metadata 169.254.169.254"
    assert rewrite_query(q) == q


def test_rewrite_query_falls_back_when_nothing_matches():
    q = "随便写点什么"
    assert rewrite_query(q) == q  # 无可映射项时原样返回，不做无意义改写


def test_expand_queries_prefers_rewritten_then_original():
    qs = expand_queries("越权访问 /api/users?id=1")
    assert len(qs) >= 2
    assert "broken access control" in qs[0]
    assert qs[-1] == "越权访问 /api/users?id=1"
    assert expand_queries("simple english query") == ["simple english query"]


def test_expand_queries_splits_multiple_terms():
    """多个中文术语必须拆成多条短 query：拼成一句 8 词以上会稀释 embedding。"""
    qs = expand_queries("验证码绕过 登录框 弱口令")
    assert "authentication bypass captcha login" in qs
    assert "weak password default credentials brute force" in qs
    # 每条短 query 的单词数受控（短语本身不超过 6 个词）
    for q in qs[:2]:
        assert len(q.split()) <= 6


def test_router_search_merges_and_dedupes(monkeypatch):
    router = object.__new__(KnowledgeRouter)
    router.last_status = {"degraded": [], "empty": []}
    router.last_query_rewrite = ""

    calls = []

    def fake_dispatch(query, normalized, limit, threshold):
        calls.append(query)
        if "sql injection" in query:
            return [
                {"id": "a", "title": "A", "category": "payloads",
                 "metadata": {"similarity": 0.31}},
                {"id": "b", "title": "B", "category": "payloads",
                 "metadata": {"similarity": 0.22}},
            ]
        return [
            {"id": "b", "title": "B", "category": "payloads",
             "metadata": {"similarity": 0.18}},
            {"id": "c", "title": "C", "category": "payloads",
             "metadata": {"similarity": 0.09}},
        ]

    monkeypatch.setattr(router, "_dispatch_search", fake_dispatch)

    out = router.search("SQL注入 报错", limit=5, min_similarity=0.15)

    assert calls and "sql injection" in calls[0] and calls[1] == "SQL注入 报错"
    assert [x["id"] for x in out] == ["a", "b", "c"]  # 去重 + 按相似度降序
    assert out[1]["metadata"]["similarity"] == 0.22  # 同一 id 取更高相似度
    assert router.last_query_rewrite and "sql injection" in router.last_query_rewrite


def test_router_search_english_only_single_pass(monkeypatch):
    router = object.__new__(KnowledgeRouter)
    router.last_status = {"degraded": [], "empty": []}
    router.last_query_rewrite = ""

    calls = []

    def fake_dispatch(query, normalized, limit, threshold):
        calls.append(query)
        return []

    monkeypatch.setattr(router, "_dispatch_search", fake_dispatch)
    assert router.search("ssrf metadata") == []
    assert calls == ["ssrf metadata"]
    assert router.last_query_rewrite == ""


def test_knowledge_executor_exposes_rewritten_query(monkeypatch):
    from deepagent.mcp.executors.KnowledgeExecutor import KnowledgeExecutor

    class _FakeRouter:
        last_status = {"degraded": [], "empty": []}
        last_query_rewrite = "sql injection"

        def search(self, *args, **kwargs):
            return [{"id": "a", "title": "A", "metadata": {"similarity": 0.3}}]

    ex = object.__new__(KnowledgeExecutor)
    monkeypatch.setattr(ex, "_get_router", lambda: _FakeRouter())
    monkeypatch.setattr(ex, "_run_sync", lambda fn, *a, **k: asyncio.sleep(0, result=fn(*a, **k)))

    out = asyncio.run(ex.search("SQL注入"))
    assert out["count"] == 1
    assert out["rewritten_query"] == "sql injection"
