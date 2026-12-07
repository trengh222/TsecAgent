# -*- coding: utf-8 -*-
"""知识层 P0：块级手册加载 + 检索降级可见。"""
from __future__ import annotations

import asyncio

import pytest

from deepagent import graph as g
from deepagent.knowledge import router as r
from deepagent.mcp.executors.KnowledgeExecutor import KnowledgeExecutor


def _loader():
    return object.__new__(g.DeepAgentGraph)


# ── 块级加载器 ──────────────────────────────────────────────

def test_blocks_parsed_from_fence():
    obj = _loader()
    ids = [bid for bid, _ in obj._skill_blocks("web-sqli.md")]
    assert "sqli-error" in ids and "sqli-time" in ids
    assert len(ids) >= 4


def test_fetch_includes_block_ids_and_oracle():
    obj = _loader()
    text = obj._fetch_skill_payloads("A03-SQL注入", "search q 布尔盲注", 0)
    assert "[sqli-error]" in text
    assert "> oracle" in text
    # 首轮给多块，后面每篇 1 块
    assert len(obj._fetch_skill_payloads("A03-SQL注入", "", 0)) >= len(
        obj._fetch_skill_payloads("A03-SQL注入", "", 3)
    )


def test_block_clip_keeps_complete_lines():
    obj = _loader()
    body = "\n".join(f"line{i}" for i in range(200))
    clipped = obj._clip_text(body, 50)
    assert clipped.endswith("…")
    assert "line0" in clipped


def test_non_fenced_file_falls_back_to_sections():
    obj = _loader()
    blocks = obj._skill_blocks("web-logic-auth.md")
    assert blocks, "老文件应能按标题切节"
    assert all(bid.startswith(("sec", "head")) for bid, _ in blocks)


def test_a07_maps_to_auth_surface_blocks():
    obj = _loader()
    text = obj._fetch_skill_payloads("A07-身份认证失败", "后台登录", 0)
    assert "auth-captcha-refresh" in text or "auth-cred-confirm" in text


# ── 检索降级可见 ────────────────────────────────────────────

class _BoomCollection:
    def count(self):
        return 10

    def query(self, **kw):
        raise RuntimeError("Error loading hnsw index")


class _EmptyCollection:
    def count(self):
        return 0

    def query(self, **kw):
        raise AssertionError("空集合不应发起查询")


class _LowSimCollection:
    def count(self):
        return 3

    def query(self, **kw):
        return {
            "ids": [["a"]], "documents": [["x"]], "metadatas": [[{}]],
            "distances": [[1.4]],
        }


def _router_with(coll, name="payloads"):
    obj = object.__new__(r.KnowledgeRouter)
    obj.chroma_collections = {name: coll}
    obj.last_status = {"degraded": [], "empty": []}
    return obj


def test_corrupt_index_is_marked_degraded():
    obj = _router_with(_BoomCollection())
    assert obj._search_chroma("q", "payloads", 3) == []
    assert "payloads" in obj.last_status["degraded"]


def test_empty_collection_is_marked_empty():
    obj = _router_with(_EmptyCollection())
    assert obj._search_chroma("q", "payloads", 3) == []
    assert "payloads" in obj.last_status["empty"]


def test_low_similarity_is_filtered_and_visible():
    obj = _router_with(_LowSimCollection())
    assert obj._search_chroma("q", "payloads", 3) == []
    assert "payloads" in obj.last_status["empty"]


def test_knowledge_executor_surfaces_degraded(monkeypatch):
    obj = object.__new__(KnowledgeExecutor)

    class _R:
        last_status = {"degraded": ["payloads"], "empty": []}

        def search(self, *a, **kw):
            return []

    monkeypatch.setattr(obj, "_get_router", lambda: _R())
    async def _run_sync(fn, *a, **kw):
        return fn(*a, **kw)
    monkeypatch.setattr(obj, "_run_sync", _run_sync)

    out = asyncio.run(obj.search("sql injection"))
    assert out["success"] is True
    assert out["count"] == 0
    assert out["degraded"] == ["payloads"]
