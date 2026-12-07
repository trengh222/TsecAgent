"""知识库关键词降级：embedding 不可用时仍能检索/写入（2026-11-27 onnx 缺失事件回归）。"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deepagent.knowledge import router as router_mod  # noqa: E402
from deepagent.knowledge.router import KnowledgeRouter, _keyword_tokens  # noqa: E402


class _FakeCollection:
    """最小 Chroma collection 替身：count/get/query/add 由测试按需覆写。"""

    def __init__(self, docs=None, metas=None, fail_query=False, fail_add=False, fail_get=False):
        self.docs = docs or {}
        self.metas = metas or {}
        self.fail_query = fail_query
        self.fail_add = fail_add
        self.fail_get = fail_get
        self.added = []

    def count(self):
        return len(self.docs)

    def query(self, **kwargs):
        if self.fail_query:
            raise RuntimeError("onnxruntime python package is not installed")
        return {"ids": [list(self.docs)], "documents": [list(self.docs.values())],
                "metadatas": [[self.metas.get(k, {}) for k in self.docs]], "distances": [[0.1] * len(self.docs)]}

    def get(self, where_document=None, limit=None, **kwargs):
        if self.fail_get:
            raise RuntimeError("index broken")
        pat = str((where_document or {}).get("$contains", "")).lower()
        ids, docs, metas = [], [], []
        for doc_id, doc in self.docs.items():
            if pat and pat not in doc.lower():
                continue
            ids.append(doc_id)
            docs.append(doc)
            metas.append(self.metas.get(doc_id, {}))
        return {"ids": ids, "documents": docs, "metadatas": metas}

    def add(self, ids=None, documents=None, metadatas=None, **kwargs):
        if self.fail_add:
            raise RuntimeError("onnxruntime python package is not installed")
        self.added.append((ids, documents, metadatas))


def _bare_router(tmp_path, collection=None, keyword_only=True):
    r = object.__new__(KnowledgeRouter)
    r.last_status = {"degraded": [], "empty": []}
    r.last_query_rewrite = ""
    r.chroma_collections = {"experience": collection} if collection is not None else {}
    r._keyword_only = keyword_only
    r._fallback_file = str(tmp_path / "_kw.jsonl")
    r._fallback_rows = []
    return r


def test_keyword_tokens_split_english_and_cjk():
    toks = _keyword_tokens("SQL注入 报错 blind sql injection")
    for t in ("sql", "blind", "injection"):
        assert t in toks
    assert "注入" in toks or "报错" in toks
    assert len(toks) <= 8


def test_keyword_only_router_saves_to_jsonl_and_reads_back(tmp_path, monkeypatch):
    monkeypatch.setattr(router_mod, "_onnx_embedding_available", lambda: False)
    monkeypatch.setattr(router_mod.chromadb, "PersistentClient",
                        lambda **kw: _FakeClient())
    r = KnowledgeRouter(chroma_path=str(tmp_path), embedding_model="default")
    assert r._keyword_only is True

    doc_id = r.save("布尔盲注：用 and 1=1 / and 1=2 对比返回长度",
                    title="盲注判定", category="experience", tags=["sql injection"])
    assert doc_id
    lines = (tmp_path / "_keyword_fallback.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["title"] == "盲注判定"

    hits = r.search("sql injection 盲注", category="experience")
    assert hits and hits[0]["id"] == doc_id
    assert hits[0]["metadata"]["similarity"] >= router_mod._KB_MIN_SIMILARITY


def test_search_degrades_to_keyword_when_embedding_query_fails(tmp_path):
    coll = _FakeCollection(
        docs={"d1": "SQL Injection 检测：order by 探测列数，再 union 回显",
              "d2": "unrelated file upload notes"},
        metas={"d1": {"title": "SQL Injection"}, "d2": {"title": "Upload"}},
        fail_query=True,
    )
    r = _bare_router(tmp_path, coll, keyword_only=False)
    hits = r.search("sql injection", category="experience")
    assert [h["id"] for h in hits][:1] == ["d1"]
    assert "experience" in r.last_status["degraded"]


def test_save_degrades_to_jsonl_when_add_fails(tmp_path):
    coll = _FakeCollection(docs={}, fail_add=True)
    r = _bare_router(tmp_path, coll, keyword_only=False)
    doc_id = r.save("测试经验", title="降级写入", category="experience")
    assert doc_id
    lines = (tmp_path / "_kw.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0])["content"] == "测试经验"
    assert r._fallback_rows[0]["id"] == doc_id


def test_keyword_search_ranks_phrase_match_first(tmp_path):
    coll = _FakeCollection(
        docs={"a": "graphql injection summary", "b": "sql injection boolean blind payloads"},
        metas={"a": {"title": "GraphQL Injection"}, "b": {"title": "SQL Injection"}},
    )
    r = _bare_router(tmp_path, coll)
    hits = r.search("sql injection", category="experience")
    assert hits[0]["id"] == "b"


def test_keyword_search_returns_empty_when_nothing_matches(tmp_path):
    coll = _FakeCollection(docs={"a": "totally unrelated content"},
                           metas={"a": {"title": "x"}})
    r = _bare_router(tmp_path, coll)
    assert r.search("zzz qqq", category="experience") == []
    assert r.last_status["empty"] == ["experience"]


class _FakeClient:
    def get_or_create_collection(self, **kwargs):
        return _FakeCollection()

    def create_collection(self, **kwargs):
        return _FakeCollection()
