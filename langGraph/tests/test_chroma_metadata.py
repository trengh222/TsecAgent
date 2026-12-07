"""ChromaDB 集合元数据测试。

背景：ChromaDB 1.5 的 hnsw 默认 ``sync_threshold=1000``，集合写到 1000 条以上会触发
一次 spann/backfill 落盘；当前 hnswlib 组合下这段落盘在**新进程**里重新打开会报
``Error loading hnsw index``，count/query 全失败，服务端表现为「知识库降级」。

因此建集合时必须显式带上高阈值 metadata。这两个用例锁住「两边都传了」。
"""

import contextlib
import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chromadb  # noqa: E402

from deepagent.knowledge.router import (  # noqa: E402
    KnowledgeRouter,
    _CHROMA_COLLECTION_METADATA,
)
from deepagent.knowledge.import_to_chromadb import ChromaImporter  # noqa: E402


class _FakeCollection:
    def __init__(self, name, metadata):
        self.name = name
        self.metadata = metadata


class _FakeClient:
    def __init__(self):
        self.created = {}

    def get_or_create_collection(self, name, embedding_function=None, metadata=None):
        self.created[name] = dict(metadata or {})
        return _FakeCollection(name, dict(metadata or {}))

    def list_collections(self):
        return []


@pytest.fixture
def fake_chroma(monkeypatch):
    client = _FakeClient()
    monkeypatch.setattr(chromadb, "PersistentClient", lambda *a, **kw: client)
    return client


def test_router_creates_collections_with_safe_sync_threshold(fake_chroma):
    KnowledgeRouter(chroma_path="unused", embedding_model="default", viking_backend=None)

    assert fake_chroma.created, "router 应当创建集合"
    for name, meta in fake_chroma.created.items():
        assert meta.get("hnsw:sync_threshold") == _CHROMA_COLLECTION_METADATA["hnsw:sync_threshold"], (
            f"集合 {name} 未带安全 hnsw:sync_threshold"
        )


def test_importer_creates_collections_with_safe_sync_threshold(fake_chroma, monkeypatch):
    importer = ChromaImporter(chroma_path="unused")
    monkeypatch.setattr(importer, "_build_embedding_fn", staticmethod(lambda: None))

    # initialize() 会往 stdout 打进度；在 Windows 的 pytest fd-capture 下那会让
    # teardown 读取已关闭的 tempfile（ValueError: I/O operation on closed file）。
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        ok = importer.initialize()
    assert ok is True

    # initialize 创建 6 个静态集合
    for name in ("payloads", "howtohunt", "wstg", "hacktricks", "nuclei", "general"):
        assert name in fake_chroma.created, f"导入器未创建集合 {name}"
        assert fake_chroma.created[name].get("hnsw:sync_threshold") == _CHROMA_COLLECTION_METADATA["hnsw:sync_threshold"]


def test_metadata_threshold_is_far_above_collection_scale():
    # 防回归：阈值必须远大于任何单集合规模（wstg 1273 / payloads 1094）
    assert _CHROMA_COLLECTION_METADATA["hnsw:sync_threshold"] >= 100_000
