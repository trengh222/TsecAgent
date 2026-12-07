"""知识库路径与导入唯一性的回归测试（L6）。

历史缺陷：
1. 三个入口各算各的 ChromaDB 目录（deepagent/data/chroma、deepagent/.chromadb、
   $CHROMA_PATH or ./data/chroma），且相对路径按 CWD 解析 → 导入到 A、查询打到 B；
2. 同一文件的所有块共用 `<文件名>.chunk.md` 作为 URI，后写的块覆盖前一块。
"""

from pathlib import Path

import pytest

from deepagent.knowledge import paths as kb_paths


def test_default_path_is_absolute_and_under_langgraph(monkeypatch):
    monkeypatch.delenv("CHROMA_PATH", raising=False)
    got = Path(kb_paths.default_chroma_path())
    assert got.is_absolute()
    assert got == kb_paths.LANGGRAPH_ROOT / "data" / "chroma"


def test_relative_env_is_anchored_to_langgraph_root(monkeypatch, tmp_path):
    """从不同 CWD 启动必须解析到同一个库。"""
    monkeypatch.setenv("CHROMA_PATH", "./data/chroma")
    monkeypatch.chdir(tmp_path)
    got = Path(kb_paths.default_chroma_path())
    assert got == kb_paths.LANGGRAPH_ROOT / "data" / "chroma"


def test_absolute_env_is_honoured(monkeypatch, tmp_path):
    target = tmp_path / "chroma-custom"
    monkeypatch.setenv("CHROMA_PATH", str(target))
    assert Path(kb_paths.default_chroma_path()) == target


class _FakeViking:
    """只实现 import_with_chunking 需要的接口。"""

    is_available = True
    CATEGORY_URI_MAP = {"wstg": "viking://resources/wstg/"}

    def __init__(self, data_path: Path):
        self.data_path = str(data_path)


def _chunks(_fp):
    return [("标题一", "内容一"), ("标题二", "内容二")]


def test_chunks_of_same_file_do_not_overwrite(tmp_path):
    from deepagent.knowledge.import_knowledge import import_with_chunking

    src = tmp_path / "src"
    src.mkdir()
    (src / "guide.md").write_text("# a\n\ntext", encoding="utf-8")
    viking = _FakeViking(tmp_path / "vk")

    total = import_with_chunking(viking, src, "wstg", chunk_fn=_chunks)

    out_dir = tmp_path / "vk" / "resources" / "wstg"
    files = sorted(p.name for p in out_dir.rglob("*.md"))
    assert total == 2
    assert files == ["guide.chunk0000.md", "guide.chunk0001.md"]


def test_same_basename_in_different_dirs_do_not_collide(tmp_path):
    from deepagent.knowledge.import_knowledge import import_with_chunking

    src = tmp_path / "src"
    (src / "a").mkdir(parents=True)
    (src / "b").mkdir(parents=True)
    (src / "a" / "index.md").write_text("# a", encoding="utf-8")
    (src / "b" / "index.md").write_text("# b", encoding="utf-8")
    viking = _FakeViking(tmp_path / "vk")

    total = import_with_chunking(viking, src, "wstg", chunk_fn=_chunks)

    out_dir = tmp_path / "vk" / "resources" / "wstg"
    assert total == 4
    assert (out_dir / "a" / "index.chunk0000.md").exists()
    assert (out_dir / "b" / "index.chunk0000.md").exists()
