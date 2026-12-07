"""知识库路径的唯一来源（L6）。

历史缺陷：三个入口各自算 ChromaDB 目录——
`import_to_chromadb.py` 用 `deepagent/data/chroma`、`import_knowledge.py` 用
`deepagent/.chromadb`、`KnowledgeExecutor` 用 `$CHROMA_PATH or ./data/chroma`，
且相对路径按**当前工作目录**解析。结果是「导入到 A、查询打到 B」，从仓库根
和从 `langGraph/` 启动会命中两个不同的库。

这里统一：未设置 `CHROMA_PATH` 时固定落在 `langGraph/data/chroma`；设置了
相对路径也一律相对 `langGraph/` 解析，与启动目录无关。
"""

import os
from pathlib import Path

# knowledge/ → deepagent/ → langGraph/
LANGGRAPH_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_CHROMA_RELATIVE = Path("data") / "chroma"


def default_chroma_path() -> str:
    """返回 ChromaDB 持久化目录（绝对路径，跨启动目录稳定）。"""
    env = (os.environ.get("CHROMA_PATH") or "").strip()
    if not env:
        return str(LANGGRAPH_ROOT / DEFAULT_CHROMA_RELATIVE)
    path = Path(env).expanduser()
    if not path.is_absolute():
        path = LANGGRAPH_ROOT / path
    return str(path)
