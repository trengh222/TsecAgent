"""nodes/* 模块的全局引用必须可解析（`from ..graph_support import *` 的护栏）。

背景：graph.py 拆成 mixin 后，节点模块靠 `import *` 拿常量与函数；只要漏了
`__all__` 里的一条，运行时才会在某个分支上抛 `NameError`（已发生两次：
`_get_sub`、`_SEED_SOFT404_MAX`）。这里用 symtable 在**导入期**就把这类问题
抓出来，比等端到端复现便宜得多。
"""

from __future__ import annotations

import builtins
import importlib
import symtable
from pathlib import Path

MODULES = (
    "deepagent.nodes.planner",
    "deepagent.nodes.reflector",
    "deepagent.nodes.executor",
    "deepagent.nodes.skills",
)


def _global_refs(table: symtable.SymbolTable, out: set[str]) -> None:
    for sym in table.get_symbols():
        if sym.is_referenced() and sym.is_global():
            out.add(sym.get_name())
    for child in table.get_children():
        _global_refs(child, out)


def test_nodes_global_references_resolve() -> None:
    problems: dict[str, list[str]] = {}
    for name in MODULES:
        mod = importlib.import_module(name)
        src = Path(mod.__file__).read_text(encoding="utf-8")
        refs: set[str] = set()
        _global_refs(symtable.symtable(src, mod.__file__, "exec"), refs)
        missing = sorted(
            r for r in refs
            if not r.startswith("__") and not hasattr(mod, r) and not hasattr(builtins, r)
        )
        if missing:
            problems[name] = missing
    assert not problems, f"这些全局名在模块里不存在，会抛 NameError：{problems}"
