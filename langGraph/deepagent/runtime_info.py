# -*- coding: utf-8 -*-
"""运行时身份（Layer 0）：让"跑的到底是哪份代码"变成可核对的事实。

问题背景（2026-12-05 事故）：服务端 8012 一直由 12-04 20:33 启动的旧进程持有，
改完代码多次重启都无效，跑了两轮才发现跑的是昨天的代码。

用法：
    from deepagent import runtime_info
    runtime_info.identity(port=8012)   # {"port", "pid", "started_at", "code_fp", "python"}
    runtime_info.code_fingerprint()   # 代码指纹：文件数 + 总字节 + 最新 mtime

`/health` 返回 identity；scripts/serve.py 启动后用它校验，前端首连也可以比对。
"""
from __future__ import annotations

import hashlib
import os
import sys
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional

STARTED_AT = time.time()

_PKG_DIR = Path(__file__).resolve().parent
_ASSET_SUFFIXES = (".py", ".html", ".css", ".js", ".yaml", ".yml", ".md")


def _scan_paths(root: Optional[Path] = None) -> List[Path]:
    """代码与静态资源文件（默认 deepagent/ 包目录，测试可传临时目录）。

    用 os.walk 并在目录层就剪掉 logs/data/缓存，不要 rglob —— rglob 会先进
    data/chroma 把几万个文件 stat 一遍，单次指纹要 8 秒，会把 /health 拖死。
    """
    base = Path(root) if root else _PKG_DIR
    out: List[Path] = []
    if not base.exists():
        return out
    _skip = {".logs", "data", "__pycache__", ".git", "node_modules"}
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in _skip]
        for name in filenames:
            if Path(name).suffix.lower() not in _ASSET_SUFFIXES:
                continue
            out.append(Path(dirpath) / name)
    return out


def fingerprint_of(paths: Iterable[Path], root: Optional[Path] = None) -> str:
    """由 (相对路径, 字节数, mtime) 生成 16 位指纹；空集合返回空串。"""
    rows = []
    for p in paths:
        try:
            st = p.stat()
            rel = p.relative_to(root).as_posix() if root else p.name
            rows.append(f"{rel}:{st.st_size}:{int(st.st_mtime)}")
        except OSError:
            continue
    if not rows:
        return ""
    rows.sort()
    return hashlib.sha1("\n".join(rows).encode("utf-8")).hexdigest()[:16]


_FP_CACHE: Dict[str, str] = {}


def code_fingerprint(root: Optional[Path] = None, refresh: bool = False) -> str:
    """当前代码指纹；默认每个进程只算一次（进程启动时加载的那份代码）。

    /health 会被反复轮询，必须便宜：一次扫描后缓存，refresh=True 才重算。
    """
    key = str(Path(root) if root else _PKG_DIR)
    if not refresh and key in _FP_CACHE:
        return _FP_CACHE[key]
    base = Path(root) if root else _PKG_DIR
    fp = fingerprint_of(_scan_paths(base), base)
    _FP_CACHE[key] = fp
    return fp


def identity(port: Optional[int] = None) -> Dict[str, object]:
    """服务端身份：端口、PID、启动时间、代码指纹、Python 版本（指纹已缓存）。"""
    return {
        "port": int(port) if port is not None else None,
        "pid": os.getpid(),
        "started_at": STARTED_AT,
        "started_at_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(STARTED_AT)),
        "code_fp": code_fingerprint(),
        "python": sys.version.split()[0],
    }


def mismatch(remote: Dict[str, object], local_fp: Optional[str] = None) -> bool:
    """远端 /health 与本地代码指纹是否不一致（缺字段按不一致处理）。"""
    if not isinstance(remote, dict):
        return True
    rfp = str(remote.get("code_fp") or "")
    if not rfp:
        return True
    return rfp != (local_fp or code_fingerprint())
