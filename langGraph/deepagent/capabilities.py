"""启动能力体检：把"跑不起来的东西"显式说出来。

2026-11-27 的真实事故里，有三件事在报告里被当成"目标没有漏洞"：

* `execute_shell` 在受限沙箱里 `[WinError 5] 拒绝访问`（nmap/ffuf/nuclei 全废）；
* 知识库因为 onnxruntime 与 numpy 版本不兼容，`chroma_search_failed` 47 次，
  经验库/案例库整体不可用；
* 字典型的内置目录不存在（弱口令只能试产品默认口令）。

这些都不是"目标没料"，而是**能力缺失**。本模块在启动时各探一次，结果写进
日志 `capability_report`，并由报告兜底段落带出，避免把环境问题算进结论。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from typing import Any, Dict

# 最近一次体检结果（供报告模块读取）
LAST: Dict[str, Any] = {}


def check_shell(timeout: int = 6) -> Dict[str, Any]:
    """能不能起子进程（asyncio 或线程 Popen 任一可用即可）。"""
    cmd = ["cmd", "/c", "echo ok"] if os.name == "nt" else ["sh", "-c", "echo ok"]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout, text=True)
        ok = out.returncode == 0 and "ok" in (out.stdout or "").lower()
        return {"ok": bool(ok), "rc": out.returncode,
                "stderr": (out.stderr or "")[:120]}
    except Exception as e:                      # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:120]}"}


def check_knowledge() -> Dict[str, Any]:
    """知识库能否检索（chroma + embedding）。只做一次轻量查询。"""
    try:
        from .knowledge.router import KnowledgeRouter   # type: ignore
    except Exception as e:                             # noqa: BLE001
        return {"ok": False, "stage": "import", "error": f"{type(e).__name__}: {str(e)[:120]}"}
    try:
        router = KnowledgeRouter()
        res = router.search("sql injection", limit=1)
        n = len(res) if isinstance(res, (list, tuple)) else (1 if res else 0)
        # onnxruntime 与 numpy 版本不兼容时 router 会自动降级为关键词检索
        # （2026-11-27 实测：import 抛 ImportError，但关键词模式仍能返回结果）。
        mode = "keyword_fallback" if getattr(router, "_keyword_only", False) else "vector"
        return {"ok": True, "hits": n, "mode": mode}
    except Exception as e:                             # noqa: BLE001
        return {"ok": False, "stage": "query", "error": f"{type(e).__name__}: {str(e)[:160]}"}


def check_wordlist() -> Dict[str, Any]:
    """内置字典目录是否存在、有几个文件。"""
    try:
        from . import graph_support as gs
        d = gs._wordlist_dir()
    except Exception as e:                        # noqa: BLE001
        return {"ok": False, "error": str(e)[:120]}
    if not d or not os.path.isdir(str(d)):
        return {"ok": False, "dir": str(d or ""), "error": "目录不存在"}
    try:
        files = [f for f in os.listdir(str(d)) if str(f).lower().endswith(".txt")]
    except Exception as e:                        # noqa: BLE001
        return {"ok": False, "dir": str(d), "error": str(e)[:120]}
    return {"ok": bool(files), "dir": str(d), "files": len(files)}


def check_http() -> Dict[str, Any]:
    try:
        import requests                            # noqa: F401
        return {"ok": True}
    except Exception as e:                         # noqa: BLE001
        return {"ok": False, "error": str(e)[:120]}


def _env_file_values() -> Dict[str, str]:
    """读 `deepagent/.env`（只用最简单的 KEY=VALUE，避免依赖 python-dotenv）。"""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    out: Dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:                             # noqa: BLE001
        pass
    return out


def check_llm() -> Dict[str, Any]:
    env = _env_file_values()
    model = os.environ.get("LLM_MODEL") or env.get("LLM_MODEL", "")
    base = os.environ.get("LLM_BASE_URL") or env.get("LLM_BASE_URL", "")
    return {"ok": bool(model), "model": model, "base": base}


def probe(fresh: bool = False) -> Dict[str, Any]:
    """跑全部体检项（默认缓存，``fresh=True`` 重跑）。"""
    global LAST
    if LAST and not fresh:
        return LAST
    report = {
        "python": {"ok": True, "version": sys.version.split()[0]},
        "shell": check_shell(),
        "http": check_http(),
        "knowledge": check_knowledge(),
        "wordlist": check_wordlist(),
        "llm": check_llm(),
    }
    missing = [k for k, v in report.items() if isinstance(v, dict) and not v.get("ok")]
    report["missing"] = missing
    LAST = report
    return report


def summary() -> str:
    """一两句话的能力结论（给报告用）。"""
    r = probe()
    bad = r.get("missing") or []
    kb = r.get("knowledge") or {}
    notes = []
    if bad:
        if "shell" in bad:
            notes.append("子进程不可用（nmap/ffuf/nuclei 会失败）")
        if "knowledge" in bad:
            notes.append("知识库不可用（chroma/embedding 异常）")
        if "wordlist" in bad:
            notes.append("内置字典目录不存在（弱口令只能试产品默认口令）")
        if "http" in bad:
            notes.append("HTTP 客户端不可用")
        if "llm" in bad:
            notes.append("LLM 配置缺失")
        return "环境自检发现能力缺失：" + "；".join(notes) + "。这些不是目标的问题，报告中不要据此下结论。"
    if kb.get("mode") == "keyword_fallback":
        return "环境自检通过：shell / HTTP / 字典 / LLM 均可用；知识库为**关键词降级模式**（向量检索不可用），召回质量会低于正常模式。"
    return "环境自检通过：shell / HTTP / 知识库 / 字典 / LLM 均可用。"
