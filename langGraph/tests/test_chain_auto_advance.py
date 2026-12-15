"""Layer 2a：拿到会话后链自动推进（24868 无线索跑 rounds_exhausted 的回归测试）。"""

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deepagent import chain  # noqa: E402
from deepagent.context import PlannerContext  # noqa: E402


def _planner(*, session="auth", chains=None, routes=None):
    return SimpleNamespace(
        auth_session=session,
        chains=chains if chains is not None else [{
            "id": "admin-file",
            "name": "后台文件读取",
            "blocked_at": "后台文件读取",
            "next": "用 admin 会话试下载点",
            "steps": [{"node": "文件下载点 /module/download?file=readme.txt",
                       "kind": "file_read", "state": "missing"}],
        }],
        surface={"routes": routes if routes is not None else [
            {"url": "/module/download?file=readme.txt", "method": "GET"},
        ]},
    )


def test_next_tasks_requires_session():
    p = _planner(session="")
    assert chain.next_tasks(p, goal="http://t:24868/") == []


def test_file_chain_becomes_confirm_file_read():
    p = _planner()
    tasks = chain.next_tasks(p, goal="http://t:24868/ 读取 /flag")
    assert tasks, "应该推进出确定性任务"
    first = tasks[0]
    assert first["tool"] == "confirm_file_read"
    args = first["arguments"]
    assert args["url"].startswith("http://t:24868/")
    assert "module/download" in args["url"]
    assert args["param"] == "file"
    assert args["value"] == "/flag"
    assert args["session"] == "auth"
    assert first["source"] == "chain_auto_advance"


def test_upload_chain_becomes_enumerate_and_confirm_upload():
    p = _planner(chains=[{
        "id": "admin-upload",
        "name": "后台模板上传",
        "blocked_at": "模板写入点",
        "next": "上传 probe",
        "steps": [{"node": "模板编辑/上传", "kind": "upload", "state": "missing"}],
    }], routes=[{"url": "/module/upload", "method": "POST"}])
    tasks = chain.next_tasks(p, goal="http://t:24868/")
    tools = [t["tool"] for t in tasks]
    assert "enumerate_actions" in tools or "confirm_upload" in tools
    for t in tasks:
        assert t["arguments"]["session"] == "auth"


def test_no_chain_no_tasks():
    p = _planner(chains=[])
    assert chain.next_tasks(p, goal="http://t:1/") == []


def test_deterministic_tasks_default_empty():
    assert PlannerContext().deterministic_tasks == []


def test_probe_values_from_goal():
    """取值必须从目标文本推导：路径优先，其次 flag 痕迹，最后通用路径。"""
    assert chain.probe_values("http://a/ 读 /data/app/config.php")[0] == "/data/app/config.php"
    assert chain.probe_values("http://a/ 拿到 flag")[0] == "/flag"
    assert chain.probe_values("http://a/")[0].startswith("/etc/")


def test_surface_actions_generic():
    """动作识别只靠通用词汇：download→read，upload→upload，无产品名。"""
    p = SimpleNamespace(surface={
        "routes": [{"url": "/m/download?f=a", "method": "GET"},
                   {"url": "/m/save", "method": "POST"}],
        "forms": [{"action": "/m/upload", "method": "POST", "fields": [{"name": "file"}]}],
    })
    kinds = {(a["kind"], a["url"]) for a in chain.surface_actions(p)}
    assert ("read", "/m/download?f=a") in kinds
    assert ("upload", "/m/save") in kinds
    assert ("upload", "/m/upload") in kinds
