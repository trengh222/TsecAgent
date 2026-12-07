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
            "id": "chanzhi-admin-file",
            "name": "蝉知后台文件读取",
            "blocked_at": "后台文件读取",
            "next": "用 admin 会话试 downloadtheme",
            "steps": [{"node": "theme 下载点 /admin.php?m=ui&f=downloadtheme",
                       "kind": "file_read", "state": "missing"}],
        }],
        surface={"routes": routes if routes is not None else [
            {"url": "/admin.php?m=ui&f=downloadtheme", "method": "GET"},
        ]},
    )


def test_next_tasks_requires_session():
    p = _planner(session="")
    assert chain.next_tasks(p, goal="http://t:24868/") == []


def test_file_chain_becomes_confirm_file_read():
    p = _planner()
    tasks = chain.next_tasks(p, goal="http://t:24868/")
    assert tasks, "应该推进出确定性任务"
    first = tasks[0]
    assert first["tool"] == "confirm_file_read"
    args = first["arguments"]
    assert args["url"].startswith("http://t:24868/")
    assert "downloadtheme" in args["url"]
    assert args["param"] in ("theme", "path")
    assert args["session"] == "auth"
    assert first["source"] == "chain_auto_advance"


def test_upload_chain_becomes_enumerate_and_confirm_upload():
    p = _planner(chains=[{
        "id": "chanzhi-admin-upload",
        "name": "后台模板上传",
        "blocked_at": "模板写入点",
        "next": "上传 probe",
        "steps": [{"node": "模板编辑/上传", "kind": "upload", "state": "missing"}],
    }])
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
