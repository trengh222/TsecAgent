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


def test_surface_actions_reads_normalized_form_params():
    """surface_facts 归一化后的表单存 params（不是 fields），也要能取到字段名。"""
    p = SimpleNamespace(surface={"routes": [], "forms": [
        {"action": "/m/upload", "method": "POST", "params": ["file", "note"]},
    ]})
    acts = chain.surface_actions(p)
    assert acts and acts[0]["kind"] == "upload"
    assert acts[0]["params"] == ["file", "note"]


def test_chain_upload_not_repeated_after_trial():
    """已尝试过的弱确认上传点不再每轮重复（chain_trials 记 confirmed 也要跳过）。"""
    p = SimpleNamespace(
        auth_session="auth",
        chains=[{
            "id": "c", "name": "后台模板写入", "blocked_at": "模板编辑写入", "next": "继续",
            "steps": [{"node": "模板编辑写入", "kind": "upload", "state": "missing"}],
        }],
        surface={
            "routes": [],
            "forms": [{"action": "/admin.php?m=ui&f=editTemplate", "method": "POST",
                       "params": ["f", "m"]}],
        },
    )
    tasks = chain.next_tasks(p, goal="http://t:28935/ 拿 flag")
    assert "confirm_upload" in [t["tool"] for t in tasks]
    args = [t for t in tasks if t["tool"] == "confirm_upload"][0]["arguments"]
    chain.note_trial(p, url=args["url"], param="", value="", verdict="confirmed")
    tasks2 = chain.next_tasks(p, goal="http://t:28935/ 拿 flag")
    assert "confirm_upload" not in [t["tool"] for t in tasks2]


def test_login_page_is_not_read_action():
    """login 里的 log 不能命中读取关键词（否则每轮拿登录表单做 confirm_file_read）。"""
    assert chain.classify_action("http://x/admin.php?m=user&f=login", ["f", "m"], "POST") != "read"
    p = SimpleNamespace(surface={
        "routes": [{"url": "/admin.php?m=user&f=login", "method": "GET"}],
        "forms": [{"action": "/admin.php?m=user&f=login", "method": "POST",
                   "fields": [{"name": "f"}, {"name": "m"}]}],
    })
    kinds = {a["kind"] for a in chain.surface_actions(p)}
    assert "read" not in kinds


def test_chain_auto_advance_skips_login_form():
    p = SimpleNamespace(
        auth_session="auth",
        chains=[{
            "id": "c", "name": "后台文件读取", "blocked_at": "文件读取", "next": "继续",
            "steps": [{"node": "文件读取", "kind": "file_read", "state": "missing"}],
        }],
        surface={
            "routes": [{"url": "/admin.php?m=user&f=login", "method": "GET"}],
            "forms": [{"action": "/admin.php?m=user&f=login", "method": "POST",
                       "fields": [{"name": "f"}, {"name": "m"}]}],
        },
    )
    assert chain.next_tasks(p, goal="http://t:28935/ 拿到后台 flag") == []


def test_file_chain_without_read_action_enumerates_instead_of_login_read():
    """有会话、链要文件读取但只看到登录表单时，应转去 enumerate_actions 找后台动作。"""
    p = SimpleNamespace(
        auth_session="auth",
        chains=[{
            "id": "c", "name": "后台文件下载/模板编辑 → 读 /flag",
            "blocked_at": "后台文件读取", "next": "用后台会话找读取点",
            "steps": [{"node": "文件读取/模板编辑", "kind": "file_read", "state": "missing"}],
        }],
        surface={
            "routes": [{"url": "/admin.php?m=user&f=login", "method": "GET"}],
            "forms": [{"action": "/admin.php?m=user&f=login", "method": "POST",
                       "fields": [{"name": "f"}, {"name": "m"}]}],
        },
    )
    tasks = chain.next_tasks(p, goal="http://t:28935/ 拿到后台 flag")
    tools = [t["tool"] for t in tasks]
    assert "enumerate_actions" in tools
    assert all(t["tool"] != "confirm_file_read" for t in tasks)


def test_chain_trials_persist_and_refuted_skipped():
    """PlannerContext 必须声明 chain_trials，负证据才能跨轮生效。"""
    p = PlannerContext()
    chain.note_trial(p, url="http://t/x?file=a", param="file", value="/flag",
                     verdict="inconclusive")
    assert p.chain_trials
    assert chain._is_refuted(p, "http://t/x?file=a", "file", "/flag")

    p2 = _planner()
    first = chain.next_tasks(p2, goal="http://t:24868/ 读取 /flag")
    assert first and first[0]["tool"] == "confirm_file_read"
    args = first[0]["arguments"]
    chain.note_trial(p2, url=args["url"], param=args["param"], value=args["value"],
                     verdict="inconclusive")
    assert chain.next_tasks(p2, goal="http://t:24868/ 读取 /flag") == []
