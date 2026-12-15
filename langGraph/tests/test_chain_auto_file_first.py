from types import SimpleNamespace

from deepagent import chain


def _planner(**kw):
    base = dict(chains=[], surface={"target": "http://127.0.0.1:28935/", "routes": []},
                auth_session="admin_re", facts=None)
    base.update(kw)
    return SimpleNamespace(**base)


def test_next_tasks_prefers_file_read_when_chain_has_both_steps():
    """链同时含“上传”和“文件下载读取”时，必须先派 confirm_file_read。"""
    p = _planner(chains=[{
        "id": "c1", "name": "后台模板写入",
        "blocked_at": "后台会话",
        "entry": "http://127.0.0.1:28935/module/download?file=readme.txt",
        "steps": [{"node": "模板编辑写入", "kind": "upload"},
                  {"node": "文件下载读取", "kind": "file_read"}],
    }])
    tasks = chain.next_tasks(p, product="x", goal="http://127.0.0.1:28935/")
    tools = [t["tool"] for t in tasks]
    assert tools and tools[0] == "confirm_file_read", tools
    assert "module/download" in str(tasks[0]["arguments"]["url"])


def test_next_tasks_uses_chain_entry_when_routes_lack_it():
    """surface 归一化后只有少量路由，下载口只在链 entry 里，也要能派任务。"""
    p = _planner(chains=[{
        "id": "c2", "name": "文件下载",
        "blocked_at": "后台会话",
        "entry": "/module/download?file=readme.txt",
        "steps": [{"node": "文件下载读取", "kind": "file_read"}],
    }])
    tasks = chain.next_tasks(p, goal="http://127.0.0.1:28935/")
    assert tasks and tasks[0]["tool"] == "confirm_file_read"
    assert tasks[0]["arguments"]["url"].endswith("/module/download?file=readme.txt")


def test_next_tasks_requires_session():
    p = _planner(auth_session="", chains=[{"id": "c", "blocked_at": "后台会话",
                                          "steps": [{"kind": "file_read"}]}])
    assert chain.next_tasks(p) == []


def test_chain_entry_beats_edit_route_routes():
    """surface 路由里是编辑页（template 参数），链 entry 是下载页：候选必须以链 entry 为先。"""
    p = _planner(
        surface={"target": "http://127.0.0.1:28935/",
                 "routes": [{"url": "/module/edit?template=header", "method": "GET"},
                            {"url": "/module/download?file=readme.txt", "method": "GET"}]},
        chains=[{"id": "c3", "name": "后台文件下载读取 → 任意文件读取",
                 "blocked_at": "后台文件下载读取",
                 "entry": "/module/download?file=readme.txt",
                 "steps": [{"node": "文件下载读取", "kind": "file_read"}]}],
    )
    tasks = chain.next_tasks(p, product="x", goal="http://127.0.0.1:28935/")
    urls = [t["arguments"]["url"] for t in tasks]
    assert urls and "module/download" in urls[0], urls
    assert tasks[0]["arguments"]["param"] == "file"


def test_no_target_specific_literals_in_chain_module():
    """回归：chain.py 不得再出现目标写死路径/产品名（参数值由目标推导）。"""
    import io
    from pathlib import Path
    src = io.open(Path(__file__).resolve().parents[1] / "deepagent" / "chain.py",
                  encoding="utf-8").read()
    for bad in ("downloadtheme", "chanzhi", "admin.php?m=ui", "theme=/"):
        assert bad not in src, bad
