from types import SimpleNamespace

from deepagent import chain


def _planner(**kw):
    base = dict(chains=[], surface={"target": "http://127.0.0.1:28935/", "routes": []},
                auth_session="admin_re", facts=None)
    base.update(kw)
    return SimpleNamespace(**base)


def test_next_tasks_prefers_file_read_when_chain_has_both_steps():
    """链同时含"上传"和"主题下载读文件"时，必须先派 confirm_file_read。"""
    p = _planner(chains=[{
        "id": "c1", "name": "蝉知后台模板写入", "product": "chanzhi",
        "blocked_at": "后台会话",
        "entry": "http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme",
        "steps": [{"node": "模板编辑写入", "kind": "upload"},
                  {"node": "主题下载读文件", "kind": "file_read"}],
    }])
    tasks = chain.next_tasks(p, product="蝉知", goal="http://127.0.0.1:28935/")
    tools = [t["tool"] for t in tasks]
    assert tools and tools[0] == "confirm_file_read", tools
    assert any("downloadtheme" in str(t.get("arguments", {}).get("url", "")) for t in tasks)


def test_next_tasks_uses_chain_entry_when_routes_lack_it():
    """surface 归一化后只有 6 条路由，下载口只在链 entry 里，也要能派任务。"""
    p = _planner(chains=[{
        "id": "c2", "name": "蝉知主题下载", "blocked_at": "后台会话",
        "entry": "/admin.php?m=ui&f=downloadtheme",
        "steps": [{"node": "主题下载", "kind": "file_read"}],
    }])
    tasks = chain.next_tasks(p, goal="http://127.0.0.1:28935/")
    assert tasks and tasks[0]["tool"] == "confirm_file_read"
    assert tasks[0]["arguments"]["url"].endswith("/admin.php?m=ui&f=downloadtheme")


def test_next_tasks_requires_session():
    p = _planner(auth_session="", chains=[{"id": "c", "blocked_at": "后台会话",
                                          "steps": [{"kind": "file_read"}]}])
    assert chain.next_tasks(p) == []


def test_chain_entry_beats_edit_route_routes():
    """surface 路由里只有 editTemplate（含 file=header），链 entry 是 downloadtheme：
    候选必须以链 entry 为先（p1v8 实测挑成 editTemplate 导致 refuted）。"""
    p = _planner(
        surface={"target": "http://127.0.0.1:28935/",
                 "routes": [{"url": "/admin.php?m=ui&f=editTemplate&module=common&file=header"},
                            {"url": "/admin.php?m=file&f=download&file=readme.txt"}]},
        chains=[{"id": "c3", "name": "后台主题/文件下载接口参数路径穿越 → 任意文件读取",
                 "blocked_at": "后台文件下载路径穿越",
                 "entry": "/admin.php?m=ui&f=downloadtheme",
                 "steps": [{"node": "主题下载读文件", "kind": "file_read"}]}],
    )
    tasks = chain.next_tasks(p, product="蝉知", goal="http://127.0.0.1:28935/")
    urls = [t["arguments"]["url"] for t in tasks]
    assert urls and "downloadtheme" in urls[0], urls
    assert tasks[0]["arguments"]["param"] == "theme"
