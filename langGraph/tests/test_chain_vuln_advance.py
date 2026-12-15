"""链自动推进：已发现的漏洞类 → 对应的确定性 confirm_* 任务。

原则：只有拿到 url（和必要的 param/session）才排任务；不猜路径、不伪造证据。
"""
from types import SimpleNamespace

from deepagent import chain


def _planner(**kw):
    base = dict(
        auth_session="auth", anon_session="anon",
        target="http://t.example:8080/",
        findings=[], confirmed_vulns=[], chain_trials={},
        surface={"routes": [], "forms": []},
        gadget_scan_root="", gadget_scan_requested=False,
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_sqli_finding_maps_to_confirm_sqli():
    pl = _planner(findings=[{
        "vuln_type": "SQL注入", "status": "SUSPECTED",
        "url": "http://t.example:8080/api/users?id=1", "param": "id",
    }])
    tasks = chain.vuln_advance_tasks(pl, goal="http://t.example:8080/")

    assert len(tasks) == 1
    t = tasks[0]
    assert t["tool"] == "confirm_sqli"
    assert t["arguments"]["url"] == "http://t.example:8080/api/users?id=1"
    assert t["arguments"]["param"] == "id"
    assert t["arguments"]["session"] == "auth"
    assert t["source"] == "chain_auto_advance"


def test_relative_url_is_joined_with_goal_origin():
    pl = _planner(findings=[{"vuln_type": "ssrf", "url": "/fetch?url=x", "param": "url"}])
    tasks = chain.vuln_advance_tasks(pl, goal="http://t.example:8080/")
    assert tasks and tasks[0]["arguments"]["url"] == "http://t.example:8080/fetch?url=x"


def test_confirmed_finding_is_skipped():
    pl = _planner(findings=[{
        "vuln_type": "SQL注入", "status": "CONFIRMED",
        "url": "http://t.example:8080/api/users?id=1", "param": "id",
    }])
    assert chain.vuln_advance_tasks(pl) == []


def test_refuted_trial_is_skipped():
    url = "http://t.example:8080/api/users?id=1"
    pl = _planner(
        findings=[{"vuln_type": "sqli", "url": url, "param": "id"}],
        chain_trials={f"{url}|id|": "refuted"},
    )
    assert chain.vuln_advance_tasks(pl) == []


def test_xxe_and_idor_map_to_their_confirm_tools():
    pl = _planner(findings=[
        {"vuln_type": "XXE", "url": "http://t.example:8080/xml", "param": "xml"},
        {"vuln_type": "越权", "url": "http://t.example:8080/api/list?uid=2", "param": "uid"},
    ])
    tasks = chain.vuln_advance_tasks(pl)
    tools = [t["tool"] for t in tasks]
    assert tools == ["confirm_xxe", "confirm_idor"]
    assert tasks[1]["arguments"]["session_anon"] == "anon"


def test_upload_finding_maps_to_confirm_upload():
    pl = _planner(findings=[{"vuln_type": "任意文件上传",
                             "url": "http://t.example:8080/upload"}])
    tasks = chain.vuln_advance_tasks(pl)
    assert [t["tool"] for t in tasks] == ["confirm_upload"]
    assert tasks[0]["arguments"]["url"] == "http://t.example:8080/upload"


def test_java_deser_requests_java_gadget_scan_once():
    pl = _planner(findings=[{"vuln_type": "Java 反序列化"}], gadget_scan_root="C:/tmp/app.zip")
    tasks = chain.vuln_advance_tasks(pl)
    assert len(tasks) == 1
    assert tasks[0]["tool"] == "gadget_scan"
    assert tasks[0]["arguments"]["language"] == "java"
    assert tasks[0]["arguments"]["root"] == "C:/tmp/app.zip"

    pl.gadget_scan_requested = True
    assert chain.vuln_advance_tasks(pl) == []


def test_java_deser_without_source_does_not_guess():
    pl = _planner(findings=[{"vuln_type": "Java 反序列化"}])
    assert chain.vuln_advance_tasks(pl) == []


def test_requires_session():
    pl = _planner(auth_session="", findings=[{"vuln_type": "sqli", "url": "http://t/x?id=1"}])
    assert chain.vuln_advance_tasks(pl) == []


def test_at_most_two_tasks():
    pl = _planner(findings=[
        {"vuln_type": "sqli", "url": "http://t/a?id=1", "param": "id"},
        {"vuln_type": "ssrf", "url": "http://t/b?url=x", "param": "url"},
        {"vuln_type": "xxe", "url": "http://t/c", "param": "xml"},
    ])
    assert len(chain.vuln_advance_tasks(pl)) == 2


def test_finding_without_url_uses_surface_route():
    pl = _planner(
        findings=[{"vuln_type": "SQL注入"}],
        surface={"routes": [{"url": "/download?file=1", "method": "GET"}], "forms": []},
    )
    tasks = chain.vuln_advance_tasks(pl, goal="http://t.example:8080/")
    assert tasks and tasks[0]["tool"] == "confirm_sqli"
    assert tasks[0]["arguments"]["url"].startswith("http://t.example:8080/download")
    assert tasks[0]["arguments"]["param"] == "file"


def test_refuted_finding_is_not_reissued():
    """已证伪的 finding 不该再排 confirm（status=REFUTED 是结论，不是待办）。"""
    pl = _planner(findings=[{
        "vuln_type": "SQL注入", "status": "REFUTED",
        "url": "http://t.example:8080/api/users?id=1", "param": "id",
    }])
    assert chain.vuln_advance_tasks(pl) == []


def test_param_less_entry_is_skipped_instead_of_blank_confirm():
    """拿不到参数就不排（空参数 confirm_sqli 只会空跑一轮）。"""
    pl = _planner(findings=[{"vuln_type": "sqli", "url": "http://t.example:8080/api/list"}])
    assert chain.vuln_advance_tasks(pl) == []


def test_same_entry_is_issued_at_most_twice():
    """同一 url|param 每轮都注入会让 root 反复空跑：最多 2 次，之后不再排。"""
    pl = _planner(findings=[{
        "vuln_type": "sqli", "url": "http://t.example:8080/api/users?id=1", "param": "id",
    }])
    assert len(chain.vuln_advance_tasks(pl)) == 1
    assert len(chain.vuln_advance_tasks(pl)) == 1
    assert chain.vuln_advance_tasks(pl) == []
    assert pl.vuln_advance_counts == {"sqli|http://t.example:8080/api/users?id=1|id": 2}


def test_product_chain_task_beats_weak_finding():
    """产品链已有 file_read 入口时，不能被随手记的 SQLi 怀疑顶掉（回归）。"""
    pl = _planner(
        findings=[{
            "vuln_type": "SQL注入", "url": "http://t.example:8080/api/users?id=1", "param": "id",
        }],
        chains=[{"id": "c1", "name": "后台下载", "blocked_at": "后台会话",
                 "entry": "/module/download?file=x", "steps": [{"kind": "file_read"}]}],
    )
    tasks = chain.next_tasks(pl, goal="http://t.example:8080/")
    assert [t["tool"] for t in tasks] == ["confirm_file_read"]


def test_vuln_advance_is_fallback_when_chain_has_nothing():
    pl = _planner(findings=[{
        "vuln_type": "sqli", "url": "http://t.example:8080/api/users?id=1", "param": "id",
    }])
    tasks = chain.next_tasks(pl, goal="http://t.example:8080/")
    assert [t["tool"] for t in tasks] == ["confirm_sqli"]
