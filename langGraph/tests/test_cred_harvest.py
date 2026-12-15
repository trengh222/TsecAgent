# -*- coding: utf-8 -*-
"""通用抓取：HTTP 状态登记 + 响应里的泄露凭据。"""
from types import SimpleNamespace

from deepagent.nodes.executor import _harvest_credentials


def test_harvest_credentials_from_json_output():
    planner = SimpleNamespace(http_status_map={}, leaked_creds=[])
    results = [{
        "tool": "http_request",
        "url": "http://t.example/api/users",
        "status": 200,
        "output": '[{"username":"admin","password":"S3cret!"},{"username":"bob","password":"x"}]',
    }]
    assert _harvest_credentials(results, planner) == 1
    assert planner.leaked_creds[0]["username"] == "admin"
    assert planner.http_status_map["http://t.example/api/users"] == 200


def test_harvest_credentials_dedupes_and_keeps_statuses():
    planner = SimpleNamespace(http_status_map={}, leaked_creds=[])
    body = '{"username":"admin","password":"p1"}'
    _harvest_credentials([{"url": "http://t/a", "status": 401, "output": body}], planner)
    _harvest_credentials([{"url": "http://t/a", "status": 200, "output": body}], planner)
    assert len(planner.leaked_creds) == 1
    assert planner.http_status_map["http://t/a"] == 200


def test_harvest_ignores_unrelated_json():
    planner = SimpleNamespace(http_status_map={}, leaked_creds=[])
    _harvest_credentials([{"url": "http://t/x", "output": '{"code":200,"msg":"ok"}'}], planner)
    assert planner.leaked_creds == []


def test_harvest_credentials_from_meta_executor_dict_output():
    """HTTP 工具经 meta_executor 包装后 output 是 dict，正文在 text 里。"""
    planner = SimpleNamespace(http_status_map={}, leaked_creds=[])
    body = '{"code":0,"data":[{"username":"admin","password":"p2"}]}'
    results = [{
        "tool": "http_request",
        "url": "http://t.example/api/users",
        "status": 200,
        "output": {"ok": True, "status": 200, "text": body},
    }]
    assert _harvest_credentials(results, planner) == 1
    assert planner.leaked_creds[0]["username"] == "admin"
