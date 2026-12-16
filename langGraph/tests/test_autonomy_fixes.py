# -*- coding: utf-8 -*-
"""P0 自主性修复回归：python 沙箱源码审计 / 提问前事实核对 / source_audit。"""
import io
import os
import tempfile
import zipfile

from deepagent.graph_support import _blocker_self_serviceable, _fact_satisfies_blocker
from deepagent.mcp.executors.PythonExecutor import PythonExecutor
from deepagent.source_audit import audit_zip


class _F:
    def __init__(self, value):
        self.value = value


class _P:
    def __init__(self, facts=None, creds=None, history=None):
        self.facts = facts or []
        self.credentials = creds or []
        self.planning_history = history or []


def test_python_sandbox_allows_zipfile_source_audit():
    ex = PythonExecutor(config={})
    r = ex.validate_security("import zipfile, io, pathlib\nz=zipfile.ZipFile('a.zip')\nprint(dir(z))")
    assert r["safe"] is True, r


def test_python_sandbox_still_blocks_system():
    ex = PythonExecutor(config={})
    r = ex.validate_security("import os\nos.system('whoami')")
    assert r["safe"] is False


def test_python_sandbox_deser_payload_helper():
    import base64
    import pickle

    from deepagent.mcp.executors.PythonExecutor import deser_payload

    ex = PythonExecutor(config={})
    r = ex.validate_security("s=deser_payload('1+1')\nprint(s)")
    assert r["safe"] is True, r
    assert ex.validate_security("import pickle")["safe"] is False
    assert callable(ex._create_safe_globals().get("deser_payload"))

    blob = base64.b64decode(deser_payload("1+1"))
    assert pickle.loads(blob) == 2


def test_fact_gate_skips_source_question_after_zip():
    planner = _P(facts=[_F({"url": "http://t/www.zip"})])
    ch = {"blocked_at": "源码获取", "next": "下载解压 www.zip 审计控制器"}
    assert _fact_satisfies_blocker(planner, ch) is True
    assert _fact_satisfies_blocker(_P(), ch) is False


def test_fact_gate_credential_when_creds_exist():
    planner = _P(creds=[{"username": "admin"}])
    ch = {"blocked_at": "后台会话", "next": "登录后台"}
    assert _fact_satisfies_blocker(planner, ch) is True


def test_source_audit_finds_unauth_action_and_sink():
    d = tempfile.mkdtemp(prefix="sa-")
    p = os.path.join(d, "src.zip")
    php = (
        "<?php\nclass Api {\n"
        "  public function users() { return 1; }\n"
        "  public function list() { unserialize($x); }\n"
        "}\n"
    )
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("app/controller/Api.php", php)
        z.writestr("route/app.php", "<?php\nRoute::get('hello/:name', 'admin/hello');\n")
    r = audit_zip(p)
    acts = {(a["file"], a["action"]): a for a in r["actions"]}
    assert acts[("app/controller/Api.php", "users")]["auth"] is False
    assert acts[("app/controller/Api.php", "list")]["auth"] is False
    assert any(h["sink"] == "unserialize" for h in r["sinks"])
    assert r["route_lines"]


def test_self_service_blocker_not_asked():
    assert _blocker_self_serviceable("确认 ThinkPHP 版本与路由语法族 测绘入口") is True
    assert _blocker_self_serviceable("下载解压 www.zip 审计控制器") is True
    assert _blocker_self_serviceable("后台账号口令缺失，需要用户提供") is False
