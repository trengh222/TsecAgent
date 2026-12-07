# -*- coding: utf-8 -*-
"""形状闸门（executor._shape_gate）：同请求形状 + 同结果签名达上限才跳过。

对应 5.4：同方法+host+路径+参数名的请求反复失败时，不应第 5、6 次原样重打；
但核心利用请求与读文件请求不能被闸门误伤。
"""
from deepagent.nodes.executor import _shape_gate


def _task(url="/admin.php?m=user&f=login", desc="登录参数探测"):
    return {"tool": "http_request",
            "description": desc,
            "arguments": {"method": "GET", "url": url}}


def _store(task, same=4):
    from deepagent.graph_support import _request_shape  # noqa: PLC0415
    return {_request_shape(task): {"same": same, "sig": "s"}}


def test_gate_skips_when_same_repeats_reach_limit():
    task = _task()
    store = _store(task, same=4)
    assert _shape_gate(task, store) is not None


def test_gate_allows_below_limit():
    task = _task()
    store = _store(task, same=2)
    assert _shape_gate(task, store) is None


def test_gate_skips_core_semantic_request():
    task = _task(desc="核心利用：读 /flag")
    store = _store(task, same=9)
    assert _shape_gate(task, store) is None


def test_gate_skips_file_read_attempt():
    task = _task(url="/admin.php?m=ui&f=downloadtheme", desc="读文件 /flag")
    store = _store(task, same=9)
    assert _shape_gate(task, store) is None


def test_gate_no_store_or_bad_task():
    task = _task()
    assert _shape_gate(task, None) is None
    assert _shape_gate("not-a-task", _store(task)) is None
