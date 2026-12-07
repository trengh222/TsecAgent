"""目标物只能来自"本轮打到的证据"，不能来自知识库回忆。

真实事故（2026-12-04）：knowledge_search 返回本地 28935 靶场的
NSSCTF{local-param-hunt-ok}，目标 26506 其实仍是 302 登录跳转，
模型却据此宣布 goal_achieved。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from deepagent.graph_support import _find_goal_artifact  # noqa: E402


def test_knowledge_search_output_is_not_evidence():
    results = [{
        "tool": "knowledge_search",
        "success": True,
        "output": "经验：ui&f=downloadtheme&theme=/flag 命中 NSSCTF{local-param-hunt-ok} 参考",
    }]
    assert _find_goal_artifact(results) == {}


def test_http_output_is_evidence():
    results = [{
        "tool": "http_request",
        "success": True,
        "arguments": {"url": "http://t/admin.php?m=ui&f=downloadtheme&theme=/flag"},
        "output": "200 OK body: NSSCTF{real-target-token}",
    }]
    got = _find_goal_artifact(results)
    assert got.get("token") == "NSSCTF{real-target-token}"
    assert got.get("tool") == "http_request"
