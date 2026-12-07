# -*- coding: utf-8 -*-
"""凭据/会话到手后的链推进（2026-12-06 chanzhi-nohint 回归）。"""
from deepagent import chain


def _chain(**kw):
    c = {
        "id": "chain-1",
        "name": "后台模板编辑/主题读取 → flag",
        "steps": [
            {"node": "/admin.php?m=user&f=login 登录页", "kind": "surface", "state": "have"},
            {"node": "后台会话", "kind": "credential", "state": "missing"},
            {"node": "主题下载读文件", "kind": "file_read", "state": "missing"},
        ],
        "blocked_at": "后台会话",
        "next": "爆破/默认口令拿后台会话",
    }
    c.update(kw)
    return c


def test_advance_clears_identity_blocked():
    c = _chain()
    out = chain.advance_by_session([c], session="auth", evidence="弱口令命中 admin")
    assert out == ["chain-1"]
    assert c["blocked_at"] == ""
    assert c["steps"][1]["state"] == "have"
    assert any("弱口令命中" in str(e) for e in c["steps"][1]["evidence"])
    assert c["next"].startswith("推进：")


def test_advance_skips_unblocked_chain():
    c = _chain(blocked_at="")
    assert chain.advance_by_session([c], session="auth") == []
    assert c["blocked_at"] == ""


def test_advance_skips_non_identity_block():
    c = _chain(blocked_at="SQL 注入点", next="找注入参数")
    assert chain.advance_by_session([c], session="auth") == []
    assert c["blocked_at"] == "SQL 注入点"


def test_advance_matches_partial_node_text():
    c = _chain()
    c["steps"][1]["node"] = "管理员会话（后台）"
    assert chain.advance_by_session([c], session="auth") == ["chain-1"]
    assert c["blocked_at"] == ""
