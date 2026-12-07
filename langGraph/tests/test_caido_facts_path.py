"""caido_facts 的会话文件名：必须保留字母数字，不能按"长度"撞名。

回归背景（2026-12-04 真实事故）：源码里写成了 `r'[^\\\\w.-]'`（双反斜杠），
正则把字母数字全部替换成下划线 —— "lab21824"(8 字符) 与 "lab26506"(8 字符)
落到同一个 `________.facts.jsonl`，26506 的会话读到了 21824 的流量事实，
planner 把 confirm_file_read 派到已经下线的 21824 端口上。
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from deepagent.caido_facts import FactStore  # noqa: E402


def test_session_file_keeps_letters():
    store = FactStore("lab26506b")
    assert store.path.name == "lab26506b.facts.jsonl"


def test_same_length_sessions_do_not_share_file():
    a = FactStore("lab21824")
    b = FactStore("lab26506")
    assert a.path != b.path
    assert a.path.name != b.path.name


def test_odd_characters_are_replaced_but_kept_distinct():
    a = FactStore("a:b")
    b = FactStore("a/c")
    assert a.path.name == "a_b.facts.jsonl"
    assert b.path.name == "a_c.facts.jsonl"
