"""历史 payload 脱敏：LLM 只能看到“做过什么”，不能复用历史 payload。"""
from types import SimpleNamespace

from deepagent.history_guard import has_payload, scrub_payloads
from deepagent.graph_support import _history_of_goal
from deepagent.nodes.planner import PlannerMixin


def test_scrubs_php_serialized_object():
    text = '上一轮写入 data=O:8:"stdClass":1:{s:2:"id";s:4:"test";} 后读取 200'
    out = scrub_payloads(text)
    assert 'O:8:"stdClass"' not in out
    assert "[序列化 payload 已隐藏]" in out
    assert "上一轮写入" in out and "后读取 200" in out


def test_scrubs_json_payload_field():
    text = '{"tool":"confirm_deser","arguments":{"payload":"O:8:1234","param":"id"}}'
    out = scrub_payloads(text)
    assert "O:8:1234" not in out
    assert '"param":"id"' in out


def test_scrubs_query_style_payload():
    out = scrub_payloads("/api/update?payload=%3CO%3A8%3Aabc&x=1")
    assert "%3CO%3A8%3Aabc" not in out
    assert "x=1" in out


def test_keeps_plain_history_text():
    text = "第 2 轮获取 /www.zip，命中源码审计，sink 在 Api.php:61"
    assert scrub_payloads(text) == text
    assert not has_payload(text)


def test_planner_summary_hides_next_payloads():
    state = SimpleNamespace(
        current_results=[],
        planner=SimpleNamespace(
            latest_reflection={
                "finding_level": "L2",
                "summary": "存储型反序列化已确认",
                "next_payloads": ['O:8:"stdClass":1:{s:2:"id";s:3:"poc";}'],
            },
            confirmed_vulns=[],
            completed_directions=[],
        ),
        reflector=SimpleNamespace(reflection_log=[], persistent_insights=[]),
    )
    summary = PlannerMixin._build_planner_summary(None, state)
    assert "stdClass" not in summary
    assert "内容已隐藏" in summary


def test_history_of_goal_strips_payload_but_keeps_conclusion():
    goal = (
        "历史: 用 O:8:\"stdClass\":1:{s:2:\"id\";s:4:\"test\";} 试过一次，读到标记。\n"
        "【当前目标】/api/list 是否可触发反序列化"
    )
    out = _history_of_goal(goal)
    assert "stdClass" not in out
    assert "读到标记" in out
    assert "【当前目标】" not in out
