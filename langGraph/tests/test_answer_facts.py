"""用户回答 → 结构化事实 / 追问去重 / 回答驱动续跑 的回归测试。

2026-12-02 `sess_vewqon19` 实测的三个问题，各对应这里的一组断言：
1. 用户给了后台账号口令，Planner 的 credentials 仍为空 → 拿后台口令去试前台登录，
   报告写"口令无效"；
2. 同一件事换个 blocked_at 措辞就再问一遍，连续 5 轮问同一类问题；
3. 回答里的 Cookie 没有注入 session，后续请求根本带不上。
"""
import pytest

from deepagent import answer_facts as af
from deepagent.context import PlannerContext


class TestExtract:
    def test_extract_credential_pair(self):
        facts = af.extract("后台账号是 admin，密码 12345，请用它登录")
        assert {"user": "admin", "pass": "12345"} in facts["credentials"]

    def test_extract_credential_slash_form(self):
        facts = af.extract("用 admin/12345 这个账号")
        assert {"user": "admin", "pass": "12345"} in facts["credentials"]

    def test_extract_cookie_and_url(self):
        facts = af.extract(
            "Cookie: adminsid=VALID; 后台地址 http://h/admin.php?m=ui&f=downloadtheme")
        assert {"name": "adminsid", "value": "VALID"} in facts["cookies"]
        assert any("downloadtheme" in u for u in facts["urls"])

    def test_extract_param_kv(self):
        facts = af.extract("参数 theme=/flag 这样传")
        names = [p["name"] for p in facts["params"]]
        assert "theme" in names

    def test_extract_ignores_url_as_credential(self):
        facts = af.extract("地址是 http://h:8080/admin.php?m=user&f=login")
        assert facts["credentials"] == []

    def test_extract_empty(self):
        assert af.is_empty(af.extract("好"))
        assert af.render_block(af.extract("好")) == ""


class TestRenderAndApply:
    def test_render_block_lists_facts(self):
        text = af.render_block({"credentials": [{"user": "admin", "pass": "12345"}],
                                "cookies": [{"name": "adminsid", "value": "VALID"}],
                                "urls": [], "params": []})
        assert "admin / 12345" in text
        assert "adminsid=VALID" in text
        assert "不要再问" in text

    def test_apply_to_planner_adds_credentials_and_closes_question(self):
        planner = PlannerContext()
        planner.user_questions = [{"id": "Q1", "question": "后台账号?", "kind": "credential",
                                   "status": "pending"}]
        stats = af.apply_to_planner(planner, {"credentials": [{"user": "admin", "pass": "12345"}],
                                              "cookies": [], "urls": [], "params": []})
        assert stats["credentials"] == 1
        assert planner.credentials[0]["user"] == "admin"
        assert planner.credentials[0]["source"] == "user_answer"
        assert planner.user_questions[0]["status"] == "answered"
        # 幂等：同一组不再重复追加
        af.apply_to_planner(planner, {"credentials": [{"user": "admin", "pass": "12345"}],
                                      "cookies": [], "urls": [], "params": []})
        assert len(planner.credentials) == 1

    def test_apply_goal_recovers_facts_from_resume_text(self):
        planner = PlannerContext()
        goal = ("【继续上次被卡点打断的测试任务】\n"
                "【服务端已从你的回答里解析出下列前提事实——直接使用，不要再问同一件事】\n"
                "- 账号口令: admin / 12345\n"
                "- 会话 Cookie: adminsid=VALID\n")
        stats = af.apply_goal(planner, goal)
        assert stats["credentials"] == 1
        assert planner.auth_session == "user_cookie"


class TestDedup:
    def test_similar_and_is_repeat(self):
        a = "链路「chain-1」卡在「后台会话」，下一步是「定位后台入口并 cred_spray 默认口令」"
        b = "链路「chain-1」卡在「获取数据库配置」，下一步是「定位后台入口并 cred_spray 默认口令」"
        assert af.similar(a, b) > 0.6
        assert af.is_repeat(b, [a])

    def test_different_questions_not_repeat(self):
        a = "后台还差一个能登录的账号：①账号/口令；②会话 Cookie；③用字典继续"
        b = "接口「/admin.php?m=ui&f=editTemplate」缺正确的参数名/格式：①完整请求；②表单 HTML"
        assert not af.is_repeat(b, [a])


class TestFallbackAsksOnce:
    def _state(self):
        class _S:
            pass

        st = _S()
        st.execution_round = 3
        st.current_goal = "对 http://127.0.0.1:28935/ 做渗透测试"
        st.planner = PlannerContext()
        st.planner.chains = [{"id": "chain-1", "name": "chain-1",
                              "blocked_at": "后台会话", "next": "定位后台入口"}]
        st.planner.test_plan = {"directions": []}
        return st

    def test_same_semantic_question_asked_once(self):
        from deepagent.graph_support import _fallback_questions

        st = self._state()
        first = _fallback_questions(st)
        assert first == 1
        q1 = st.planner.user_questions[0]["question"]
        # 换一个措辞描述同一件事：应当被去重挡住
        st.planner.chains[0]["blocked_at"] = "后台会话（需要管理员登录）"
        st.planner.chains[0]["next"] = "定位后台入口并登录"
        second = _fallback_questions(st)
        assert second == 0
        assert st.planner.asked_texts and q1 in st.planner.asked_texts

class TestUrlNormalize:
    def test_fullwidth_url_is_normalized(self):
        from deepagent.mcp.executors.http_client import _normalize_text

        raw = "http：／／127.0.0.1:28935／admin.php？m=ui＆f=downloadtheme"
        out = _normalize_text(raw)
        assert out == "http://127.0.0.1:28935/admin.php?m=ui&f=downloadtheme"
        assert all(ord(ch) < 128 for ch in out)

    def test_zero_width_and_space_removed(self):
        from deepagent.mcp.executors.http_client import _normalize_text

        out = _normalize_text("http://a/b?x=1\u200b y z")
        assert "\u200b" not in out and " " not in out

    def test_bytes_passthrough(self):
        from deepagent.mcp.executors.http_client import _normalize_text

        assert _normalize_text(b"abc") == b"abc"
        assert _normalize_text(3) == 3

    def test_params_space_not_double_encoded(self, monkeypatch):
        import httpx
        from urllib.parse import parse_qs, urlparse
        from deepagent.mcp.executors.http_client import HttpClient

        seen = {}

        def handler(request):
            seen["url"] = str(request.url)
            return httpx.Response(200, text="ok")

        client = HttpClient({})
        fake = httpx.Client(transport=httpx.MockTransport(handler))
        monkeypatch.setattr(client, "_build_client", lambda session, proxy: fake)
        out = client.request("GET", "http://127.0.0.1:9/ping",
                             params={"host": "1 | type flag.txt"}, save=False)
        assert out.get("ok") is True
        q = parse_qs(urlparse(seen["url"]).query)
        assert q.get("host") == ["1 | type flag.txt"]
        assert "%2520" not in seen["url"]
