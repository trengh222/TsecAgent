"""流量事实层单测：原文解析、五个 parser、基线聚合、仓储去重与渲染。"""

from __future__ import annotations

import json

from deepagent import caido_facts as cf


RAW_REQ = (
    "POST /admin.php?m=user&f=login HTTP/1.1\n"
    "Host: 127.0.0.1:28935\n"
    "Content-Type: application/x-www-form-urlencoded\n"
    "Cookie: PHPSESSID=abc\n"
    "\n"
    "account=admin&password=12345"
)
RAW_RESP = (
    "HTTP/1.1 302 Found\n"
    "Location: /admin.php?m=admin&f=index\n"
    "Set-Cookie: adminsid=VALID; Path=/; HttpOnly\n"
    "Content-Length: 0\n"
    "\n"
)


def test_parse_raw_pair_reads_request_and_response():
    flow = cf.parse_raw_pair(RAW_REQ, RAW_RESP, flow_id=7)
    assert flow.method == "POST"
    assert flow.url == "/admin.php?m=user&f=login"
    assert flow.status == 302
    assert flow.req_headers["content-type"] == "application/x-www-form-urlencoded"
    assert flow.resp_headers["location"] == "/admin.php?m=admin&f=index"
    assert "account=admin" in flow.req_body
    assert flow.length == 0


def test_endpoint_and_param_facts_extracted():
    flow = cf.parse_raw_pair(
        "GET /admin.php?m=ui&f=downloadtheme&theme=L2ZsYWc HTTP/1.1\n\n", RAW_RESP)
    flow.status, flow.length = 200, 27
    kinds = {f.type for f in cf.facts_from_flow(flow)}
    assert cf.T_ENDPOINT in kinds and cf.T_PARAM in kinds
    param = [f for f in cf.facts_from_flow(flow) if f.type == cf.T_PARAM][0]
    assert param.value["params"] == ["f", "m", "theme"]
    assert param.value["values"]["theme"] == "L2ZsYWc"


def test_json_body_params_are_facts():
    flow = cf.Flow(method="POST", url="http://h/api/login", status=200, length=100,
                   req_headers={"content-type": "application/json"},
                   req_body=json.dumps({"username": "a", "password": "b"}))
    params = [f for f in cf.facts_from_flow(flow) if f.type == cf.T_PARAM]
    assert params and params[0].value["params"] == ["password", "username"]


def test_auth_facts_for_admin_page_and_login_form():
    admin = cf.Flow(method="GET", url="http://h/admin.php?m=admin&f=index", status=200,
                    length=547, resp_body="<a>退出登录</a>")
    assert any(f.type == cf.T_AUTH_STATE for f in cf.facts_from_flow(admin))
    login = cf.Flow(method="GET", url="http://h/admin.php?m=user&f=login", status=200,
                    length=9513, resp_body="<input type='password' name='password'>")
    facts = [f for f in cf.facts_from_flow(login) if f.type == cf.T_AUTH_STATE]
    assert facts and "login_form" in facts[0].key


def test_login_shell_page_is_not_auth_state():
    """200 + 后台路径 + JS 跳转壳页，不能算"已进后台"。"""
    shell = cf.Flow(method="GET", url="http://h/admin.php?m=admin&f=index", status=200,
                    length=219, resp_body="<script>self.location='/admin.php?m=user&f=login'</script>")
    facts = [f for f in cf.facts_from_flow(shell) if f.type == cf.T_AUTH_STATE]
    assert not any("admin_page_open" in f.key for f in facts)


def test_error_facts_sql_and_waf():
    sqli = cf.Flow(method="GET", url="http://h/item?id=1", status=500, length=900,
                   resp_body="You have an error in your SQL syntax; near '1''")
    assert any(f.value.get("kind") == "sql" for f in cf.facts_from_flow(sqli))
    waf = cf.Flow(method="GET", url="http://h/item?id=1", status=403, length=300,
                  resp_body="Request blocked by Web Application Firewall")
    assert any(f.value.get("kind") == "waf" for f in cf.facts_from_flow(waf))


def test_tech_facts_from_headers_and_cookies():
    flow = cf.Flow(method="GET", url="http://h/", status=200, length=800,
                   resp_headers={"server": "nginx/1.14.2", "x-powered-by": "PHP/5.6.40",
                                 "set-cookie": "PHPSESSID=x; Path=/"},
                   resp_body="<html><meta name='generator' content='WordPress 6.4'></html>")
    techs = [f for f in cf.facts_from_flow(flow) if f.type == cf.T_TECH]
    joined = " ".join(f.key for f in techs)
    assert "nginx" in joined and "php" in joined.lower()
    assert any(f.value.get("version") for f in techs)


def test_secret_facts_jwt_and_cloud_key():
    flow = cf.Flow(method="GET", url="http://h/app.js", status=200, length=5000,
                   resp_body="var t='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk';\nAKIAABCDEFGHIJKLMNOP")
    facts = [f for f in cf.facts_from_flow(flow) if f.type == cf.T_SECRET]
    kinds = {f.value.get("kind") for f in facts}
    assert "jwt" in kinds and "cloud_key" in kinds


def test_proxy_gateway_page_is_not_fact():
    """代理 502 页不是目标响应：任何 parser 都不该产事实。"""
    flow = cf.Flow(method="GET", url="http://h/x", status=502, length=9123,
                   resp_body="<html><title>502 Bad Gateway</title>nginx</html>")
    assert cf.facts_from_flow(flow) == []


def test_derive_baseline_needs_three_samples_and_majority():
    flows = [cf.Flow(id=i, url=f"http://h/soft?p={i}", status=200, length=115) for i in range(4)]
    flows.append(cf.Flow(id=9, url="http://h/soft?p=x", status=200, length=500))
    facts = cf.derive_baselines(flows)
    assert len(facts) == 1
    assert facts[0].value == {"status": 200, "len": 115, "samples": 4, "total": 5}
    assert cf.derive_baselines(flows[:2]) == []


def test_store_dedupes_and_raises_confidence(tmp_path):
    store = cf.FactStore("u1", path=tmp_path / "u1.jsonl")
    flow = cf.Flow(method="GET", url="http://h/admin.php?m=admin&f=index", status=200,
                   length=547, resp_body="<a>退出登录</a>")
    first = store.ingest_flow(flow)
    second = store.ingest_flow(flow)
    assert first >= 1 and second == 0
    fact = [f for f in store.all(cf.T_AUTH_STATE)][0]
    assert fact.count == 2 and fact.confidence > cf.CONF_PARSED


def test_store_persist_and_reload(tmp_path):
    path = tmp_path / "s.jsonl"
    store = cf.FactStore("s1", path=path)
    store.ingest_flow(cf.Flow(method="GET", url="http://h/admin/", status=200, length=600))
    assert store.save() and path.exists()
    again = cf.FactStore("s1", path=path)
    assert again.load() == len(store.all())
    assert again.query(cf.T_ENDPOINT)


def test_baseline_lookup_and_render_hint():
    store = cf.FactStore("h1", path=cf._store_dir() / "_test_h1.jsonl")
    flows = [cf.Flow(id=i, url="http://h/admin.php?x=1", status=200, length=70) for i in range(3)]
    store.ingest_flows(flows)
    base = store.baseline_for("http://h/admin.php?theme=/flag")
    assert base and base.value["len"] == 70
    text = cf.render_hint(store)
    assert "流量事实" in text and "兜底页基线" in text
    assert "probe_param" in text


def test_flow_from_result_ignores_non_http():
    assert cf.flow_from_result({"output": "plain text"}) is None
    flow = cf.flow_from_result({
        "task": {"tool": "http_request", "arguments": {"method": "get", "url": "http://h/a?x=1"}},
        "output": {"status": 200, "len": 12, "headers": {"Set-Cookie": "a=1"},
                   "text": "<html>ok</html>"},
    })
    assert flow is not None and flow.method == "GET" and flow.status == 200
    assert flow.resp_headers.get("set-cookie") == "a=1"


def test_render_report_groups_by_type():
    store = cf.FactStore("r1", path=cf._store_dir() / "_test_r1.jsonl")
    store.ingest_flow(cf.Flow(method="GET", url="http://h/admin/", status=200, length=600,
                              resp_headers={"server": "nginx"}))
    text = cf.render_report(store)
    assert text.startswith("## 流量事实") and "入口" in text
