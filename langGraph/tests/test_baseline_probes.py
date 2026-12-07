"""基础测试矩阵（baseline_probes）单测。"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deepagent import baseline_probes  # noqa: E402


def test_probes_for_exact_and_alias():
    assert len(baseline_probes.probes_for("登录/认证")) >= 2
    assert baseline_probes.probes_for("登录认证") == baseline_probes.probes_for("登录/认证")
    assert baseline_probes.probes_for("auth") == baseline_probes.probes_for("登录/认证")
    assert baseline_probes.probes_for("未知场景") == []


def test_matrix_covers_fourteen_scenarios():
    names = ["登录/认证", "API 接口", "文件上传", "搜索/查询", "支付/订单",
             "密码重置/找回", "注册流程", "评论/留言", "个人中心/用户信息",
             "文件下载/读取", "短信/验证码", "后台管理", "SSRF/URL 跳转", "文件包含"]
    for name in names:
        probes = baseline_probes.probes_for(name)
        assert 2 <= len(probes) <= 3, (name, probes)


def test_render_hint_lists_identified_scenarios():
    scenarios = [{"name": "登录/认证"}, {"name": "后台管理"}, {"name": "不存在的场景"}]
    hint = baseline_probes.render_hint(scenarios, max_chars=2000)
    assert "基础测试矩阵" in hint
    assert "◆ 登录/认证" in hint
    assert "◆ 后台管理" in hint
    assert "不存在的场景" not in hint
    assert "test_plan" in hint


def test_render_hint_empty_or_invalid():
    assert baseline_probes.render_hint([]) == ""
    assert baseline_probes.render_hint([{"name": ""}, "junk", None]) == ""


def test_render_hint_truncates():
    scenarios = [{"name": n} for n in ("登录/认证", "后台管理", "文件上传", "文件包含")]
    hint = baseline_probes.render_hint(scenarios, max_chars=60)
    assert len(hint) <= 60


def test_stats_counts_matrix_coverage():
    scenarios = [{"name": "登录/认证"}, {"name": "auth 登录"}, {"name": "未知"}]
    stats = baseline_probes.stats(scenarios)
    assert stats["scenarios"] == 3
    assert stats["with_matrix"] == 2
