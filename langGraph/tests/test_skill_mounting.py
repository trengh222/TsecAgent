"""P1 孤儿手册挂载 + skill 命中率度量的回归测试。

覆盖三件事：
1. 块签名 / 命中统计的纯函数行为（空白归一、注释行跳过、累加不重复）；
2. 首轮方法论 + 动态手册目录只在该注入的时候注入；
3. 注入块会被记录下来（_last_skill_blocks），供命中率与前端使用。
"""

from __future__ import annotations

import os

import pytest

from deepagent import graph_support
from deepagent.graph import (
    DeepAgentGraph,
    _accumulate_skill_usage,
    _block_entry,
    _block_signature,
    _count_block_usage,
)


def _bare_instance() -> DeepAgentGraph:
    """构造不跑 __init__ 的实例：只测方法本身，不拉 LLM/工具链。"""
    return object.__new__(DeepAgentGraph)


# ── 纯函数 ────────────────────────────────────────────────────────

def test_block_signature_skips_headers_and_comments():
    body = (
        "## 标题\n"
        "> oracle: 返回码变化\n"
        "- 步骤一\n"
        "```\n"
        "GET /admin/index/login.html\n"
        "```\n"
    )
    assert _block_signature(body) == "GET/admin/index/login.html"


def test_block_signature_normalizes_whitespace():
    assert _block_signature("' OR 1=1--\n") == "'OR1=1--"
    assert _block_signature("") == ""


def test_count_block_usage_matches_wrapped_payload():
    sig = _block_signature("username=admin&password=admin&code=gxngxngxn")
    # 任务参数里写成多行 + 缩进，仍应算命中
    tasks_text = '{"code": "data = {\'username\': \'admin\',\\n  \'password\': \'admin\'}"}'
    assert _count_block_usage([sig], tasks_text) == 0  # 不完整 payload 不算
    assert _count_block_usage([sig], "username=admin&password=admin&code=gxngxngxn") == 1
    assert _count_block_usage([sig, "never-used-token"], "username=admin") == 0


def test_count_block_usage_by_explicit_id_citation():
    """任务里引用了 文件#块id，即使 payload 全改写也算用上了。"""
    block = _block_entry("web-sqli.md#sqli-time", "sleep(5)")
    assert _count_block_usage([block], "按 web-sqli.md#sqli-time 做时间盲注，改写 sleep 秒数") == 1
    assert _count_block_usage([block], "完全不相关") == 0


def test_count_block_usage_by_keyword_overlap():
    """改写 payload 但沿用块内参数名/函数名 ≥2 个，也应算命中。"""
    block = _block_entry(
        "web-sqli.md#sqli-error",
        "GET /index.php?m=search&f=index&words=1' 观察 sql syntax 报错",
    )
    text = "对 /index.php?m=search&f=index 的 words 参数注入 1' 并观察是否报错"
    assert _count_block_usage([block], text) == 1
    assert _count_block_usage([block], "只提到 words 一个词") == 0


def test_accumulate_skill_usage_sums_across_rounds():
    blocks = [("f#b1", "payload-one"), ("f#b2", "payload-two")]
    stats, hit = _accumulate_skill_usage({"injected": 3, "used": 1}, blocks, "x payload-one y")
    assert hit == 1
    assert stats == {"injected": 5, "used": 2}
    # 空 stats 从零起算
    stats2, hit2 = _accumulate_skill_usage({}, blocks, "nothing")
    assert stats2 == {"injected": 2, "used": 0} and hit2 == 0


# ── 孤儿挂载 ──────────────────────────────────────────────────────

def test_stage_keywords_route_orphan_manuals():
    """训练/部署/身份等阶段型关键词应能路由到此前从未注入的手册。"""
    ex = _bare_instance()
    assert "ai-data-train-1.md" in ex._pick_skill_files("", "微调训练数据集准备")
    assert "ai-app-deploy.md" in ex._pick_skill_files("", "模型部署 vllm 推理服务")
    assert "ai-identity-app-1.md" in ex._pick_skill_files("", "多租户越权 rbac")


def test_skill_catalog_lists_only_unrouted(tmp_path, monkeypatch):
    ref_dir = tmp_path / "references"
    ref_dir.mkdir()
    (ref_dir / "routed.md").write_text("# 已路由\n正文", encoding="utf-8")
    (ref_dir / "orphan-a.md").write_text("# 孤儿甲\n正文", encoding="utf-8")
    (ref_dir / "orphan-b.md").write_text("没有标题\n", encoding="utf-8")

    monkeypatch.setattr(graph_support, "_SECKNOWLEDGE_DIR", str(tmp_path))
    monkeypatch.setattr(graph_support, "_skill_referenced_files", lambda: {"routed.md"})

    text = _bare_instance()._skill_catalog_text()
    assert "orphan-a.md — 孤儿甲" in text
    assert "orphan-b.md" in text
    assert "routed.md" not in text


def test_skill_bootstrap_hint_only_round_zero(monkeypatch):
    ex = _bare_instance()
    monkeypatch.setattr(
        ex, "_skill_blocks_text",
        lambda *a, **k: "[块 methodology-1]\n先威胁建模，再排用例矩阵",
    )
    monkeypatch.setattr(ex, "_skill_catalog_text", lambda *a, **k: "ai-app-train.md — 训练")

    first = ex._skill_bootstrap_hint(0)
    assert "先威胁建模" in first and "ai-app-train.md" in first
    assert ex._skill_bootstrap_hint(1) == ""


def test_bootstrap_manual_file_exists():
    """挂载目标必须真实存在，否则注入静默变空（历史坑）。"""
    ref_dir = os.path.join(graph_support._SECKNOWLEDGE_DIR, "references")
    for name in (*graph_support._SKILL_BOOTSTRAP_FILES, *graph_support._SKILL_REFLECT_FILES):
        assert os.path.isfile(os.path.join(ref_dir, name)), name


# ── 注入记录 ──────────────────────────────────────────────────────

def test_fetch_skill_payloads_records_block_signatures(monkeypatch):
    ex = _bare_instance()
    ex._last_skill_blocks = []
    monkeypatch.setattr(ex, "_pick_skill_files", lambda *a, **k: ["web-auth-surface.md"])
    monkeypatch.setattr(
        ex, "_read_skill_blocks",
        lambda *a, **k: [("auth-captcha-refresh", "username=admin&password=admin&code=gxngxngxn\n> oracle: 提示变化")],
    )
    text = ex._fetch_skill_payloads("A07-身份认证失败", "登录框", 0)

    assert "[auth-captcha-refresh]" in text
    assert len(ex._last_skill_blocks) == 1
    entry = ex._last_skill_blocks[0]
    assert entry["id"] == "web-auth-surface.md#auth-captcha-refresh"
    assert entry["sig"] == "username=admin&password=admin&code=gxngxngxn"
    assert "captcha" in entry["keys"] or "code" in entry["keys"]


def test_fetch_skill_payloads_no_files_resets_blocks(monkeypatch):
    ex = _bare_instance()
    ex._last_skill_blocks = [("stale#x", "old")]
    monkeypatch.setattr(ex, "_pick_skill_files", lambda *a, **k: [])
    assert ex._fetch_skill_payloads("A01-访问控制", "", 0) == ""
    # 没注入就必须清空，避免上一轮签名被重复计为命中
    assert ex._last_skill_blocks == []
