# -*- coding: utf-8 -*-
"""targets.yaml 结构校验：id 唯一、启用的靶场有 health/expect、模板可复用。"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

TARGETS = Path(__file__).resolve().parents[1] / "eval" / "targets.yaml"


def _conf() -> dict:
    return yaml.safe_load(TARGETS.read_text(encoding="utf-8")) or {}


def test_targets_and_templates_shape():
    conf = _conf()
    targets = conf.get("targets") or []
    templates = conf.get("templates") or []
    assert targets and templates
    ids = [t["id"] for t in targets + templates]
    assert len(ids) == len(set(ids)), "目标 id 必须唯一"
    for item in targets + templates:
        assert str(item.get("url") or "").startswith("http")
        assert "NSSCTF" in str(item.get("expect", {}).get("artifact_regex", "")) or \
            item.get("expect", {}).get("must_log")


def test_enabled_targets_have_health_and_goal():
    conf = _conf()
    for target in conf.get("targets") or []:
        assert target.get("goal"), target["id"]
        assert target.get("health"), f"{target['id']} 缺少 health"
        health = target["health"]
        assert health.get("expect_status") is not None or health.get("expect_text")


def test_remote_php_template_has_login_and_dirty_guard():
    conf = _conf()
    tpl = next(t for t in conf["templates"] if t["id"] == "php-deser-nss")
    assert tpl["health"]["login"]["expect_text"]
    assert 500 in tpl["health"]["dirty_status"]
    assert tpl["require_clean"] is True


def test_goal_supports_url_placeholder():
    conf = _conf()
    for target in conf.get("targets") or []:
        assert "{url}" in target["goal"], target["id"]
