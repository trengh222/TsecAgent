"""Layer 1：事实仓库按目标隔离（2026-12-05 21824→26506 串扰的回归测试）。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deepagent import caido_facts as cf  # noqa: E402


def _fact(url: str = "http://a:1/x", target_fp: str = "") -> cf.Fact:
    return cf.Fact(type="endpoint", key=f"GET {url}", value={"url": url, "status": 200},
                   source="test", target_fp=target_fp)


def test_path_includes_target_slug():
    s = cf.FactStore("lab24868", path=None, target_fp="http://node:24868")
    assert s.path.name.startswith("lab24868.")
    assert "node_24868" in s.path.name
    assert s.path.name.endswith(".facts.jsonl")


def test_same_session_different_target_does_not_crosstalk(tmp_path, monkeypatch):
    monkeypatch.setattr(cf, "_store_dir", lambda: tmp_path)
    cf._STORES.clear()
    a = cf.for_session("lab", target_fp="http://a:1")
    assert a.add(_fact("http://a:1/x")) is True
    assert a.save() is True

    b = cf.for_session("lab", target_fp="http://a:2")
    assert b.path != a.path
    assert b.load() == 0                    # 旧目标的事实不进新仓库
    assert b.add(_fact("http://a:2/y")) is True
    assert b.save() is True

    a2 = cf.for_session("lab", target_fp="http://a:1")
    assert a2.load() == 1
    assert {f.value["url"] for f in a2.all()} == {"http://a:1/x"}
    assert cf.for_session("lab", target_fp="http://a:2").load() == 1


def test_add_rejects_foreign_target_fact(tmp_path):
    a = cf.FactStore("lab", path=tmp_path / "f.jsonl", target_fp="http://a:1")
    assert a.add(_fact("http://b:9/x", target_fp="http://b:9")) is False
    assert a.all() == []


def test_add_stamps_target_and_port(tmp_path):
    a = cf.FactStore("lab", path=tmp_path / "f.jsonl", target_fp="http://a:1")
    fact = _fact("http://a:1/admin.php")
    assert a.add(fact) is True
    assert fact.target_fp == "http://a:1"
    assert fact.port == 1


def test_legacy_facts_without_target_are_dropped(tmp_path):
    p = tmp_path / "legacy.jsonl"
    old = _fact("http://a:1/old")
    old.target_fp = ""
    p.write_text(cf.json.dumps(old.to_dict(), ensure_ascii=False) + "\n", encoding="utf-8")
    store = cf.FactStore("lab", path=p, target_fp="http://a:1")
    assert store.load() == 0


def test_active_target_switches_store(tmp_path, monkeypatch):
    monkeypatch.setattr(cf, "_store_dir", lambda: tmp_path)
    cf._STORES.clear()
    s1 = cf.for_session("s1", target_fp="http://a:1")
    assert s1.target_fp == "http://a:1"
    cf.set_active_session("s1", "http://a:1")
    assert cf.for_session() is s1
    cf.set_active_session("s1", "http://a:2")
    s2 = cf.for_session()
    assert s2 is not s1 and s2.target_fp == "http://a:2"
    cf.reset_session("s1")
    assert not [k for k in cf._STORES if k.startswith("s1|")]
