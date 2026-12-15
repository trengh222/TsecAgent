# -*- coding: utf-8 -*-
"""gadget_scan：从 PHP 源码里提取「魔术方法/读属性即调用 → 危险 sink」候选。

扫描器不写死框架/靶场信息：类名、字段名来自目标源码，命令与文件路径来自调用参数。
"""
from __future__ import annotations

from deepagent import gadget

_CHAIN = (
    "<?php\nnamespace demo;\n"
    "trait Attr {\n"
    "  private $data = [];\n  private $withAttr = [];\n"
    "  public function __get($n) { return $this->getAttr($n); }\n"
    "  public function getAttr($n) { return $this->getValue($n); }\n"
    "  public function getValue($n) {\n"
    "    $c = $this->withAttr[$n];\n"
    "    return $c($this->data[$n], $this->data);\n"
    "  }\n}\n"
    "class Model { use Attr; }\n"
    "namespace demo\\model;\nclass Pivot extends \\demo\\Model {}\n"
)


def test_scan_finds_magic_method_sink(tmp_path):
    (tmp_path / "Evil.php").write_text(
        "<?php\nnamespace demo;\nclass Evil {\n"
        "  public $cmd;\n"
        "  public function __destruct() { call_user_func($this->cmd); }\n"
        "}\n",
        encoding="utf-8",
    )
    out = gadget.scan(str(tmp_path), limit=5)
    assert out["ok"] is True
    assert out["candidates"], out
    c = out["candidates"][0]
    assert c["class"].endswith("Evil")
    assert "call_user_func" == c["sink"]
    assert c["payload"].startswith('O:9:"demo\\Evil"')


def test_scan_finds_dynamic_call_reachable_from_magic(tmp_path):
    (tmp_path / "Pivot.php").write_text(_CHAIN, encoding="utf-8")
    # 应用代码里真实读过的字段名——payload 的 key 应该从这些名字里来。
    (tmp_path / "Show.php").write_text(
        "<?php\n$row->alpha; $row->beta; echo $row->alpha;\n", encoding="utf-8")
    out = gadget.scan(str(tmp_path), limit=6)
    classes = [c["class"] for c in out["candidates"]]
    assert any(c.endswith("Pivot") for c in classes), classes
    piv = next(c for c in out["candidates"] if c["class"].endswith("Pivot"))
    assert piv["variant"] == "cmd"
    assert "array_map" in piv["payload"]
    # private 属性名必须带"声明类全名"
    assert "\x00demo\\Model\x00data" in piv["payload"]
    assert piv["marker"].startswith("marked")
    # key 来自源码读取过的字段，而不是写死的 id/name
    assert "alpha" in piv["payload"] and "beta" in piv["payload"]
    # 没给 paths 时不应出现任何靶场文件路径
    assert "/flag" not in piv["payload"]


def test_file_variant_only_with_explicit_paths(tmp_path):
    (tmp_path / "Pivot.php").write_text(_CHAIN, encoding="utf-8")
    (tmp_path / "Show.php").write_text("<?php\n$row->alpha; $row->beta;\n", encoding="utf-8")
    out = gadget.scan(str(tmp_path), limit=10, paths=["/etc/hostname"])
    files = [c for c in out["candidates"] if c.get("variant") == "file"]
    assert files, [c.get("variant") for c in out["candidates"]]
    assert "/etc/hostname" in files[0]["payload"]
    assert "array_map" in files[0]["payload"]
    # 同一路径重复读，不产生 readfile 警告
    assert "readfile" not in files[0]["payload"]


def test_scan_missing_root(tmp_path):
    out = gadget.scan(str(tmp_path / "nope"))
    assert out["ok"] is False
    assert out["candidates"] == []


def test_resolve_root_expands_temp_placeholder(monkeypatch, tmp_path):
    monkeypatch.setattr(gadget.tempfile, "gettempdir", lambda: str(tmp_path))
    assert gadget._resolve_root("$env:TEMP") == str(tmp_path)
    assert gadget._resolve_root("%TEMP%\\dump.zip").endswith("dump.zip")


def test_no_hardcoded_framework_names_in_source():
    import inspect

    src = inspect.getsource(gadget)
    for bad in ('"www.zip"', '"/flag"', '"AdminUser"', '"getValue"',
                '"getAttr"', '"withAttribute"', '"getRelationValue"'):
        assert bad not in src, bad
