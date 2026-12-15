"""gadget_scan 的 Java 分支：只给事实（readObject→sink、依赖名），不伪造 payload。"""
import pytest

from deepagent import gadget


JAVA_SRC = """
package com.demo;

import java.io.*;

public class Evil implements Serializable {
    private static final long serialVersionUID = 1L;

    private void readObject(ObjectInputStream in) throws Exception {
        in.defaultReadObject();
        Runtime.getRuntime().exec("id");
    }
}
"""

JAVA_PLAIN = """
public class Hello {
    public String greet() { return "hi"; }
}
"""


def _write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def test_scan_java_finds_read_object_sink(tmp_path):
    _write(tmp_path, "src/Evil.java", JAVA_SRC)
    r = gadget.scan(str(tmp_path))

    assert r["ok"] is True
    assert r["language"] == "java"
    assert r["java_files"] == 1 and r["php_files"] == 0
    hit = [c for c in r["candidates"] if c["class"] == "Evil"]
    assert hit and hit[0]["entry"] == "readObject"
    assert hit[0]["language"] == "java"
    assert hit[0]["sink"] == "command_exec"
    # Java 分支不能伪造可直接写入的 PHP 序列化 payload
    assert all(not c["payload"] for c in r["candidates"])


def test_scan_java_detects_library_by_jar_name(tmp_path):
    _write(tmp_path, "src/Evil.java", JAVA_SRC)
    (tmp_path / "WEB-INF" / "lib").mkdir(parents=True)
    (tmp_path / "WEB-INF" / "lib" / "commons-collections-3.2.2.jar").write_bytes(b"PK\x03\x04")
    r = gadget.scan(str(tmp_path))

    assert r["ok"]
    assert any("commons-collections" in str(v) for v in r["deps"].values()), r["deps"]


def test_scan_java_skips_class_without_magic_method(tmp_path):
    _write(tmp_path, "src/Hello.java", JAVA_PLAIN)
    _write(tmp_path, "src/Evil.java", JAVA_SRC)
    r = gadget.scan(str(tmp_path))

    classes = [c["class"] for c in r["candidates"]]
    assert "Evil" in classes
    assert "Hello" not in classes


def test_scan_forced_java_even_when_php_present(tmp_path):
    _write(tmp_path, "app/Api.php", "<?php class A { function __destruct(){ system($_GET[1]); } }")
    _write(tmp_path, "src/Evil.java", JAVA_SRC)

    auto = gadget.scan(str(tmp_path))
    forced = gadget.scan(str(tmp_path), language="java")

    assert auto["language"] == "php"
    assert forced["ok"] and forced["language"] == "java"
    assert forced["php_files"] == 1
    assert any(c["class"] == "Evil" for c in forced["candidates"])


def test_scan_java_missing_root():
    r = gadget.scan("Z:/definitely-not-exists-99213", language="java")
    assert r["ok"] is False
    assert r["candidates"] == []
