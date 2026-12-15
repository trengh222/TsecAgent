# -*- coding: utf-8 -*-
"""source_audit 的 POP gadget 扫描：魔术方法体内的危险调用要能被列出来。"""
import io
import zipfile

from deepagent.source_audit import audit_zip


def _zip(tmp_path):
    php = """
<?php
class Evil {
    public $fn;
    public $arg;
    public function __destruct() {
        call_user_func($this->fn, $this->arg);
    }
}
"""
    p = tmp_path / "src.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("app/controller/Api.php", "<?php\nclass Api { public function index() { system($_GET['c']); } }\n")
        z.writestr("app/model/Evil.php", php)
        z.writestr("route/route.php", "<?php\nRoute::get('api/list', 'Api/list');\n")
    return str(p)


def test_gadgets_and_routes_extracted(tmp_path):
    got = audit_zip(_zip(tmp_path))
    assert got["ok"] is True
    g = got["gadgets"]
    assert any(x["method"] == "destruct" and x["call"] == "call_user_func" for x in g)
    assert any("Evil.php" in x["file"] for x in g)
    assert any("api/list" in r for r in got["route_lines"])
