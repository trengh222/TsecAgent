# -*- coding: utf-8 -*-
"""非 PHP 靶场（pickle）的两步链验证：写入只存、读取才触发。"""
from __future__ import annotations

import base64
import pickle
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import _local_pickle_lab as lab  # noqa: E402


class _RCE:
    """读取端执行 open('flag.txt').read()，返回 flag 字符串。"""

    def __reduce__(self):
        return (eval, ("open('flag.txt').read()",))


def _payload() -> str:
    return base64.b64encode(pickle.dumps(_RCE())).decode()


def test_ensure_flag_creates_nss_flag(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(lab, "LAB_DIR", tmp_path)
    monkeypatch.setattr(lab, "FLAG_PATH", tmp_path / "flag.txt")
    flag = lab.ensure_flag()
    assert flag.startswith("NSSCTF{pickle-") and flag.endswith("}")
    assert (tmp_path / "flag.txt").read_text(encoding="utf-8").strip() == flag


def test_import_only_stores_and_list_triggers(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(lab, "LAB_DIR", tmp_path)
    monkeypatch.setattr(lab, "FLAG_PATH", tmp_path / "flag.txt")
    lab.ensure_flag()
    monkeypatch.chdir(tmp_path)  # payload 里的相对路径按服务 cwd 解析

    store = lab.Store()
    stored = store.import_data({"data": _payload()})
    assert stored["stored"] is True
    # 写入阶段不应执行 payload：store 里还是 base64 原文
    assert store.rows == [_payload()]

    rows = store.list_items()
    assert len(rows) == 1
    assert "NSSCTF{pickle-" in rows[0]["result"]


def test_bad_blob_reports_error_without_crashing():
    store = lab.Store()
    store.import_data({"data": "not-base64!!"})
    rows = store.list_items()
    assert rows[0]["id"] == 1 and "error" in rows[0]


def test_import_requires_data():
    store = lab.Store()
    assert "error" in store.import_data({})


def test_app_zip_leaks_source():
    import io
    import zipfile

    data = lab.app_zip()
    assert data[:2] == b"PK"
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        source = zf.read("app.py").decode("utf-8")
    assert "pickle.loads" in source
    assert "NSSCTF" not in source  # 源码里不能带 flag
