# -*- coding: utf-8 -*-
"""Layer 0 运行时契约：代码指纹、/health 身份、serve.py 的端口解析。"""
import importlib.util
import os
import time
from pathlib import Path

from deepagent import runtime_info as rt

_ROOT = Path(__file__).resolve().parents[1]


def _load_serve():
    spec = importlib.util.spec_from_file_location("serve_mod", _ROOT / "scripts" / "serve.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_fingerprint_changes_with_content(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("x = 1\n", encoding="utf-8")
    fp1 = rt.fingerprint_of([f], tmp_path)
    time.sleep(0.01)
    f.write_text("x = 22\n", encoding="utf-8")
    os.utime(f, None)
    fp2 = rt.fingerprint_of([f], tmp_path)
    assert fp1 and fp2 and fp1 != fp2


def test_fingerprint_ignores_runtime_artifacts(tmp_path):
    (tmp_path / "keep.py").write_text("y = 1\n", encoding="utf-8")
    (tmp_path / ".logs").mkdir()
    (tmp_path / ".logs" / "x.log").write_text("noise", encoding="utf-8")
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "s.json").write_text("{}", encoding="utf-8")
    paths = rt._scan_paths(tmp_path)
    rels = [p.relative_to(tmp_path).as_posix() for p in paths]
    assert rels == ["keep.py"]
    assert rt.code_fingerprint(tmp_path)


def test_identity_shape_and_port():
    ident = rt.identity(port=8012)
    assert set(ident) >= {"port", "pid", "started_at", "code_fp", "python"}
    assert ident["port"] == 8012
    assert ident["pid"] > 0
    assert len(ident["code_fp"]) == 16


def test_mismatch_detects_stale_code():
    local = rt.code_fingerprint()
    assert rt.mismatch({"code_fp": local}, local) is False
    assert rt.mismatch({"code_fp": "0" * 16}, local) is True
    assert rt.mismatch({}, local) is True
    assert rt.mismatch(None, local) is True


def test_parse_netstat_finds_listener_pid():
    serve = _load_serve()
    out = """
  TCP    127.0.0.1:8012         0.0.0.0:0              LISTENING       4242
  TCP    127.0.0.1:8000         0.0.0.0:0              LISTENING       11
  TCP    127.0.0.1:8013         0.0.0.0:0              ESTABLISHED     4242
"""
    assert serve._parse_netstat(out, 8012) == [4242]
    assert serve._parse_netstat(out, 9999) == []


def test_code_fingerprint_covers_project():
    fp = rt.code_fingerprint()
    assert len(fp) == 16
    # 改动 deepagent 下任一 py 文件都会变：这里直接改临时目录外的真实文件不安全，
    # 改用路径集合的规模断言（至少覆盖 runtime_info 自身与 chat_server）
    names = [p.name for p in rt._scan_paths()]
    assert "chat_server.py" in names and "runtime_info.py" in names
