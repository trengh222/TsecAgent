"""内置弱口令字典随仓库分发（2026-12-04）。

背景：默认字典目录原先是 `E:\\notebook\\字典`，在别的机器上不存在，
`cred_spray large` 900 组实际只跑了产品默认口令，26506 的 admin/12345 没被覆盖。
现在字典文件复制进 `deepagent/knowledge/reference/wordlists/password.txt`，
默认路径指向包内，仅 `WORDLIST_DIR` 环境变量可覆盖。
"""

from pathlib import Path

from deepagent import cred_spray, graph_support


def test_default_wordlist_dir_inside_package():
    d = Path(cred_spray._DEFAULT_WORDLIST_DIR)
    assert d.is_dir(), f"内置字典目录不存在: {d}"
    assert (d / "password.txt").is_file(), "内置 password.txt 未随仓库分发"
    assert "notebook" not in str(d).lower(), "默认字典路径仍在引用外部目录"


def test_graph_support_wordlist_dir_matches_cred_spray():
    assert Path(graph_support._WORDLIST_DIR).resolve() == Path(
        cred_spray._DEFAULT_WORDLIST_DIR
    ).resolve()


def test_bundled_password_file_covers_common_admin_creds():
    # medium(500) 前缀足够覆盖字典前几十行，admin/12345 必须命中（26506 的真实口令）
    pairs = cred_spray.load_creds("medium", product="chanzhi")
    assert ("admin", "12345") in pairs
    assert any(p == "123456" for _, p in pairs)
    assert len(pairs) > 100


def test_wordlist_env_override(tmp_path, monkeypatch):
    d = tmp_path / "wl"
    d.mkdir()
    (d / "password.txt").write_text("only-pass-xyz\n", encoding="utf-8")
    monkeypatch.setenv("WORDLIST_DIR", str(d))
    pairs = cred_spray.load_creds("small")
    assert ("admin", "only-pass-xyz") in pairs


def test_explicit_wordlist_dir_does_not_poison_default(tmp_path):
    """回归：load_creds(wordlist_dir=...) 不得永久改写进程默认字典目录。

    2026-12-04 全量测试里，test_cred_spray 用临时目录调用后，默认目录被改成 tmp，
    导致后续 test_creds_bundled 找不到内置词典。
    """
    default = cred_spray._DEFAULT_WORDLIST_DIR
    cred_spray.load_creds(mode="small", wordlist_dir=str(tmp_path))
    assert cred_spray._DEFAULT_WORDLIST_DIR == default
    pairs = cred_spray.load_creds("medium", product="chanzhi")
    assert ("admin", "12345") in pairs
