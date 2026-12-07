"""前端静态资源护栏：UTF-8 与结构完整性。

2026-12-04 踩过的坑：用 PowerShell `Get-Content -Raw | Set-Content -Encoding utf8`
去改 `web/index.html` 的版本号时，PS 5.1 会按 GBK 解码无 BOM 的 UTF-8 文件，
把整页中文写成「锛?鏂颁换鍔?」这种乱码，连引号属性都被吃掉。
这里用测试把「编码正确 + 关键结构存在」钉死，避免同类事故再次静默上线。
"""
from __future__ import annotations

import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "deepagent" / "web"

# GBK 往返典型产物（正常中文里不会连续出现这些字）
_MOJIBAKE = ("锛", "鏂", "鏈", "娓", "鍙", "鎺", "杞", "彇", "鐨")


def _read(name: str) -> str:
    return (WEB / name).read_text(encoding="utf-8")


def test_index_is_utf8_and_keeps_chinese():
    html = _read("index.html")
    for word in ("新任务", "发送", "授权目标的自主渗透测试"):
        assert word in html, f"index.html 丢了中文文案: {word}"
    assert '<meta charset="utf-8"' in html


def test_index_exposes_required_dom_ids():
    html = _read("index.html")
    for dom_id in ("stream", "input", "send", "newChat", "sessions", "conn",
                   "title", "runPill", "stopBtn", "clearMem", "maxIter", "welcome"):
        assert re.search(rf'id="{dom_id}"', html), f"index.html 缺少 #{dom_id}"


def test_web_assets_have_no_mojibake():
    for name in ("index.html", "app.css", "js/main.js", "js/ws.js", "js/render.js"):
        text = _read(name)
        bad = [c for c in _MOJIBAKE if c in text]
        assert not bad, f"{name} 出现乱码字符 {bad}"


def test_index_references_existing_assets_with_version():
    html = _read("index.html")
    m = re.search(r'/static/js/main\.js\?v=(\w+)', html)
    assert m, "index.html 未引用 /static/js/main.js?v=…"
    version = m.group(1)
    assert f"/static/app.css?v={version}" in html, "css 与 js 的版本号不一致"
    assert (WEB / "js" / "main.js").is_file()
    assert (WEB / "app.css").is_file()
