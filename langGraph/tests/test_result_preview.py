"""工具结果预览的单元测试：截断必须自报总长，http_* 必须带指纹头。

背景（2026-11-25 chan22321c 第 3 轮）：execute_python 打回 21655B 首页，预览被
截到 800 字符后，Reflector 把「预览 800 字符」当成「响应 805 字节」，据此判
「三个 payload 响应完全一致」。预览必须自带真实长度，且 http_* 的
{status, len, elapsed, text} 结构必须能出预览（原先只认 stdout/content，全空）。
"""

from types import SimpleNamespace

from deepagent.chat_server import _extract_results


def _state(results):
    return SimpleNamespace(current_results=results)


def test_http_output_gets_fingerprint_head_and_true_len():
    body = "x" * 21655
    res = {
        "tool": "http_request",
        "success": True,
        "output": {
            "ok": True, "status": 200, "len": 21655, "elapsed": 0.25,
            "headers": {"Server": "nginx/1.14.2"}, "text": body,
        },
    }
    got = _extract_results(_state([res]))[0]
    preview = got["output_preview"]
    assert preview.startswith("HTTP 200 · 21655B · 0.25s"), preview[:80]
    assert "已截断" in preview and "21655" in preview
    assert got["meta"]["resp_len"] == "21655"
    assert got["meta"]["status_code"] == "200"


def test_python_stdout_truncation_reports_total_chars():
    res = {
        "tool": "execute_python",
        "success": True,
        "output": {"stdout": "200\n" + "y" * 5000},
    }
    preview = _extract_results(_state([res]))[0]["output_preview"]
    assert "已截断" in preview and "5004" in preview


def test_short_output_has_no_truncation_marker():
    res = {
        "tool": "execute_python",
        "success": True,
        "output": {"stdout": "200\nhello"},
    }
    preview = _extract_results(_state([res]))[0]["output_preview"]
    assert preview == "200\nhello"
    assert "已截断" not in preview
