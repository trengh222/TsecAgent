# -*- coding: utf-8 -*-
"""SSRF / XXE / JWT 三个确证工具的判据测试。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deepagent import confirm  # noqa: E402


class FakeClient:
    def request(self, method, url, **kw):
        return {"status": 200, "text": "same", "content": b""}


def _patch_send(fn):
    old_send, old_pre = confirm._send, confirm.preflight
    confirm.preflight = lambda *a, **k: {"ok": True, "status": 200, "url": a[1] if len(a) > 1 else ""}
    confirm._send = fn
    return old_send, old_pre


class SsrfTests(unittest.TestCase):
    def test_marker_confirmed(self):
        def send(client, method, url, session="", timeout=15.0, data=None, headers=None):
            if "169.254.169.254" in url:
                return {"status": 200, "text": "ami-id\nsecurity-credentials", "len": 40}
            return {"status": 200, "text": "same", "len": 4}
        old = _patch_send(send)
        try:
            r = confirm.confirm_ssrf(FakeClient(), "http://t/a?p=1", "p")
        finally:
            confirm._send, confirm.preflight = old
        self.assertEqual(r["verdict"], confirm.CONFIRMED)

    def test_same_refuted(self):
        def send(client, method, url, session="", timeout=15.0, data=None, headers=None):
            return {"status": 200, "text": "same", "len": 4}
        old = _patch_send(send)
        try:
            r = confirm.confirm_ssrf(FakeClient(), "http://t/a?p=1", "p")
        finally:
            confirm._send, confirm.preflight = old
        self.assertEqual(r["verdict"], confirm.REFUTED)


class XxeTests(unittest.TestCase):
    def test_passwd_confirmed(self):
        def send(client, method, url, session="", timeout=15.0, data=None, headers=None):
            if data and "<!ENTITY" in str(data):
                return {"status": 200, "text": "root:x:0:0:root:/root:/bin/bash", "len": 40}
            return {"status": 200, "text": "same", "len": 4}
        old = _patch_send(send)
        try:
            r = confirm.confirm_xxe(FakeClient(), "http://t/api")
        finally:
            confirm._send, confirm.preflight = old
        self.assertEqual(r["verdict"], confirm.CONFIRMED)

    def test_no_entity_refuted(self):
        def send(client, method, url, session="", timeout=15.0, data=None, headers=None):
            return {"status": 200, "text": "same", "len": 4}
        old = _patch_send(send)
        try:
            r = confirm.confirm_xxe(FakeClient(), "http://t/api")
        finally:
            confirm._send, confirm.preflight = old
        self.assertEqual(r["verdict"], confirm.REFUTED)


def _jwt(head_b64="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", payload_b64="eyJzdWIiOiIxIn0", sig="sig"):
    return f"{head_b64}.{payload_b64}.{sig}"


class JwtTests(unittest.TestCase):
    def test_alg_none_confirmed(self):
        def send(client, method, url, session="", timeout=15.0, data=None, headers=None):
            tok = str((headers or {}).get("Authorization") or "")
            if tok.endswith("."):  # alg=none
                return {"status": 200, "text": "admin console", "len": 20}
            if "Bearer eyJ" in tok:
                return {"status": 401, "text": "unauthorized", "len": 12}
            return {"status": 401, "text": "unauthorized", "len": 12}
        old = _patch_send(send)
        try:
            r = confirm.confirm_jwt(FakeClient(), "http://t/admin", _jwt())
        finally:
            confirm._send, confirm.preflight = old
        self.assertEqual(r["verdict"], confirm.CONFIRMED)

    def test_alg_none_rejected_refuted(self):
        def send(client, method, url, session="", timeout=15.0, data=None, headers=None):
            return {"status": 401, "text": "unauthorized", "len": 12}
        old = _patch_send(send)
        try:
            r = confirm.confirm_jwt(FakeClient(), "http://t/admin", _jwt())
        finally:
            confirm._send, confirm.preflight = old
        self.assertEqual(r["verdict"], confirm.REFUTED)


if __name__ == "__main__":
    unittest.main()
