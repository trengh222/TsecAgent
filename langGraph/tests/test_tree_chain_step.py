# -*- coding: utf-8 -*-
"""存储型链的 sink 选择：app/controller 优先于 vendor 示例。"""
import unittest

from deepagent import tree as tree_lib


TREE = {
    "entries": [
        {"path": "/api/list", "method": "GET"},
        {"path": "/api/update", "method": "POST"},
    ],
    "sinks": [
        {"file": "vendor/symfony/var-dumper/Caster/ExceptionCaster.php:221", "kind": "unserialize"},
        {"file": "app/controller/Api.php:61", "kind": "unserialize"},
    ],
}


class SinkStepTest(unittest.TestCase):
    def test_prefers_controller_sink_over_vendor(self):
        step = tree_lib.stored_chain_step(TREE)
        self.assertTrue(step.get("sink_file", "").startswith("app/controller/"))
        self.assertEqual(step.get("write_url"), "/api/update")
        self.assertEqual(step.get("trigger_url"), "/api/list")


if __name__ == "__main__":
    unittest.main()
