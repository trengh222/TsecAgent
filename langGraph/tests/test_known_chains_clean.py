# -*- coding: utf-8 -*-
"""知识库不得写入靶场/测试实例特有的字面量（防止给 agent 错误锚点）。"""
import io
import unittest

import yaml

PATH = "deepagent/knowledge/reference/known-chains.yaml"
BANNED = ("NSSCTF", "本靶场", "L2ZsYWc", "/api/update", "/api/list")


class KnownChainsCleanTest(unittest.TestCase):
    def test_no_lab_specific_literals(self):
        data = yaml.safe_load(io.open(PATH, encoding="utf-8").read())
        text = yaml.safe_dump(data, allow_unicode=True)
        hits = [b for b in BANNED if b in text]
        self.assertEqual(hits, [], f"known-chains.yaml 含靶场特有字面量: {hits}")


if __name__ == "__main__":
    unittest.main()
