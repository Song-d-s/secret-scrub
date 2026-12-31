import json
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
from secret_scrub import BUILTIN_RULES, RULES_AUTHOR, RULES_VERSION, list_rules  # noqa: E402
from secret_scrub.rules import compile_rule  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


class MetaTests(unittest.TestCase):
    def test_rules_in_sync(self):
        js = json.loads((ROOT / "rules" / "patterns.json").read_text(encoding="utf-8"))
        py = json.loads((ROOT / "python" / "secret_scrub" / "rules.json").read_text(encoding="utf-8"))
        self.assertEqual(py, js)
        self.assertEqual(len(js["rules"]), len(BUILTIN_RULES))
        self.assertGreaterEqual(len(BUILTIN_RULES), 46)

    def test_rules_compile_and_are_unique(self):
        ids = [r.id for r in BUILTIN_RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for rule in BUILTIN_RULES:
            self.assertTrue(rule.id)
            self.assertTrue(rule.description)
            if rule.type == "regex":
                self.assertIsNotNone(rule.regex)

    def test_metadata_credits_author(self):
        self.assertEqual(RULES_AUTHOR, "Badhon EditzX")
        self.assertEqual(RULES_VERSION, "1.0.0")
        rows = list_rules()
        self.assertEqual(len(rows), len(BUILTIN_RULES))

    def test_compile_rule_validates(self):
        with self.assertRaises(ValueError):
            compile_rule({"regex": "abc"})
        with self.assertRaises(ValueError):
            compile_rule({"id": "x"})
        compiled = compile_rule({"id": "x", "regex": "x_[0-9]+", "flags": "g"})
        self.assertEqual(compiled.type, "regex")


if __name__ == "__main__":
    unittest.main()
