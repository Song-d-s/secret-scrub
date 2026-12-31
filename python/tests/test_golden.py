import unittest

import _bootstrap  # noqa: F401
from _golden import load_golden  # noqa: E402
from secret_scrub import redact, redact_json  # noqa: E402


class GoldenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_golden()

    def test_fixture_has_cases(self):
        self.assertGreaterEqual(len(self.cases), 40)

    def test_golden_cases(self):
        for case in self.cases:
            with self.subTest(case=case["name"]):
                opts = dict(case.get("options") or {})
                if case["kind"] == "json":
                    self.assertEqual(redact_json(case["input"], **opts), case["expect"]["text"])
                else:
                    result = redact(case["input"], **opts)
                    self.assertEqual(result.text, case["expect"]["text"])
                    self.assertEqual([f.type for f in result.findings], case["expect"]["types"])


if __name__ == "__main__":
    unittest.main()
