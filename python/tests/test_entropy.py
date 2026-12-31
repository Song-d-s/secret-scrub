import unittest

import _bootstrap  # noqa: F401
from secret_scrub import redact, scan_entropy, shannon_entropy  # noqa: E402

HIGH = "Xk9fQ2mZ7pL4vR8tW3yB6nJ1cH5sD0aE"
UUID = "550e8400-e29b-41d4-a716-446655440000"
SHA = "9fceb02d0ae598e95dc970b74767f19372d61af8"


class EntropyTests(unittest.TestCase):
    def test_shannon_entropy(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)
        self.assertAlmostEqual(shannon_entropy("abcd"), 2.0)
        self.assertAlmostEqual(shannon_entropy("0123456789abcdef"), 4.0)

    def test_high_entropy_next_to_keyword_is_flagged(self):
        hits = scan_entropy(f"the api key is {HIGH} ok")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][2], HIGH)
        r = redact(f"the api key is {HIGH} ok")
        self.assertEqual([f.type for f in r.findings], ["generic-entropy"])

    def test_no_context_no_flag(self):
        self.assertEqual(scan_entropy(f"just some value {HIGH} here"), [])
        self.assertEqual(redact(f"just some value {HIGH} here").findings, [])

    def test_uuid_excluded(self):
        self.assertEqual(scan_entropy(f"secret {UUID}"), [])
        self.assertEqual(redact(f"secret id {UUID}").findings, [])

    def test_sha_and_slug_not_flagged(self):
        self.assertEqual(redact(f"commit {SHA}").findings, [])
        self.assertEqual(redact("token some-long-kebab-case-slug-2024").findings, [])

    def test_hex32_with_keyword_flagged(self):
        hex32 = "a3f9c1d7e2b8460f9a1c3e5d7b9f0a2c"
        self.assertEqual(len(scan_entropy(f"secret {hex32}")), 1)
        self.assertEqual(len(scan_entropy(f"value {hex32}")), 0)

    def test_threshold(self):
        text = f"token {HIGH}"
        self.assertEqual(len(scan_entropy(text, threshold=3.5)), 1)
        self.assertEqual(len(scan_entropy(text, threshold=6)), 0)

    def test_disable_entropy(self):
        text = f"the api key is {HIGH} ok"
        self.assertEqual(len(redact(text).findings), 1)
        self.assertEqual(redact(text, entropy=False).findings, [])
        self.assertEqual(redact(text, disable=["generic-entropy"]).findings, [])

    def test_specific_rule_wins_over_entropy(self):
        gh = "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"
        self.assertEqual([f.type for f in redact(f"token {gh}").findings], ["github-token"])


if __name__ == "__main__":
    unittest.main()
