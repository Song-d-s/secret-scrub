import hashlib
import re
import unittest

import _bootstrap  # noqa: F401
from secret_scrub import (  # noqa: E402
    AUTHOR,
    PLACEHOLDER_RE,
    Scrubber,
    VERSION,
    create_scrubber,
    hash_value,
    line_column,
    redact,
    redact_text,
)

GH = "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"
ANT = "sk-ant-api03-An1Bd2Ce3Df4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Yz"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"


class RedactTests(unittest.TestCase):
    def test_version_and_author(self):
        self.assertEqual(VERSION, "1.0.0")
        self.assertEqual(AUTHOR, "Badhon EditzX")

    def test_redact_text_returns_string(self):
        out = redact_text(f"x {GH}")
        self.assertRegex(out, r"^x \[REDACTED:github-token:[0-9a-f]{8}\]$")

    def test_hash_value_is_sha256_prefix(self):
        expected = hashlib.sha256(GH.encode("utf-8")).hexdigest()[:8]
        self.assertEqual(hash_value(GH), expected)

    def test_findings_have_positions_line_column_hash_placeholder(self):
        text = f"line one\nline two {GH}"
        result = redact(text)
        self.assertEqual(len(result.findings), 1)
        f = result.findings[0]
        self.assertEqual(f.type, "github-token")
        self.assertEqual(f.rule_id, "github-token")
        self.assertEqual(f.line, 2)
        self.assertEqual(f.column, 10)
        self.assertEqual(f.start, text.index(GH))
        self.assertEqual(f.end, text.index(GH) + len(GH))
        self.assertEqual(f.hash, hash_value(GH))
        self.assertEqual(f.placeholder, f"[REDACTED:github-token:{f.hash}]")
        self.assertRegex(f.placeholder, PLACEHOLDER_RE)
        self.assertIsNone(f.value)

    def test_include_values(self):
        result = redact(f"x {GH}", include_values=True)
        self.assertEqual(result.findings[0].value, GH)

    def test_placeholder_template_and_callable(self):
        r = redact(f"x {GH}", placeholder="<{type}:{hash}>")
        self.assertEqual(r.text, f"x <github-token:{hash_value(GH)}>")
        r2 = redact(f"x {GH}", placeholder=lambda f: f"{{{f['type'][:6]}}}")
        self.assertEqual(r2.text, "x {github}")

    def test_allowlist_string_and_regex(self):
        self.assertEqual(redact(f"x {GH}", allowlist=[GH]).text, f"x {GH}")
        self.assertEqual(redact(f"x {GH}", allowlist=[re.compile(r"^ghp_")]).text, f"x {GH}")
        mixed = redact(f"x {GH} {ANT}", allowlist=[re.compile(r"^ghp_")])
        self.assertIn("[REDACTED:anthropic-key:", mixed.text)

    def test_disable_and_only(self):
        self.assertEqual(redact(f"x {GH}", disable="github-token").text, f"x {GH}")
        self.assertEqual(redact(f"x {GH}", disable=["github-token"]).text, f"x {GH}")
        only = redact(f"{GH} {ANT}", only="github-token")
        self.assertEqual(len(only.findings), 1)
        self.assertEqual(only.findings[0].type, "github-token")
        self.assertIn(ANT, only.text)

    def test_idempotent(self):
        doc = "\n".join([f"token {GH}", f"key={ANT}", "password=hunter2pass", f"Authorization: Bearer {JWT}"])
        once = redact(doc).text
        self.assertEqual(redact(once).text, once)
        self.assertEqual(redact(once).findings, [])

    def test_placeholder_left_alone(self):
        once = redact(f"token {GH}").text
        again = redact(f"prefix {once} suffix")
        self.assertEqual(again.findings, [])
        self.assertEqual(again.text, f"prefix {once} suffix")

    def test_invalid_options(self):
        with self.assertRaisesRegex(ValueError, "unknown mode"):
            redact("x", mode="bogus")
        with self.assertRaisesRegex(ValueError, "no rules matched"):
            redact("x", only=["does-not-exist"])
        with self.assertRaises(TypeError):
            redact(123)

    def test_scrubber_reusable(self):
        scrubber = create_scrubber(mode="hash")
        self.assertIsInstance(scrubber, Scrubber)
        self.assertEqual(scrubber.redact_text(f"a {GH}"), f"a [REDACTED:{hash_value(GH)}]")
        self.assertEqual(scrubber.redact_text(f"b {GH}"), f"b [REDACTED:{hash_value(GH)}]")

    def test_line_column(self):
        self.assertEqual(line_column("abc\ndef", 0), {"line": 1, "column": 1})
        self.assertEqual(line_column("abc\ndef", 4), {"line": 2, "column": 1})
        self.assertEqual(line_column("abc\ndef", 6), {"line": 2, "column": 3})

    def test_empty_and_clean(self):
        self.assertEqual(redact("").text, "")
        self.assertEqual(redact("").findings, [])
        self.assertEqual(redact("hello world").findings, [])


if __name__ == "__main__":
    unittest.main()
