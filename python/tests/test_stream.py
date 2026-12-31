import unittest

import _bootstrap  # noqa: F401
from secret_scrub import create_stream_scrubber, redact  # noqa: E402

GH = "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"
ANT = "sk-ant-api03-An1Bd2Ce3Df4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Yz"
PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    + "MIIEowIBAAKCAQEA" * 4
    + "\n-----END RSA PRIVATE KEY-----\n"
)


class StreamTests(unittest.TestCase):
    def test_streaming_equals_one_shot_for_every_two_cut_split(self):
        text = f"line1\nkey={ANT}\nline3 {GH}\n"
        expected = redact(text).text
        for a in range(len(text) + 1):
            for b in range(a, len(text) + 1):
                s = create_stream_scrubber()
                out = s.feed(text[:a]) + s.feed(text[a:b]) + s.end(text[b:])
                self.assertEqual(out, expected, f"split at {a}/{b}")

    def test_char_by_char(self):
        text = f"a {GH}\nb password=hunter2pass\nc {ANT}\n"
        s = create_stream_scrubber()
        out = "".join(s.feed(ch) for ch in text) + s.end()
        self.assertEqual(out, redact(text).text)

    def test_end_flushes_without_newline(self):
        s = create_stream_scrubber()
        self.assertEqual(s.feed(f"token {GH}"), "")
        digest = redact(GH).findings[0].hash
        self.assertEqual(s.end(), f"token [REDACTED:github-token:{digest}]")

    def test_complete_line_emitted_immediately(self):
        s = create_stream_scrubber()
        out = s.feed(f"clean line\npartial {GH}")
        self.assertEqual(out, "clean line\n")
        self.assertRegex(s.end(), r"\[REDACTED:github-token:")

    def test_pem_split_across_chunks(self):
        expected = redact(PEM).text
        for cut in range(1, len(PEM)):
            s = create_stream_scrubber()
            out = s.feed(PEM[:cut]) + s.end(PEM[cut:])
            self.assertEqual(out, expected, f"pem split at {cut}")

    def test_overflowing_line_flushed_at_boundaries(self):
        line = (f"{'x' * 30} {GH} {ANT} ") * 12
        s = create_stream_scrubber(max_line_buffer=200)
        out = s.feed(line) + s.end()
        self.assertNotIn(GH, out)
        self.assertNotIn(ANT, out)
        self.assertEqual(out, redact(line).text)


if __name__ == "__main__":
    unittest.main()
