import json
import unittest

import _bootstrap  # noqa: F401
from secret_scrub import (  # noqa: E402
    hash_value,
    redact_error,
    redact_exception,
    redact_json,
    redact_object,
)

GH = "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"
ANT = "sk-ant-api03-An1Bd2Ce3Df4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Yz"


class ObjectTests(unittest.TestCase):
    def test_sensitive_keys_redacted_other_fields_survive(self):
        out = redact_object(
            {"user": "badhon", "password": "p@ssw0rd123", "apiKey": "abcdef123456", "note": "ok"}
        )
        self.assertEqual(out["user"], "badhon")
        self.assertEqual(out["note"], "ok")
        self.assertEqual(out["password"], f"[REDACTED:sensitive-key:{hash_value('p@ssw0rd123')}]")
        self.assertEqual(out["apiKey"], f"[REDACTED:sensitive-key:{hash_value('abcdef123456')}]")

    def test_strings_inside_objects_use_text_rules(self):
        out = redact_object({"msg": f"leaked {GH}", "list": ["ok", ANT], "nested": {"deep": [GH]}})
        self.assertRegex(out["msg"], r"\[REDACTED:github-token:[0-9a-f]{8}\]")
        self.assertEqual(out["list"][0], "ok")
        self.assertRegex(out["list"][1], r"\[REDACTED:anthropic-key:[0-9a-f]{8}\]")
        self.assertRegex(out["nested"]["deep"][0], r"\[REDACTED:github-token:[0-9a-f]{8}\]")

    def test_numbers_under_sensitive_keys_redacted(self):
        out = redact_object({"pin": 1234, "password": 123456, "token": 0})
        self.assertEqual(out["pin"], 1234)
        self.assertRegex(out["password"], r"^\[REDACTED:sensitive-key:[0-9a-f]{8}\]$")
        self.assertRegex(out["token"], r"^\[REDACTED:sensitive-key:[0-9a-f]{8}\]$")

    def test_empty_bool_none_untouched(self):
        out = redact_object({"password": "", "secret": True, "token": None})
        self.assertEqual(out["password"], "")
        self.assertIs(out["secret"], True)
        self.assertIsNone(out["token"])

    def test_idempotent(self):
        inp = {"password": "p@ssw0rd123", "nested": {"apiKey": "abcdef123456", "note": f"x {GH}"}}
        once = redact_object(inp)
        self.assertEqual(redact_object(once), once)

    def test_circular_reference(self):
        node = {"name": "root"}
        node["self"] = node
        out = redact_object(node)
        self.assertEqual(out["self"], "[Circular]")
        self.assertEqual(out["name"], "root")

    def test_exception_in_object(self):
        err = ValueError(f"boom {GH}")
        out = redact_object({"err": err})
        self.assertEqual(out["err"]["name"], "ValueError")
        self.assertRegex(out["err"]["message"], r"\[REDACTED:github-token:[0-9a-f]{8}\]")
        self.assertNotIn(GH, out["err"]["stack"])

    def test_redact_error_and_exception(self):
        err = ValueError(f"failed with {GH}")
        out = redact_error(err)
        self.assertEqual(out["name"], "ValueError")
        self.assertNotIn(GH, out["message"])
        self.assertNotIn(GH, out["stack"])
        tb = redact_exception(err)
        self.assertNotIn(GH, tb)
        self.assertIn("ValueError", tb)
        self.assertEqual(redact_error("plain")["name"], "Error")

    def test_redact_json_compact_and_object_aware(self):
        inp = json.dumps({"password": "p@ssw0rd123", "note": f"leaked {GH}", "list": ["ok", ANT]})
        out = redact_json(inp)
        parsed = json.loads(out)
        self.assertEqual(parsed["password"], f"[REDACTED:sensitive-key:{hash_value('p@ssw0rd123')}]")
        self.assertRegex(parsed["note"], r"\[REDACTED:github-token:")
        self.assertRegex(parsed["list"][1], r"\[REDACTED:anthropic-key:")
        self.assertEqual(parsed["list"][0], "ok")
        self.assertNotIn("\n", out)
        self.assertNotIn(GH, out)
        self.assertNotIn(ANT, out)

    def test_redact_json_invalid_falls_back(self):
        out = redact_json("not json password=hunter2pass")
        self.assertRegex(out, r"password=\[REDACTED:sensitive-kv:[0-9a-f]{8}\]")

    def test_redact_json_idempotent(self):
        inp = json.dumps({"token": "abc123def456", "msg": f"x {GH}"})
        once = redact_json(inp)
        self.assertEqual(redact_json(once), once)


if __name__ == "__main__":
    unittest.main()
