"""Run: python examples/demo.py

Demonstrates the Python API of secret-scrub -- by Badhon EditzX.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

from secret_scrub import redact, redact_object, redact_error, create_stream_scrubber  # noqa: E402

GH = "ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"

# 1) one-shot text redaction
result = redact(f"token leaked: {GH}")
print("text     :", result.text)
print("findings :", ", ".join(f"{f.type}@{f.line}:{f.column} #{f.hash}" for f in result.findings))

# 2) JSON-aware object redaction
safe = redact_object({"user": "badhon", "password": "p@ssw0rd123", "note": f"leak {GH}"})
print("object   :", safe)

# 3) error descriptor
try:
    raise RuntimeError(f"failed with {GH}")
except RuntimeError as exc:
    print("error    :", redact_error(exc)["message"])

# 4) streaming, chunk by chunk
stream = create_stream_scrubber()
log = (Path(__file__).parent / "sample.log").read_text(encoding="utf-8")
out = ""
for i in range(0, len(log), 17):
    out += stream.feed(log[i:i + 17])
out += stream.end()
print(f"--- redacted sample.log ({out.count(chr(10))} lines) ---")
print(out)
