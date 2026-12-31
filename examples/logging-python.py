"""Redact Python logging records before they reach any handler.

Run: python examples/logging-python.py
"""
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

from secret_scrub import create_scrubber  # noqa: E402


class ScrubFilter(logging.Filter):
    """Rewrites every LogRecord message with secret-scrub before formatting."""

    def __init__(self):
        super().__init__()
        self.scrubber = create_scrubber()

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        safe = self.scrubber.redact_text(message)
        if safe != message:
            record.msg = safe
            record.args = None
        return True


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# IMPORTANT: attach the filter to the *handler* (or both), not only the logger.
# Logger-level filters do not run for records propagated from child loggers.
scrub_filter = ScrubFilter()
root = logging.getLogger()
root.addFilter(scrub_filter)
for handler in root.handlers:
    handler.addFilter(scrub_filter)

log = logging.getLogger("demo")
log.info("starting app")
log.error("upstream failed with token ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78")
log.warning("db url postgres://app:sup3rs3cr3t@db.internal:5432/prod")
