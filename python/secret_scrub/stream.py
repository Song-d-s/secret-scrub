"""Streaming redactor for secret-scrub — by Badhon EditzX.

Line-buffered: feed(chunk) returns redacted text safe to emit now; end() flushes the rest.
A secret split across chunks is still caught because a partial line is held until its
newline arrives (PEM blocks are held until their END line).
"""

from __future__ import annotations

import re
from typing import Optional

from .scrubber import Scrubber

PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")


class StreamScrubber:
    """Feed text chunks, get redacted text out, never split a secret."""

    def __init__(
        self,
        scrubber: Optional[Scrubber] = None,
        *,
        max_line_buffer: int = 1024 * 1024,
        max_pem_buffer: int = 256 * 1024,
        **options,
    ) -> None:
        self.scrubber = scrubber if scrubber is not None else Scrubber(**options)
        self.buf = ""
        self.max_line_buffer = max_line_buffer
        self.max_pem_buffer = max_pem_buffer

    def feed(self, chunk: str) -> str:
        if isinstance(chunk, (bytes, bytearray)):
            chunk = bytes(chunk).decode("utf-8", "replace")
        self.buf += chunk
        return self._drain(False)

    def end(self, chunk: Optional[str] = None) -> str:
        out = ""
        if chunk is not None:
            out += self.feed(chunk)
        out += self._drain(True)
        return out

    flush = end

    def _drain(self, final: bool) -> str:
        out = ""
        while True:
            begin = PEM_BEGIN_RE.search(self.buf)
            if begin is not None:
                begin_len = begin.end() - begin.start()
                search_from = begin.start() + begin_len
                end_match = PEM_END_RE.search(self.buf, search_from)
                if end_match is None:
                    if not final and len(self.buf) < self.max_pem_buffer:
                        if begin.start() > 0:
                            out += self.scrubber.redact(self.buf[: begin.start()]).text
                            self.buf = self.buf[begin.start():]
                        return out
                    # final or oversized: fall through; the partial-key rule redacts what is there
                else:
                    block_end = end_match.end()
                    nl = self.buf.find("\n", block_end)
                    if nl != -1:
                        out += self.scrubber.redact(self.buf[: nl + 1]).text
                        self.buf = self.buf[nl + 1:]
                        continue
                    if not final:
                        return out
                    out += self.scrubber.redact(self.buf).text
                    self.buf = ""
                    return out
            break
        if final:
            out += self.scrubber.redact(self.buf).text
            self.buf = ""
            return out
        nl = self.buf.rfind("\n")
        if nl != -1:
            out += self.scrubber.redact(self.buf[: nl + 1]).text
            self.buf = self.buf[nl + 1:]
            return out
        if len(self.buf) > self.max_line_buffer:
            keep = min(4096, self.max_line_buffer // 2)
            cut = len(self.buf) - keep
            floor = max(0, cut - 512)
            for i in range(cut - 1, floor - 1, -1):
                if self.buf[i] in " \t\n,;&\"|":
                    cut = i + 1
                    break
            out += self.scrubber.redact(self.buf[:cut]).text
            self.buf = self.buf[cut:]
        return out


def create_stream_scrubber(scrubber: Optional[Scrubber] = None, **options) -> StreamScrubber:
    """Create a streaming redactor."""
    return StreamScrubber(scrubber, **options)
