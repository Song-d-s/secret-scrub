import { Transform } from 'node:stream';
import { createScrubber } from './scrubber.js';

const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/;
const PEM_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/;

/**
 * Line-buffered streaming redactor.
 * feed(chunk) returns redacted text that is safe to emit right now; end() flushes the rest.
 * A secret split across any number of chunks is still caught, because a partial line is
 * held until its newline arrives (PEM blocks are held until their END line).
 */
export class StreamScrubber {
  constructor(options = {}) {
    this.scrubber = options instanceof Object && options.scrubber ? options.scrubber : createScrubber(options);
    this.buf = '';
    this.maxLineBuffer = Number.isInteger(options.maxLineBuffer) ? options.maxLineBuffer : 1024 * 1024;
    this.maxPemBuffer = Number.isInteger(options.maxPemBuffer) ? options.maxPemBuffer : 256 * 1024;
  }

  feed(chunk) {
    this.buf += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return this._drain(false);
  }

  end(chunk) {
    let out = '';
    if (chunk !== undefined && chunk !== null) out += this.feed(chunk);
    out += this._drain(true);
    return out;
  }

  _drain(final) {
    let out = '';
    for (;;) {
      const beginIdx = this.buf.search(PEM_BEGIN_RE);
      if (beginIdx !== -1) {
        const beginLen = PEM_BEGIN_RE.exec(this.buf.slice(beginIdx))[0].length;
        const searchFrom = beginIdx + beginLen;
        const endMatch = PEM_END_RE.exec(this.buf.slice(searchFrom));
        if (!endMatch) {
          if (!final && this.buf.length < this.maxPemBuffer) {
            if (beginIdx > 0) {
              out += this.scrubber.redact(this.buf.slice(0, beginIdx)).text;
              this.buf = this.buf.slice(beginIdx);
            }
            return out;
          }
          // final or oversized: fall through, the partial-key rule redacts what is there
        } else {
          const blockEnd = searchFrom + endMatch.index + endMatch[0].length;
          const nl = this.buf.indexOf('\n', blockEnd);
          if (nl !== -1) {
            out += this.scrubber.redact(this.buf.slice(0, nl + 1)).text;
            this.buf = this.buf.slice(nl + 1);
            continue;
          }
          if (!final) return out;
          out += this.scrubber.redact(this.buf).text;
          this.buf = '';
          return out;
        }
      }
      break;
    }
    if (final) {
      out += this.scrubber.redact(this.buf).text;
      this.buf = '';
      return out;
    }
    const nl = this.buf.lastIndexOf('\n');
    if (nl !== -1) {
      out += this.scrubber.redact(this.buf.slice(0, nl + 1)).text;
      this.buf = this.buf.slice(nl + 1);
      return out;
    }
    if (this.buf.length > this.maxLineBuffer) {
      // Pathological never-ending line: emit the head, keep a tail for boundary safety.
      const keep = Math.min(4096, Math.floor(this.maxLineBuffer / 2));
      let cut = this.buf.length - keep;
      const floor = Math.max(0, cut - 512);
      for (let i = cut - 1; i >= floor; i--) {
        const ch = this.buf[i];
        if (ch === ' ' || ch === '\t' || ch === '\n' || ch === ',' || ch === ';' || ch === '&' || ch === '"' || ch === '|') {
          cut = i + 1;
          break;
        }
      }
      out += this.scrubber.redact(this.buf.slice(0, cut)).text;
      this.buf = this.buf.slice(cut);
    }
    return out;
  }

  /** Node.js Transform stream for `readable.pipe(scrubber.stream())`. */
  stream() {
    const self = this;
    return new Transform({
      decodeStrings: false,
      transform(chunk, _enc, cb) {
        try {
          const out = self.feed(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
          if (out) this.push(out);
          cb();
        } catch (err) {
          cb(err);
        }
      },
      flush(cb) {
        try {
          const out = self.end();
          if (out) this.push(out);
          cb();
        } catch (err) {
          cb(err);
        }
      },
    });
  }
}

/** Create a streaming redactor. @returns {StreamScrubber} */
export function createStreamScrubber(options = {}) {
  return new StreamScrubber(options);
}
