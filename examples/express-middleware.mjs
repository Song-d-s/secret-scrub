// Express error handler that never leaks secrets — by Badhon EditzX.
// Usage: app.use(secretScrubErrorHandler);
import { createScrubber } from 'secret-scrub';

const scrubber = createScrubber();

export function secretScrubErrorHandler(err, req, res, _next) {
  const safe = scrubber.redactError(err);
  console.error(safe);                       // safe stack in your logs
  res.status(500).json({ error: 'Internal Server Error', ref: safe.message });
}

// Optional: redact request logging middleware
export function secretScrubLogger(req, res, next) {
  const started = Date.now();
  res.on('finish', () => {
    const line = `${req.method} ${req.originalUrl} ${res.statusCode} ${Date.now() - started}ms`;
    console.log(scrubber.redactText(line));
  });
  next();
}
