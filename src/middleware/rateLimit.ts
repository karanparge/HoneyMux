import type { Request, Response, NextFunction } from 'express';

interface Bucket {
  timestamps: number[];
}

export function createRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
  keyFn?: (req: Request) => string;
}) {
  const buckets = new Map<string, Bucket>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const cutoff = now - options.windowMs;
    const rawKey = options.keyFn
      ? options.keyFn(req)
      : (typeof req.headers['x-forwarded-for'] === 'string'
          ? req.headers['x-forwarded-for'].split(',')[0].trim()
          : req.socket.remoteAddress || 'unknown');

    const bucket = buckets.get(rawKey) || { timestamps: [] };
    bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);

    if (bucket.timestamps.length >= options.maxRequests) {
      const oldest = bucket.timestamps[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + options.windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: 'Rate limit exceeded. Please slow down requests.',
        retry_after_sec: retryAfterSec,
      });
      return;
    }

    bucket.timestamps.push(now);
    buckets.set(rawKey, bucket);

    // Light periodic cleanup to prevent unbounded growth
    if (buckets.size > 2000) {
      for (const [k, v] of buckets.entries()) {
        if (v.timestamps.length === 0 || v.timestamps[v.timestamps.length - 1] < cutoff) {
          buckets.delete(k);
        }
      }
    }

    next();
  };
}

export function securityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
}
