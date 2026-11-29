import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import compression from 'compression';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import { ENV } from './config/env.js';
import { attachRequestContext, csrfGuard, resolveClientIp } from './middleware/securityMiddleware.js';
import { trackBackendTxRxMiddleware } from './services/trafficEngine.js';
import { publicRouter } from './routes/publicRoutes.js';
import { adminRouter } from './routes/adminRoutes.js';
import { seoSitemapRouter } from './routes/seoSitemapRoutes.js';
import { AppError, sendError } from './utils/errors.js';
import { logger } from './utils/logger.js';
import { provisionSampleLibraryFiles } from './data/downloadLibrary.js';

// A request is identified by its TRUSTED client IP (never a header the client
// can forge) plus, for authenticated endpoints, the account it authenticates as.
function rateLimitKey(req) {
  const ip = resolveClientIp(req);
  const account = req.user?.sub ? `:${req.user.sub}` : '';
  return `${ip}${account}`;
}

function jsonLimitMessage(code, message) {
  return (req, res) => {
    res.status(429).json({ success: false, error: { code, message, details: {} } });
  };
}

export function createBackendApp() {
  // The download library lives in gitignored `storage/`, so a fresh checkout
  // has no sample files. Provision them here as well as at boot, so any
  // embedding (tests, CLI, alternate entrypoint) still serves real bytes.
  provisionSampleLibraryFiles();

  const app = express();

  // Trusted-proxy handling ONLY affects `req.ip`; rate limiting and every
  // security decision use resolveClientIp() (socket peer + X-Real-IP from
  // loopback) so a forged X-Forwarded-For can never move a caller's identity.
  app.set('trust proxy', ENV.TRUST_PROXY);

  // Measure real-time RX (Receive) & TX (Send) bandwidth + latency!
  app.use(trackBackendTxRxMiddleware);

  const cspConnect = Array.from(new Set(["'self'", ...ENV.CORS_ORIGINS]));
  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: 'cross-origin' },
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
          mediaSrc: ["'self'", 'blob:', 'https:'],
          connectSrc: cspConnect,
          frameSrc: ["'self'", 'https:'],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          upgradeInsecureRequests: ENV.IS_PROD ? [] : null,
        },
      },
      strictTransportSecurity: ENV.IS_PROD
        ? { maxAge: 31536000, includeSubDomains: true, preload: true }
        : false,
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    })
  );

  // Exact-origin CORS. No wildcard, no origin-reflection for unlisted sites.
  app.use(
    cors({
      origin: (origin, cb) => {
        if (!origin) return cb(null, true);
        const allowed = ENV.CORS_ORIGINS.includes(origin);
        return cb(null, allowed);
      },
      credentials: true,
      exposedHeaders: ['Content-Range', 'Accept-Ranges', 'Content-Length', 'Content-Disposition'],
    })
  );

  // Skip gzip on SSE & binary MP4/HLS streams so zero CPU overhead bottlenecks streaming!
  app.use(
    compression({
      filter: (req, res) => {
        if (
          req.path.includes('/live-cards/stream') ||
          req.path.includes('/downloads/') ||
          req.path.includes('/stream/')
        ) {
          return false;
        }
        return compression.filter(req, res);
      },
    })
  );

  app.use(cookieParser());
  app.use(express.json({ limit: '4mb' }));
  app.use(attachRequestContext);
  app.use(csrfGuard);

  // Global burst limiter — keyed by trusted IP + account, not a spoofable header.
  const publicApiLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 1200,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: rateLimitKey,
    skip: () => ENV.NODE_ENV === 'test',
    handler: jsonLimitMessage(
      'RATE_LIMITED',
      'Too many requests from this network. Please slow down and try again in a minute.'
    ),
  });
  app.use('/api/v1', publicApiLimiter);

  // Strict per-endpoint brute-force protection (keyed by trusted IP + account).
  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: rateLimitKey,
    skip: () => ENV.NODE_ENV === 'test',
    handler: jsonLimitMessage(
      'TOO_MANY_AUTH_ATTEMPTS',
      'Too many authentication attempts. Please try again in 15 minutes.'
    ),
  });
  const accountLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) =>
      `${resolveClientIp(req)}:${String(req.body?.email || req.body?.identifier || '').toLowerCase()}`,
    skip: () => ENV.NODE_ENV === 'test',
    handler: jsonLimitMessage(
      'TOO_MANY_AUTH_ATTEMPTS',
      'Too many attempts for this account. Please wait 15 minutes and try again.'
    ),
  });
  app.use('/api/v1/auth/login', accountLimiter, authLimiter);
  app.use('/api/v1/auth/register', authLimiter);

  // Expensive / abusable endpoints (extraction + proxying) get their own limiter.
  const heavyJobLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 60,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: rateLimitKey,
    skip: () => ENV.NODE_ENV === 'test',
    handler: jsonLimitMessage(
      'RATE_LIMITED',
      'Too many analysis/download requests from this network. Please wait a moment.'
    ),
  });
  for (const path of ['/api/v1/analysis', '/api/v1/downloads', '/api/v1/files/download-ticket']) {
    app.use(path, heavyJobLimiter);
  }

  app.use('/', seoSitemapRouter);
  app.use('/api/v1', publicRouter);
  app.use('/api/v1/admin', adminRouter);

  app.use('/api', (req, _res, next) => {
    next(new AppError(404, 'NOT_FOUND', `API endpoint ${req.method} ${req.originalUrl} does not exist.`));
  });

  app.use((err, req, res, _next) => {
    if (!err.statusCode || err.statusCode >= 500) {
      logger.error({ err, path: req.originalUrl }, 'Unhandled server error');
    }
    return sendError(res, err);
  });

  return app;
}
