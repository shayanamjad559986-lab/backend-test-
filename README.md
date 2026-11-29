# UltraDownloader Backend — v10.1.0

Pure Node.js + Express backend for UltraDownloader (universal video
downloader). No `yt-dlp` binary, no FFmpeg binary — extraction is pure
Node.js plus a 32-connection IDM-style parallel stream engine. The
backend runs in **live standby mode** when MySQL is down and auto-syncs
to XAMPP MySQL as soon as it starts.

## Run (development)

```bash
# 1. Start MySQL in XAMPP (Apache + MySQL), or skip this step to run in
#    live standby mode (in-memory data, auto-syncs when MySQL appears).
#    To import the schema by hand instead of relying on auto-import:
#    open http://localhost/phpmyadmin -> Import ->
#    choose database/ultradownloader_xampp.sql -> Go.
#    (Database: ultradownloader_db — 16 tables, 222 platforms, 120 SEO keywords.)

# 2. Environment
cp .env.example .env
# Edit .env: set real secrets. In production (NODE_ENV=production) the
# backend REFUSES to boot with missing or placeholder values for
# JWT_ADMIN_SECRET / JWT_USER_SECRET / PADLOCK_TICKET_SECRET /
# AES_256_VAULT_KEY / ADMIN_TOTP_SECRET and for the master admin
# identity (ADMIN_MASTER_PIN / ADMIN_MASTER_EMAIL / ADMIN_MASTER_PASSWORD).
# Development defaults are dev-only and documented in src/config/env.js.

# 3. Install & start (port 4000)
npm install
npm start          # node src/server.js — http://127.0.0.1:4000
npm run dev        # watch mode

# 4. Tests (live-network tests skip gracefully offline)
SKIP_LIVE_TESTS=1 npm test
npm test           # full suite, needs network + (for test 9) MySQL or standby
```

Health check: `GET http://127.0.0.1:4000/api/v1/health`

## Key endpoints

| Route | Auth | Notes |
| --- | --- | --- |
| `GET /api/v1/health` | public | service / DB / binary status |
| `GET /api/v1/config/bootstrap` | public | frontend bootstrap config |
| `POST /api/v1/analysis` | public | analyse a video URL (SSRF-guarded) |
| `POST /api/v1/downloads` | optional user JWT | daily limits: 50 guest / 500 user per day |
| `GET /api/v1/system/settings` | public | public-safe fields only (no cookie data) |
| `PUT /api/v1/system/settings`, `POST /api/v1/system/cookies`, `POST /api/v1/system/clear-cache`, `POST /api/v1/system/db-maintenance`, `GET /api/v1/system/db-diagnostics` | super-admin | require a super-admin JWT |
| `POST /api/v1/admin/padlock/verify` + `POST /api/v1/admin/auth/login` | padlock PIN, then email/password + TOTP | 3 wrong attempts = 30-min IP ban |

## Platform honesty

Every platform in `src/data/platformDefinitions.js` carries a
`capability` field — `dedicated` (a real extractor route exists in
`extractorEngine.js` / `extendedEmbedExtractors.js` / `teraboxEngine.js`),
`generic` (universal page sniffer only, best-effort) or `login-walled`
(needs an account/cookies). Only `dedicated` platforms are reported as
`supportsDownload: true`. No extractor is invented for login-walled
platforms such as Instagram or Facebook.

## Admin login lockout (important when testing)

The admin padlock has a database-backed, per-IP strike counter. It is
deliberately strict and it also applies to `127.0.0.1` in development:

- **3 wrong attempts** (wrong padlock PIN *or* wrong admin password/TOTP)
  lock that IP for **30 minutes**.
- While locked, every admin request returns
  `429 ADMIN_IP_BANNED_30M` with `unlocksAt` / `remainingSeconds`.
- Attempts are counted per IP, so repeated tries from the same browser
  make the lockout last longer — stop and wait instead of retrying.
- Tune it only through env vars: `ADMIN_MAX_FAILED_ATTEMPTS` (default 3)
  and `ADMIN_BAN_DURATION_MINUTES` (default 30).
- Clearing it (development only, requires MySQL):
  `DELETE FROM ip_lockouts WHERE ip_address = '127.0.0.1';`
  In standby mode (no MySQL) the counter lives in memory, so restarting
  the backend clears the lock.

If you don't set `ADMIN_MASTER_PIN` / `ADMIN_MASTER_EMAIL` /
`ADMIN_MASTER_PASSWORD` / `ADMIN_TOTP_SECRET`, development mode generates a
random identity for that process only. It is **never printed** and never
written to disk (printing credentials to a terminal is a leak: terminals end
up in log files and CI transcripts). Set the four variables in `.env` if you
need to log in as master admin.

## Factory reset

`POST /api/v1/admin/system/reset-database` (super-admin) wipes all
tables and re-imports the canonical SQL seed — including when the
tables exist but are empty — so the master admin is recreated from
`.env` on every reset.

## Network exposure (HOST / ALLOW_DEV_NONLOOPBACK)

The backend enforces a closed-by-default bind policy:

- **`HOST=127.0.0.1` (recommended, and the default in `.env.example`)** —
  only nginx on the same host can reach the app. This is what production
  uses: nginx terminates TLS, sets `X-Real-IP` from `$remote_addr`, and Node
  trusts proxied headers only because `TRUST_PROXY=loopback` limits it to the
  loopback proxy.
- **Unset `NODE_ENV` + non-loopback `HOST`** → boot is refused. A public
  bind must be an explicit `NODE_ENV=production` decision.
- **`NODE_ENV=development` + non-loopback `HOST`** → boot is refused unless
  you also set `ALLOW_DEV_NONLOOPBACK=1`. Use that only for Docker/LAN
  experiments; dev defaults are not safe for the internet.
- **`NODE_ENV=production`** always requires real (non-placeholder) secrets:
  `JWT_ADMIN_SECRET`, `JWT_USER_SECRET`, `PADLOCK_TICKET_SECRET`,
  `AES_256_VAULT_KEY` (exactly 64 hex chars), `DOWNLOAD_TICKET_SECRET`,
  `ADMIN_TOTP_SECRET` (base32), and a real `ADMIN_MASTER_EMAIL` /
  `ADMIN_MASTER_PASSWORD` / 6-digit `ADMIN_MASTER_PIN`.
- `TRUST_PROXY` defaults to `loopback`; never set `TRUST_PROXY=true` on a
  host reachable directly from the internet — a client could then spoof
  `X-Forwarded-For` and evade the per-IP lockout and daily quota.

## Production notes

- `nginx/ultradownloader.conf` serves `ultradownloader.pro`, redirects :80 →
  :443, and proxies `/api/` to `127.0.0.1:4000`.
- `ecosystem.config.cjs` runs the app as `ultradownloader-backend` under PM2,
  bound to `HOST=127.0.0.1` on purpose. `PORT`, database settings and every
  secret come from `.env`.
- Never commit `.env` (see `.gitignore`); `.env.example` holds placeholders only.

## Known limitations (honest caveats)

These are real, deliberately-scoped limitations — not hidden TODOs:

1. **Live-network tests are skipped offline.** `SKIP_LIVE_TESTS=1` skips 6
   tests that hit real upstreams (YouTube, TeraBox, Vimeo, PeerTube,
   SoundCloud, Dailymotion). They are genuine end-to-end checks and cannot
   pass in a network-isolated sandbox. Everything security-critical has an
   offline test.
2. **Extractors follow upstreams, and upstreams change.** YouTube, TeraBox and
   Vimeo can change their client payloads or signing at any time. The code
   returns `EXTRACTION_FAILED` / `TERABOX_STREAM_UNAVAILABLE` honestly instead
   of inventing a URL — but a platform change will still need a code update.
3. **Login-walled platforms are not extracted.** Instagram, Facebook and the
   other 19 `login-walled` platforms require an account; they are marked
   `supportsDownload: false` on purpose. No fake extractor exists for them.
4. **Schema migrations are additive only.** `schema_migrations` tracks the
   canonical version and adds missing indexes/columns. There is no automated
   rollback: restore a backup to step backwards.
5. **`AES_256_VAULT_KEY` rotation is manual.** Changing the key makes existing
   encrypted cookies undecryptable; re-enter them after a rotation.
6. **Stream tickets are stateless JWTs.** Logout revokes a JWT via a
   revocation list, but an already-issued short-lived (≤1 h) download/stream
   ticket stays valid until it expires. Keep `DOWNLOAD_TICKET_TTL_SECONDS` and
   the padlock TTL short.
7. **Standby mode is single-process.** The in-memory store exists per process.
   Run exactly one PM2 instance (as `ecosystem.config.cjs` does) until MySQL is
   available; multi-instance deployments must have MySQL up.
