<<<<<<< HEAD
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

The dev admin PIN/password/TOTP are generated on every backend start and
printed **once** in the backend's own terminal — never in the frontend,
never in git. If you missed them, restart the backend.

## Factory reset

`POST /api/v1/admin/system/reset-database` (super-admin) wipes all
tables and re-imports the canonical SQL seed — including when the
tables exist but are empty — so the master admin is recreated from
`.env` on every reset.

## Production notes

- `nginx/ultradownloader.conf` serves `ultradownloader.pro` and proxies
  `/api/` to `127.0.0.1:4000`.
- `ecosystem.config.cjs` runs the app as `ultradownloader-backend` under PM2.
- Never commit `.env` (see `.gitignore`); `.env.example` holds placeholders only.
=======
# backend-test-
>>>>>>> a4e4c7cd9852a87cc468dd619f7d691c2f4c50bd
