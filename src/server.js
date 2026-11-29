import { ENV } from './config/env.js';
import { authenticator } from 'otplib';
import { initDatabase } from './db/database.js';
import { initLiveCardBus } from './services/liveCardBus.js';
import { getMediaBinariesStatus } from './services/extractorEngine.js';
import { createBackendApp } from './app.js';
import { logger } from './utils/logger.js';

async function bootstrapServer() {
  // 1. Bind HTTP Port 4000 IMMEDIATELY (<80ms) — zero binary downloads, zero ECONNREFUSED!
  const app = createBackendApp();

  const server = app.listen(ENV.PORT, ENV.HOST, () => {
    logger.info(
      { url: `http://${ENV.HOST}:${ENV.PORT}` },
      `UltraDownloader Backend active on http://${ENV.HOST}:${ENV.PORT}`
    );

    // Development only: the master admin identity was GENERATED for this run
    // (no credentials are stored in the repo). Print it once, to this terminal
    // only, so the developer can log in. Never sent through an API, never
    // written to a file. Set ADMIN_* in backend/.env to pin stable values.
    if (!ENV.IS_PROD && ENV.ADMIN_CREDENTIALS_SOURCE === 'generated') {
      console.log('');
      console.log('  ┌──────────────────────────────────────────────────────────────┐');
      console.log('  │  DEVELOPMENT ADMIN ACCESS (generated for this run only)      │');
      console.log('  └──────────────────────────────────────────────────────────────┘');
      console.log(`     Email    : ${ENV.ADMIN_MASTER_EMAIL}`);
      console.log(`     PIN      : ${ENV.ADMIN_MASTER_PIN}`);
      console.log(`     Password : ${ENV.ADMIN_MASTER_PASSWORD}`);
      console.log(`     TOTP now : ${authenticator.generate(ENV.ADMIN_TOTP_SECRET)}`);
      console.log('     (TOTP secret is in this process only — set ADMIN_MASTER_PIN /');
      console.log('      ADMIN_MASTER_EMAIL / ADMIN_MASTER_PASSWORD / ADMIN_TOTP_SECRET');
      console.log('      in backend/.env to keep stable credentials across restarts.)');
      console.log('');
    }
  });

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      logger.error(
        { port: ENV.PORT },
        `Port ${ENV.PORT} is already in use — another UltraDownloader backend (or another process) is bound to it. Stop that process or set a different PORT, then restart.`
      );
      process.exit(1);
    }
    logger.error({ err }, 'HTTP server bind error');
    process.exit(1);
  });

  // 2. Initialize XAMPP MySQL & Live Card Bus
  await initLiveCardBus();
  const dbInfo = await initDatabase();
  const engine = await getMediaBinariesStatus();

  logger.info(
    {
      dbDriver: dbInfo.driver,
      xamppConnected: dbInfo.connected,
      pureIdmEngine: engine.engineMode,
      windowsIdmDetected: engine.windowsIdmDetected,
    },
    'UltraDownloader V10.1 Engine fully initialized and ready!'
  );

  const gracefulShutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', gracefulShutdown);
  process.on('SIGINT', gracefulShutdown);
}

bootstrapServer().catch((err) => {
  logger.error({ err }, 'Bootstrap failed — UltraDownloader backend did not start.');
  process.exit(1);
});
