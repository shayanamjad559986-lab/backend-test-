import { ENV } from './config/env.js';
import { authenticator } from 'otplib';
import { initDatabase, closeDatabase } from './db/database.js';
import { initLiveCardBus, closeAllAdminSseClients } from './services/liveCardBus.js';
import { getMediaBinariesStatus } from './services/extractorEngine.js';
import {
  flushAnalyticsQueueNow,
  startTempCleaner,
  stopTempCleaner,
} from './services/trafficEngine.js';
import { createBackendApp } from './app.js';
import { logger } from './utils/logger.js';

async function bootstrapServer() {
  // 1. Initialize Live Card Bus & Database BEFORE accepting traffic so no early
  //    request can hit an unseeded standby store or uninitialized MySQL pool.
  await initLiveCardBus();
  const dbInfo = await initDatabase();
  const engine = await getMediaBinariesStatus();

  // Start periodic temp cleaner honoring runtimeEnginePreferences.autoCleanTempHours
  startTempCleaner(ENV.TEMP_EPHEMERAL_DIR);

  // 2. Bind HTTP server after core state is ready
  const app = createBackendApp();

  const server = app.listen(ENV.PORT, ENV.HOST, () => {
    logger.info(
      {
        url: `http://${ENV.HOST}:${ENV.PORT}`,
        dbDriver: dbInfo.driver,
        xamppConnected: dbInfo.connected,
        pureIdmEngine: engine.engineMode,
        windowsIdmDetected: engine.windowsIdmDetected,
      },
      `UltraDownloader V10.1 Engine fully initialized and active on http://${ENV.HOST}:${ENV.PORT}`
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

  let shuttingDown = false;
  const gracefulShutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'Graceful shutdown initiated');

    const forceTimer = setTimeout(() => {
      logger.warn('Graceful shutdown timed out after 5s — forcing exit');
      process.exit(1);
    }, 5000);
    forceTimer.unref?.();

    stopTempCleaner();
    closeAllAdminSseClients();
    await flushAnalyticsQueueNow().catch(() => {});

    server.close(async () => {
      await closeDatabase().catch(() => {});
      clearTimeout(forceTimer);
      process.exit(0);
    });
  };

  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
}

bootstrapServer().catch((err) => {
  logger.error({ err }, 'Bootstrap failed — UltraDownloader backend did not start.');
  process.exit(1);
});
