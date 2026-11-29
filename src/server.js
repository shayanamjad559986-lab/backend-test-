import { ENV } from './config/env.js';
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
import { provisionSampleLibraryFiles } from './data/downloadLibrary.js';

async function bootstrapServer() {
  // 1. Initialize Live Card Bus & Database BEFORE accepting traffic so no early
  //    request can hit an unseeded standby store or uninitialized MySQL pool.
  await initLiveCardBus();
  // Provision the built-in sample download library. `storage/` is gitignored
  // runtime state, so without this a fresh clone has an EMPTY /files/library
  // and every signed-download endpoint 404s.
  const sampleLibrary = provisionSampleLibraryFiles();
  if (sampleLibrary.created.length > 0) {
    log.info({ created: sampleLibrary.created }, 'Provisioned sample download library files');
  }
  if (sampleLibrary.failed.length > 0) {
    // Never crash the boot for a fixture write failure — report it honestly.
    log.warn({ failed: sampleLibrary.failed }, 'Could not provision some sample library files');
  }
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

    // The master admin identity is NEVER printed: no PIN, password or TOTP
    // value may ever appear in a terminal, log file, or error report.
    // Set ADMIN_MASTER_PIN / ADMIN_MASTER_EMAIL / ADMIN_MASTER_PASSWORD /
    // ADMIN_TOTP_SECRET in backend/.env to pin a stable development identity.
    if (!ENV.IS_PROD && ENV.ADMIN_CREDENTIALS_SOURCE === 'generated') {
      logger.warn(
        'Development master-admin credentials were generated randomly for this process only. ' +
          'They are NOT printed and NOT written to disk — set ADMIN_MASTER_EMAIL, ADMIN_MASTER_PIN, ' +
          'ADMIN_MASTER_PASSWORD and ADMIN_TOTP_SECRET in backend/.env if you need to log in as master admin.'
      );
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
