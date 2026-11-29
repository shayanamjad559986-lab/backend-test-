// PM2 ecosystem for UltraDownloader.
//
// The app MUST be reachable from nginx on the same host, but must NEVER be
// exposed directly to the internet: nginx terminates TLS and forwards
// X-Real-IP, so Node binds the loopback interface only.
//
// Configuration lives in `.env` (see .env.example). The only values set here
// are the ones the process needs before `.env` is read — and HOST is fixed
// deliberately so a stray 0.0.0.0 in a shell profile cannot expose the app.
module.exports = {
  apps: [
    {
      name: 'ultradownloader-backend',
      script: './src/server.js',
      cwd: __dirname,
      instances: 1, // Single primary node keeps the in-RAM SSE card bus unified (see REDIS_ENABLED in .env)
      exec_mode: 'fork',
      autorestart: true,
      max_memory_restart: '1G',
      env: {
        NODE_ENV: 'production',
        // Loopback only — nginx (same host) proxies to this port.
        HOST: '127.0.0.1',
      },
      // PORT, DB_*, JWT_*, AES_256_VAULT_KEY etc. all come from .env.
      // Production boot fails closed if any required secret is missing.
    },
  ],
};
