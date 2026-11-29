import { defineConfig } from 'vitest/config';

// ---------------------------------------------------------------------------
// TEST CONFIGURATION
// - NODE_ENV=test makes env.js load `.env.test` (a dedicated test database),
//   never the developer's real `.env` database.
// - A single fork keeps the in-process standby store (and the module-level
//   rate limiters / caches) in ONE process across every test file, exactly
//   like the running server. Two parallel workers would each get their own
//   in-memory DB and the two files would fight over shared rows.
// ---------------------------------------------------------------------------
export default defineConfig({
  test: {
    include: ['test/**/*.test.js'],
    exclude: ['node_modules/**', 'dist/**'],
    environment: 'node',
    env: {
      NODE_ENV: 'test',
    },
    testTimeout: 20000,
    hookTimeout: 60000,
    pool: 'forks',
    poolOptions: {
      forks: {
        singleFork: true,
        minForks: 1,
        maxForks: 1,
      },
    },
    fileParallelism: false,
    sequence: { shuffle: false },
    restoreMocks: true,
    clearMocks: true,
  },
});
