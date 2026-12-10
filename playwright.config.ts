import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: 'tests/e2e',
  timeout: 60_000,
  workers: 1,
  use: {
    baseURL: 'http://localhost:5173',
    viewport: { width: 1280, height: 850 },
    trace: 'retain-on-failure',
  },
  webServer: [
    {
      command: 'pnpm --filter @dovo/api dev',
      env: { PORT: '3001' },
      url: 'http://localhost:3001/health',
      reuseExistingServer: !process.env.CI || process.env.DOVO_REUSE_API === '1',
    },
    {
      command: 'pnpm --filter @dovo/web dev',
      url: 'http://localhost:5173',
      reuseExistingServer: !process.env.CI,
    },
  ],
});
