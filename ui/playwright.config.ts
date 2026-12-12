import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: 'tests',
  workers: 1,
  timeout: 45000,
  use: { channel: process.env['BROWSER_CHANNEL'] || 'chrome', viewport: { width: 1440, height: 960 } },
});
