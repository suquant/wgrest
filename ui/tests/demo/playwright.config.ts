import { defineConfig } from '@playwright/test'

const port = process.env.DEMO_PORT ?? '8797'

export default defineConfig({
  testDir: '.',
  outputDir: '../../demo-out/.results',
  reporter: [['list']],
  timeout: 90_000,
  use: { baseURL: `http://127.0.0.1:${port}/wgrest/` },
  webServer: { command: 'node --experimental-strip-types serve.ts', url: `http://127.0.0.1:${port}/wgrest/` },
})
