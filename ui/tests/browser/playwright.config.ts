import { defineConfig } from '@playwright/test'

// Run by tests/browser/world.sh, which is the machine: it sets KIND, WIDTH, SCHEME, LINK and T.
export default defineConfig({
  testDir: '.',
  // One server behind it, and each row goes on from the one before.
  workers: 1,
  reporter: [['list']],
  timeout: 120_000,
  maxFailures: 1,
  expect: { timeout: 15_000 },
})
