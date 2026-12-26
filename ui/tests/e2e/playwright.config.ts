import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: '.',
  // One world behind the fake server, so one test at a time.
  workers: 1,
  reporter: [['list']],
  timeout: 60_000,
  use: {
    baseURL: 'http://127.0.0.1:8781',
    ignoreHTTPSErrors: true,
    // `plain.test` is a plain-HTTP page that is not localhost: no `crypto.subtle`, no clipboard.
    launchOptions: { args: ['--host-resolver-rules=MAP plain.test 127.0.0.1'] },
  },
  webServer: {
    command: 'node --experimental-strip-types ../fake-api.ts',
    url: 'http://127.0.0.1:8781/login/',
  },
})
