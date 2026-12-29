import { defineConfig } from '@playwright/test'

// CI keeps Playwright's pinned Chromium; a local acceptance can use the installed Edge.
const channel = process.env.MANULATTICE_E2E_CHANNEL
if (channel !== undefined && channel !== 'msedge') throw new Error('Expected msedge or the bundled default browser')

export default defineConfig({
  testDir: './tests',
  workers: 1,
  timeout: 90_000,
  expect: { timeout: 30_000 },
  use: {
    baseURL: process.env.MANULATTICE_E2E_URL ?? 'http://127.0.0.1:8085',
    browserName: 'chromium',
    ...(channel ? { channel } : {}),
  },
})
