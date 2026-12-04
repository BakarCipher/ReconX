import { randomBytes } from 'node:crypto'
import { defineConfig } from '@playwright/test'

process.env.RECONX_E2E_PASSWORD ||= randomBytes(20).toString('base64url') + 'aZ7!'
const windows = process.platform === 'win32'
const python = process.env.RECONX_TEST_PYTHON ?? (windows ? '../.venv/Scripts/python.exe' : '../.venv/bin/python')
export default defineConfig({
  testDir: './tests', workers: 1, timeout: 45_000, fullyParallel: false,
  use: { baseURL: 'http://127.0.0.1:15173', channel: process.env.RECONX_BROWSER_CHANNEL, trace: 'retain-on-failure' },
  webServer: [
    { command: `"${python}" -m tests.browser_server`, cwd: '../backend', url: 'http://127.0.0.1:18080/api/health',
      env: { RECONX_E2E_PASSWORD: process.env.RECONX_E2E_PASSWORD }, timeout: 45_000 },
    { command: 'npm run dev -- --port 15173', url: 'http://127.0.0.1:15173', env: { RECONX_API_PORT: '18080' }, timeout: 45_000 },
  ],
})
