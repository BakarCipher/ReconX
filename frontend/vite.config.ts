import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwind from '@tailwindcss/vite'
import { fileURLToPath } from 'node:url'

const proxy = { '/api': { target: 'http://127.0.0.1:' + (process.env.RECONX_API_PORT ?? '8800'), changeOrigin: true } }
export default defineConfig({
  plugins: [react(), tailwind()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  server: { proxy, strictPort: true },
  preview: { proxy, strictPort: true },
})
