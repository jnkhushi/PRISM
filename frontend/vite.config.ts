import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    // In development the browser talks only to Vite; /api is forwarded to prism-api.
    // 127.0.0.1 (not localhost) avoids the slow IPv6-first lookup on Windows.
    proxy: {
      '/api': 'http://127.0.0.1:8000',
    },
  },
})
