import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Argus 前端：dev 端口 5174（避开 Meridian 的 5173），代理 /api 至后端 :8090
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8090',
        changeOrigin: true,
      },
    },
  },
})
