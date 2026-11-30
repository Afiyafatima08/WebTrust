import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In development the frontend calls /api/... and Vite forwards it to the Express server.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': { target: 'http://127.0.0.1:3001', changeOrigin: true },
    },
  },
})
