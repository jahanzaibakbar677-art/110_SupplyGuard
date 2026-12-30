import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': process.env.SUPPLYGUARD_API ?? 'http://localhost:8000' } },
  preview: { proxy: { '/api': process.env.SUPPLYGUARD_API ?? 'http://localhost:8000' } },
})
