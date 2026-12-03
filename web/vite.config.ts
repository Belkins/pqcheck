import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import path from 'node:path';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  envPrefix: ['VITE_', 'PUBLIC_'],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
      '@data': path.resolve(__dirname, '../data'),
    },
  },
  build: {
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks: {
          'saas-index-data': [path.resolve(__dirname, '../data/saas-index-2026-12-03.json')],
          'react-vendor': ['react', 'react-dom', 'lucide-react'],
        },
      },
    },
  },
  server: {
    port: 4321,
    fs: {
      allow: [path.resolve(__dirname, '..')],
    },
  },
});
