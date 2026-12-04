import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
import { mockAdminApiPlugin } from './mock_server.js';

export default defineConfig(({ command }) => ({
  base: '/admin/',
  publicDir: fileURLToPath(new URL('./public/', import.meta.url)),
  plugins: [vue(), ...(command === 'serve' ? [mockAdminApiPlugin()] : [])],
  resolve: { dedupe: ['vue'] },
  server: {
    host: '127.0.0.1',
    port: 5179,
    fs: {
      allow: [
        fileURLToPath(new URL('.', import.meta.url)),
        fileURLToPath(new URL('../shared/', import.meta.url)),
      ],
    },
  },
  build: {
    outDir: fileURLToPath(new URL('../../internal/server/control/web/', import.meta.url)),
    emptyOutDir: true,
    assetsDir: 'assets',
    cssCodeSplit: false,
    license: { fileName: 'assets/LICENSES.txt' },
    rolldownOptions: {
      input: fileURLToPath(new URL('./index.html', import.meta.url)),
      output: {
        entryFileNames: 'assets/app.js',
        chunkFileNames: 'assets/chunks/[name]-[hash].js',
        assetFileNames: (assetInfo) => {
          if (assetInfo.names?.[0]?.endsWith('.css')) return 'assets/app.css';
          return 'assets/[name][extname]';
        },
      },
    },
  },
}));
