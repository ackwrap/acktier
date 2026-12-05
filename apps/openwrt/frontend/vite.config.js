import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';

export default defineConfig(({ command }) => ({
  base: command === 'serve' ? '/' : './',
  publicDir: fileURLToPath(new URL('../../../web/shared/public/', import.meta.url)),
  plugins: [vue()],
  resolve: { dedupe: ['vue'] },
  server: {
    host: '127.0.0.1',
    port: 5178,
    fs: {
      allow: [
        fileURLToPath(new URL('.', import.meta.url)),
        fileURLToPath(new URL('../../../web/shared/', import.meta.url)),
      ],
    },
  },
  build: {
    outDir: fileURLToPath(
      new URL('../luci-app-acktier/htdocs/luci-static/resources/acktier', import.meta.url),
    ),
    emptyOutDir: true,
    // Keep one tiny CSS file so Shadow DOM <link> loads all styles without leaking into Light DOM
    cssCodeSplit: false,
    manifest: 'manifest.json',
    license: { fileName: 'LICENSES.txt' },
    rolldownOptions: {
      input: fileURLToPath(new URL('./src/main.js', import.meta.url)),
      preserveEntrySignatures: 'strict',
      output: {
        entryFileNames: 'app-[hash].js',
        chunkFileNames: 'chunks/[name]-[hash].js',
        assetFileNames: (info) => {
          if (info.name && info.name.endsWith('.css')) return 'app-[hash].css';
          return 'assets/[name][extname]';
        },
      },
    },
  },
}));
