import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';

export default defineConfig({
  base: '/admin/',
  input: { views: fileURLToPath(new URL('./src/main.js', import.meta.url)) },
  plugins: [vue()],
  build: {
    outDir: fileURLToPath(new URL('../../internal/server/control/web/assets/vue/', import.meta.url)),
    emptyOutDir: true,
    license: { fileName: 'LICENSES.txt' },
    rolldownOptions: {
      // The shell and Vue views share the same session, locale, and API helpers.
      external: (id) => id.startsWith('/admin/assets/'),
      preserveEntrySignatures: 'strict',
      output: {
        entryFileNames: '[name].js',
        assetFileNames: '[name][extname]',
      },
    },
  },
});
