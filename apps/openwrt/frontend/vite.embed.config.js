import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';

export default defineConfig({
  plugins: [vue()],
  publicDir: false,
  build: {
    lib: {
      entry: fileURLToPath(new URL('./src/client.js', import.meta.url)),
      formats: ['es'],
      fileName: 'client',
      cssFileName: 'style',
    },
    rolldownOptions: {
      external: ['vue'],
    },
  },
});
