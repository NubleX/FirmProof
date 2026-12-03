import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5176,
    // The IoT Worker answers on idarti.com today; the console calls it there.
  },
  build: { target: 'es2020', sourcemap: false, reportCompressedSize: false },
});
