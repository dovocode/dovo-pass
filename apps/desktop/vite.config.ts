import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({
  plugins: [react()],
  optimizeDeps: {
    include: [
      '@dovo/core > @zxcvbn-ts/core',
      '@dovo/core > @zxcvbn-ts/language-common',
      '@dovo/core > @zxcvbn-ts/language-en',
    ],
  },
  server: { port: 1420, strictPort: true },
  clearScreen: false,
});
