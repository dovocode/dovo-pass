import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({
  plugins: [react()],
  // Prebundle lazy health dependencies so opening the panel does not reload the unlocked vault.
  optimizeDeps: {
    include: [
      '@dovo/core > @zxcvbn-ts/core',
      '@dovo/core > @zxcvbn-ts/language-common',
      '@dovo/core > @zxcvbn-ts/language-en',
    ],
  },
  server: { strictPort: true },
});
