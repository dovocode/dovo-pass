import { execFileSync } from 'node:child_process';
import { build } from 'esbuild';
execFileSync('vite', ['build'], { stdio: 'inherit' });
await build({
  entryPoints: ['src/passkey-hook.ts', 'src/passkey-bridge.ts'],
  bundle: true,
  format: 'iife',
  target: 'chrome120',
  platform: 'browser',
  outdir: 'dist',
  minify: true,
});
