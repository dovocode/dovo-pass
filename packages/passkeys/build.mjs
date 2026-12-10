import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
const cwd = fileURLToPath(new URL('.', import.meta.url));
execFileSync('cargo', ['build', '--locked', '--release', '--target', 'wasm32-unknown-unknown'], {
  cwd,
  stdio: 'inherit',
});
execFileSync(
  'wasm-bindgen',
  [
    'target/wasm32-unknown-unknown/release/dovo_pass_passkeys.wasm',
    '--target',
    'web',
    '--out-dir',
    'generated',
    '--out-name',
    'dovo_pass_passkeys',
  ],
  { cwd, stdio: 'inherit' },
);
