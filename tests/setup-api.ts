import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { afterAll, expect } from 'vitest';

// Independent processes keep real production throttling enabled without suites sharing quotas.
const path = expect.getState().testPath ?? '';
if (path.endsWith('.integration.test.ts') || path.endsWith('native-passkeys.test.ts')) {
  const listener = createServer();
  await new Promise<void>((resolve, reject) => {
    listener.once('error', reject);
    listener.listen(0, '127.0.0.1', resolve);
  });
  const address = listener.address();
  if (!address || typeof address === 'string') throw new Error('Missing test API port.');
  const port = address.port;
  await new Promise<void>((resolve, reject) =>
    listener.close((error) => (error ? reject(error) : resolve())),
  );
  const child = spawn(process.execPath, ['--import', 'tsx', 'src/main.ts'], {
    cwd: fileURLToPath(new URL('../apps/api/', import.meta.url)),
    env: {
      ...process.env,
      PORT: String(port),
      // Test-only key so MFA enrolment can be exercised; production sets its own.
      MFA_ENCRYPTION_KEY: process.env.MFA_ENCRYPTION_KEY ?? '07'.repeat(32),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '',
    startupError: Error | undefined;
  for (const stream of [child.stdout, child.stderr])
    stream.on('data', (chunk: Buffer) => {
      output = (output + chunk.toString('utf8')).slice(-8192);
    });
  child.on('error', (error) => {
    startupError = error;
  });
  const killOnExit = () => {
    child.kill('SIGTERM');
  };
  process.once('exit', killOnExit);
  const previousUrl = process.env.TEST_API_URL;
  async function stop() {
    process.removeListener('exit', killOnExit);
    if (previousUrl === undefined) delete process.env.TEST_API_URL;
    else process.env.TEST_API_URL = previousUrl;
    if (child.exitCode !== null || child.signalCode !== null || startupError) return;
    const closed = new Promise<void>((resolve) => child.once('exit', () => resolve()));
    const timer = setTimeout(() => child.kill('SIGKILL'), 5000);
    child.kill('SIGTERM');
    try {
      await closed;
    } finally {
      clearTimeout(timer);
    }
  }
  const url = `http://127.0.0.1:${port}`;
  try {
    const deadline = Date.now() + 20_000;
    while (true) {
      if (startupError) throw startupError;
      if (child.exitCode !== null || child.signalCode !== null)
        throw new Error(`Test API exited before readiness:\n${output}`);
      let ready = false;
      try {
        ready = (await fetch(`${url}/health`, { signal: AbortSignal.timeout(500) })).ok;
      } catch {
        // The process has not bound its listener yet; bounded readiness wait only.
      }
      if (ready) break;
      if (Date.now() >= deadline) throw new Error(`Test API readiness timed out:\n${output}`);
      await delay(100);
    }
    process.env.TEST_API_URL = url;
    afterAll(stop, 10_000);
  } catch (error) {
    await stop();
    throw error;
  }
}
