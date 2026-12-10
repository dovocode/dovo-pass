import { beforeAll, describe, expect, it } from 'vitest';
import {
  VaultClient,
  ready,
  uuid,
  generateSecretKey,
  totpCode,
  type Cache,
  type Totp,
} from '../packages/core/src/index';

const api = process.env.TEST_API_URL,
  suite = api ? describe : describe.skip;
const password = 'mfa integration master password';
function cache(): Cache {
  const values = new Map<string, string>();
  return {
    get: async (key) => values.get(key) ?? null,
    set: async (key, value) => {
      values.set(key, value);
    },
  };
}
function wrongCode(code: string): string {
  return String((Number(code) + 1) % 1_000_000).padStart(6, '0');
}
function totp(secret: string, account: string): Totp {
  return {
    secret,
    issuer: 'Dovo Pass',
    account,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
  };
}
beforeAll(() => ready);

suite('TOTP sign-in MFA and recovery codes', () => {
  it('enrols, gates every fresh sign-in, consumes recovery codes once, regenerates and disables', async () => {
    const email = `mfa-${uuid()}@example.test`,
      secret = generateSecretKey(),
      owner = new VaultClient(api!, cache(), false, 'MFA owner session');
    await owner.register(email, password, secret);
    expect(await owner.mfaStatus()).toMatchObject({
      configured: true,
      enabled: false,
      recoveryCodesRemaining: 0,
    });
    const started = await owner.startTotpEnrolment();
    expect(started.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(started.otpauthUri).toContain(`secret=${started.secret}`);
    const good = totpCode(totp(started.secret, email)).code;
    await expect(owner.confirmTotpEnrolment(wrongCode(good))).rejects.toThrow('not correct');
    expect((await owner.mfaStatus()).enabled).toBe(false);
    const codes = await owner.confirmTotpEnrolment(totpCode(totp(started.secret, email)).code);
    expect(codes).toHaveLength(8);
    expect(await owner.mfaStatus()).toMatchObject({ enabled: true, recoveryCodesRemaining: 8 });
    for (const body of codes) expect(JSON.stringify(started)).not.toContain(body);
    // A fresh password sign-in now stops at the authenticator prompt.
    const wrongPrompt = new VaultClient(api!, cache());
    wrongPrompt.mfaPrompt = async () => wrongCode(totpCode(totp(started.secret, email)).code);
    await expect(wrongPrompt.login(email, password, secret)).rejects.toThrow('authenticator');
    // One recovery code signs in exactly once.
    const byCode = new VaultClient(api!, cache());
    byCode.mfaPrompt = async () => codes[0]!;
    await byCode.login(email, password, secret);
    expect(byCode.vaults[0]!.name).toBe('Personal');
    const reused = new VaultClient(api!, cache());
    reused.mfaPrompt = async () => codes[0]!;
    await expect(reused.login(email, password, secret)).rejects.toThrow('authenticator');
    expect((await owner.mfaStatus()).recoveryCodesRemaining).toBe(7);
    // A current TOTP code also signs in.
    const byTotp = new VaultClient(api!, cache());
    byTotp.mfaPrompt = async () => totpCode(totp(started.secret, email)).code;
    await byTotp.login(email, password, secret);
    // Regeneration invalidates the old codes.
    const fresh = await owner.regenerateRecoveryCodes(totpCode(totp(started.secret, email)).code);
    expect(fresh).toHaveLength(8);
    const stale = new VaultClient(api!, cache());
    stale.mfaPrompt = async () => codes[1]!;
    await expect(stale.login(email, password, secret)).rejects.toThrow('authenticator');
    // Disabling needs a fresh code and removes the gate.
    await expect(
      owner.disableTotp(wrongCode(totpCode(totp(started.secret, email)).code)),
    ).rejects.toThrow('authenticator');
    expect((await owner.mfaStatus()).enabled).toBe(true);
    await owner.disableTotp(fresh[0]!);
    expect(await owner.mfaStatus()).toMatchObject({ enabled: false, recoveryCodesRemaining: 0 });
    const plain = new VaultClient(api!, cache());
    await plain.login(email, password, secret);
    expect(plain.unlocked).toBe(true);
  });
  it('rejects unauthenticated enrolment and sign-in races fail closed', async () => {
    const response = await fetch(`${api}/account/mfa/totp/start`, { method: 'POST' });
    expect(response.status).toBe(401);
    const verify = await fetch(`${api}/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mfaChallengeId: uuid(), mfaToken: 'x'.repeat(43), code: '123456' }),
    });
    expect(verify.status).toBe(401);
  });
});
