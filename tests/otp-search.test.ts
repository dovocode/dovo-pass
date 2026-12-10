import { beforeAll, describe, it, expect, vi, afterEach } from 'vitest';
import {
  ready,
  parseTotpSetup,
  totpCode,
  totpSetupUri,
  matchesItemSearch,
  createAccount,
  generateSecretKey,
  random,
  encryptItem,
  decryptItem,
  uuid,
  type Item,
} from '../packages/core/src/index';
beforeAll(() => ready);
afterEach(() => vi.unstubAllGlobals());
const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
describe('TOTP and client-only search', () => {
  it('matches RFC 6238 SHA1 vectors and preserves supported setup parameters', () => {
    const otp = parseTotpSetup(
      `otpauth://totp/Example:alice?secret=${secret}&issuer=Example&algorithm=SHA1&digits=8&period=30`,
    )!;
    for (const [seconds, code] of [
      [59, '94287082'],
      [1111111109, '07081804'],
      [1111111111, '14050471'],
      [1234567890, '89005924'],
      [2000000000, '69279037'],
      [20000000000, '65353130'],
    ] as const)
      expect(totpCode(otp, seconds * 1000).code).toBe(code);
    expect(totpCode(otp, 59000).remaining).toBe(1);
    expect(totpCode(otp, 60000).remaining).toBe(30);
    for (const algorithm of ['SHA1', 'SHA256', 'SHA512']) {
      const value = parseTotpSetup(
        `otpauth://totp/Example:alice?secret=${secret}&issuer=Example&algorithm=${algorithm}&digits=6&period=60`,
      )!;
      expect(parseTotpSetup(totpSetupUri(value))).toEqual(value);
      expect(totpCode(value, 59000).code).toMatch(/^\d{6}$/);
    }
    expect(parseTotpSetup('')).toBeUndefined();
    expect(parseTotpSetup('gezd gnbv gy3t qojq gezd gnbv gy3t qojq')!.secret).toBe(secret);
    for (const value of [
      'invalid!',
      'otpauth://hotp/Account?secret=' + secret + '&counter=1',
      'otpauth://totp/Account?secret=' + secret + '&digits=7',
    ])
      expect(() => parseTotpSetup(value)).toThrow('valid TOTP');
  });
  it('encrypts OTP and passkey fields; searches only supplied decrypted descriptive data', () => {
    const identity = createAccount(
      'search@example.com',
      'long master password',
      generateSecretKey(),
    ).identity;
    const item: Item = {
      id: uuid(),
      kind: 'passport',
      title: 'Ｔｒａｖｅｌ passport',
      notes: 'Embassy appointment',
      fields: [
        { id: 'name', label: 'Full name', type: 'text', value: 'Alex Example' },
        { id: 'number', label: 'Passport number', type: 'secret', value: 'HIDDEN123456' },
      ],
      favorite: false,
      attachments: [{ id: uuid(), name: 'VISA-scan.pdf', mime: 'application/pdf', size: 3 }],
      updatedAt: new Date().toISOString(),
      totp: parseTotpSetup(secret),
      passkeys: [
        {
          credentialId: 'a'.repeat(22),
          rpId: 'example.com',
          userName: 'alice',
          userDisplayName: 'Alice Website',
          state: 'PRIVATE-PASSKEY-STATE',
        },
      ],
    };
    const key = random(),
      record = encryptItem(item, uuid(), 1, 1, key, identity);
    for (const text of [
      secret,
      item.title,
      item.notes,
      'PRIVATE-PASSKEY-STATE',
      'VISA-scan.pdf',
      'HIDDEN123456',
    ])
      expect(JSON.stringify(record)).not.toContain(text);
    expect(decryptItem(record, key, identity.public)).toEqual(item);
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    for (const query of ['travel passport', 'alex VISA', 'EMBASSY', 'example.com alice', ''])
      expect(matchesItemSearch(item, query)).toBe(true);
    for (const query of [secret, 'PRIVATE-PASSKEY-STATE', 'HIDDEN123456', 'not-on-this-device'])
      expect(matchesItemSearch(item, query)).toBe(false);
    expect(fetch).not.toHaveBeenCalled();
  });
});
