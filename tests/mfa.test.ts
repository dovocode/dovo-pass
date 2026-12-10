import { beforeAll, describe, expect, it } from 'vitest';
import {
  decryptTotpSecret,
  encryptTotpSecret,
  generateRecoveryCodes,
  generateTotpSecret,
  hashRecoveryCode,
  validateMfaConfig,
  verifyTotpCode,
} from '../apps/api/src/mfa';
import { totpCode, type Totp } from '../packages/core/src/index';

// RFC 4226/HOTP test secret "12345678901234567890" in base32.
const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
beforeAll(() => {
  process.env.MFA_ENCRYPTION_KEY = '07'.repeat(32);
});
describe('server MFA primitives', () => {
  it('verifies RFC TOTP codes in the current step and one step either side', () => {
    expect(verifyTotpCode(rfcSecret, '755224', 0)).toBe(true);
    expect(verifyTotpCode(rfcSecret, '287082', 59_000)).toBe(true);
    expect(verifyTotpCode(rfcSecret, '287082', 29_000)).toBe(true);
    expect(verifyTotpCode(rfcSecret, '287082', 89_000)).toBe(true);
    expect(verifyTotpCode(rfcSecret, '287082', 119_000)).toBe(false);
    expect(verifyTotpCode(rfcSecret, '000000', 59_000)).toBe(false);
    expect(verifyTotpCode(rfcSecret, '28708', 59_000)).toBe(false);
    expect(verifyTotpCode(rfcSecret, '287082 ', 59_000)).toBe(true);
  });
  it('generates secrets that the shared OTP implementation accepts', () => {
    for (let i = 0; i < 5; i++) {
      const secret = generateTotpSecret(),
        value: Totp = {
          secret,
          issuer: 'Dovo Pass',
          account: 'mfa@example.test',
          algorithm: 'SHA1',
          digits: 6,
          period: 30,
        };
      expect(verifyTotpCode(secret, totpCode(value).code)).toBe(true);
    }
  });
  it('encrypts the TOTP secret under the configured key and rejects malformed keys', () => {
    const encrypted = encryptTotpSecret(rfcSecret);
    expect(encrypted).not.toContain(rfcSecret);
    expect(decryptTotpSecret(encrypted)).toBe(rfcSecret);
    process.env.MFA_ENCRYPTION_KEY = 'too-short';
    expect(() => validateMfaConfig()).toThrow('32 bytes');
    expect(() => encryptTotpSecret(rfcSecret)).toThrow('32 bytes');
    process.env.MFA_ENCRYPTION_KEY = '07'.repeat(32);
    expect(() => decryptTotpSecret(encrypted)).not.toThrow();
  });
  it('generates distinct recovery codes and hashes them independent of formatting', () => {
    const codes = generateRecoveryCodes();
    expect(new Set(codes).size).toBe(8);
    for (const code of codes) expect(code).toMatch(/^[A-Z2-9]{4}(-[A-Z2-9]{4}){2}$/);
    expect(hashRecoveryCode(codes[0]!)).toBe(
      hashRecoveryCode(codes[0]!.replaceAll('-', '').toLowerCase()),
    );
    expect(hashRecoveryCode(codes[0]!)).not.toBe(hashRecoveryCode(codes[1]!));
  });
});
