import { Secret, TOTP, URI } from 'otpauth';
import { totpSchema, type Totp } from './schemas';

export function parseTotpSetup(value: string): Totp | undefined {
  value = value.trim();
  if (!value) return undefined;
  try {
    const otp = value.toLowerCase().startsWith('otpauth:')
      ? URI.parse(value)
      : new TOTP({ secret: Secret.fromBase32(value.replace(/[\s=-]/g, '').toUpperCase()) });
    if (!(otp instanceof TOTP)) throw new Error('Only time-based OTP is supported.');
    return totpSchema.parse({
      secret: otp.secret.base32,
      issuer: otp.issuer,
      account: otp.label,
      algorithm: otp.algorithm,
      digits: otp.digits,
      period: otp.period,
    });
  } catch {
    throw new Error(
      'Enter a valid TOTP setup key or otpauth://totp URI (SHA1/256/512, 6 or 8 digits).',
    );
  }
}

export function totpSetupUri(value: Totp): string {
  return new TOTP({
    ...value,
    label: value.account,
    secret: Secret.fromBase32(value.secret),
  }).toString();
}

export function totpCode(value: Totp, timestamp = Date.now()): { code: string; remaining: number } {
  const otp = new TOTP({ ...value, secret: Secret.fromBase32(value.secret) });
  return {
    code: otp.generate({ timestamp }),
    remaining: value.period - (Math.floor(timestamp / 1000) % value.period),
  };
}
