import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  randomInt,
  timingSafeEqual,
} from 'node:crypto';

const KEY_ENV = 'MFA_ENCRYPTION_KEY';
export function mfaConfigured(): boolean {
  return Boolean(process.env[KEY_ENV]?.trim());
}
function parseKey(): Buffer {
  const raw = process.env[KEY_ENV]?.trim() ?? '';
  const key = /^[0-9a-fA-F]{64}$/.test(raw)
    ? Buffer.from(raw, 'hex')
    : Buffer.from(raw, 'base64url');
  if (key.length !== 32)
    throw new Error(
      'MFA_ENCRYPTION_KEY must decode to 32 bytes: use 64 hex characters or base64url.',
    );
  return key;
}
export function validateMfaConfig(): void {
  if (mfaConfigured()) parseKey();
}
export function encryptTotpSecret(secret: string): string {
  const iv = randomBytes(12),
    cipher = createCipheriv('aes-256-gcm', parseKey(), iv);
  const data = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  return `v1.${iv.toString('base64url')}.${cipher.getAuthTag().toString('base64url')}.${data.toString('base64url')}`;
}
export function decryptTotpSecret(value: string): string {
  const [version, iv, tag, data] = value.split('.');
  if (version !== 'v1' || !iv || !tag || !data)
    throw new Error('Invalid stored authenticator secret.');
  const decipher = createDecipheriv('aes-256-gcm', parseKey(), Buffer.from(iv, 'base64url'));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([
    decipher.update(Buffer.from(data, 'base64url')),
    decipher.final(),
  ]).toString('utf8');
}
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Decode(value: string): Buffer {
  const clean = value.toUpperCase().replace(/=+$/, '');
  let bits = 0,
    valueBits = 0;
  const bytes: number[] = [];
  for (const char of clean) {
    const index = BASE32.indexOf(char);
    if (index < 0) throw new Error('Invalid base32 secret.');
    bits = (bits << 5) | index;
    valueBits += 5;
    if (valueBits >= 8) {
      bytes.push((bits >> (valueBits - 8)) & 0xff);
      valueBits -= 8;
    }
  }
  return Buffer.from(bytes);
}
export function generateTotpSecret(): string {
  const bytes = randomBytes(20);
  let bits = 0,
    valueBits = 0,
    out = '';
  for (const byte of bytes) {
    bits = (bits << 8) | byte;
    valueBits += 8;
    while (valueBits >= 5) {
      out += BASE32[(bits >> (valueBits - 5)) & 31];
      valueBits -= 5;
    }
  }
  if (valueBits > 0) out += BASE32[(bits << (5 - valueBits)) & 31];
  return out;
}
function totpAt(key: Buffer, counter: number): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt.asUintN(64, BigInt(counter)));
  const digest = createHmac('sha1', key).update(message).digest(),
    offset = digest[digest.length - 1]! & 15,
    binary =
      ((digest[offset]! & 0x7f) << 24) |
      (digest[offset + 1]! << 16) |
      (digest[offset + 2]! << 8) |
      digest[offset + 3]!;
  return String(binary % 1_000_000).padStart(6, '0');
}
export function verifyTotpCode(secretBase32: string, code: string, now = Date.now()): boolean {
  const clean = code.replace(/[\s-]/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  let key: Buffer;
  try {
    key = base32Decode(secretBase32);
  } catch {
    return false;
  }
  const counter = Math.floor(now / 30_000);
  for (const delta of [-1, 0, 1]) {
    const expected = totpAt(key, counter + delta);
    if (
      expected.length === clean.length &&
      timingSafeEqual(Buffer.from(expected), Buffer.from(clean))
    )
      return true;
  }
  return false;
}
const CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
export function generateRecoveryCodes(count = 8): string[] {
  return Array.from({ length: count }, () => {
    const groups = Array.from({ length: 3 }, () =>
      Array.from({ length: 4 }, () => CODE_ALPHABET[randomInt(CODE_ALPHABET.length)]).join(''),
    );
    return groups.join('-');
  });
}
export function hashRecoveryCode(code: string): string {
  const normalized = code.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return createHash('sha256').update(normalized).digest('hex');
}
