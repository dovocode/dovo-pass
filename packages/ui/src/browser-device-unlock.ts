import {
  ready,
  random,
  encode,
  decode,
  encryptJson,
  decryptJson,
  wipe,
  cipherSchema,
} from '@dovo/core';
import { z } from 'zod';
import { configureDeviceUnlock, type DeviceUnlock } from './device-unlock';

const buffer = (bytes: Uint8Array): ArrayBuffer => new Uint8Array(bytes).buffer;
const storageKey = 'dovo-pass:device-unlock:v1';
const recordSchema = z
  .object({
    credentialId: z.string().min(1).max(2000),
    salt: z.string().length(43),
    payload: cipherSchema,
  })
  .strict();
const context = () => `Dovo Pass device unlock v1:${location.origin}`;
function extensionResult(credential: Credential | null): {
  credential: PublicKeyCredential;
  key?: Uint8Array;
} {
  if (!(credential instanceof PublicKeyCredential))
    throw new Error('Device authentication was cancelled.');
  const first = credential.getClientExtensionResults().prf?.results?.first;
  return {
    credential,
    key: first
      ? new Uint8Array(
          ArrayBuffer.isView(first)
            ? first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength)
            : first,
        )
      : undefined,
  };
}
const adapter: DeviceUnlock = {
  async status() {
    const available =
      typeof PublicKeyCredential !== 'undefined' &&
      (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
    return {
      available,
      enabled: !!localStorage.getItem(storageKey),
      label: 'device authentication',
    };
  },
  async save(value) {
    await ready;
    const salt = random();
    const result = extensionResult(
      await navigator.credentials.create({
        publicKey: {
          rp: { name: 'Dovo Pass device unlock' },
          user: { id: buffer(random()), name: 'Dovo Pass', displayName: 'Dovo Pass' },
          challenge: buffer(random()),
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            residentKey: 'required',
            userVerification: 'required',
          },
          extensions: { prf: { eval: { first: buffer(salt) } } },
        },
      }),
    );
    let key = result.key;
    try {
      if (!key)
        key = extensionResult(
          await navigator.credentials.get({
            publicKey: {
              challenge: buffer(random()),
              allowCredentials: [{ type: 'public-key', id: result.credential.rawId }],
              userVerification: 'required',
              extensions: { prf: { eval: { first: buffer(salt) } } },
            },
          }),
        ).key;
      if (!key || key.length !== 32)
        throw new Error(
          'This device does not support protected PRF unlock. Use your master password and Secret Key.',
        );
      localStorage.setItem(
        storageKey,
        JSON.stringify({
          credentialId: result.credential.id,
          salt: encode(salt),
          payload: encryptJson(value, key, context()),
        }),
      );
    } finally {
      if (key) wipe(key);
      wipe(salt);
    }
  },
  async read() {
    await ready;
    const raw = localStorage.getItem(storageKey);
    if (!raw) throw new Error('Enable device unlock in account settings first.');
    const record = recordSchema.parse(JSON.parse(raw));
    const { key } = extensionResult(
      await navigator.credentials.get({
        publicKey: {
          challenge: buffer(random()),
          allowCredentials: [{ type: 'public-key', id: buffer(decode(record.credentialId)) }],
          userVerification: 'required',
          extensions: { prf: { eval: { first: buffer(decode(record.salt)) } } },
        },
      }),
    );
    if (!key || key.length !== 32)
      throw new Error(
        'Protected device unlock is unavailable. Use your master password and Secret Key.',
      );
    try {
      return decryptJson(record.payload, key, context(), z.string().max(20000));
    } finally {
      wipe(key);
    }
  },
  async remove() {
    localStorage.removeItem(storageKey);
  },
};
export function configureBrowserDeviceUnlock(): void {
  configureDeviceUnlock(adapter);
}
