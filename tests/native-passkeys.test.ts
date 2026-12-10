import { beforeAll, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import {
  generateRegistrationOptions,
  generateAuthenticationOptions,
  verifyRegistrationResponse,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { Pool } from 'pg';
import {
  createPasskey,
  usePasskey,
  initializePasskeys,
  createOptionsSchema,
  getOptionsSchema,
} from '../packages/passkeys/src/index';
import {
  ready,
  encode,
  random,
  uuid,
  passkeySchema,
  generateSecretKey,
  VaultClient,
  fingerprint,
  nativePasswordSchema,
  bundleSchema,
  parseTotpSetup,
  type Cache,
} from '../packages/core/src/index';

const origin = 'https://login.example.com',
  rpID = 'example.com';
const binary =
  process.env.DOVO_NATIVE_PASSKEY_BIN ??
  fileURLToPath(
    new URL(
      `../packages/passkeys/target/debug/dovo-pass-native-test${process.platform === 'win32' ? '.exe' : ''}`,
      import.meta.url,
    ),
  );
async function native<T>(schema: z.ZodType<T>, command: unknown): Promise<T> {
  const output = await new Promise<string>((resolve, reject) => {
    const process = spawn(binary, [], { stdio: ['pipe', 'pipe', 'pipe'] });
    const chunks: Buffer[] = [];
    let size = 0;
    process.on('error', reject);
    process.stdout.on('data', (data: Buffer) => {
      size += data.length;
      if (size > 8 * 1024 * 1024) {
        process.kill();
        reject(new Error('Native reply too large'));
      } else chunks.push(data);
    });
    process.stderr.resume();
    process.on('close', (code) =>
      code === 0
        ? resolve(Buffer.concat(chunks).toString('utf8'))
        : reject(new Error(`Native engine exited: ${code}`)),
    );
    process.stdin.on('error', reject);
    process.stdin.end(JSON.stringify(command));
  });
  const result = z
    .object({ value: schema.optional(), error: z.string().optional() })
    .parse(JSON.parse(output));
  if (result.error) throw new Error(result.error);
  return schema.parse(result.value);
}
const createdSchema = z.object({
  credentialId: z.string(),
  userHandle: z.string(),
  attestationObject: z.string(),
  authenticatorData: z.string(),
  saved: passkeySchema,
});
const assertionSchema = z.object({
  credentialId: z.string(),
  userHandle: z.string(),
  authenticatorData: z.string(),
  signature: z.string(),
});
function clientData(type: 'webauthn.create' | 'webauthn.get', challenge: string) {
  const bytes = Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  return {
    json: bytes.toString('base64url'),
    hash: createHash('sha256').update(bytes).digest('base64url'),
  };
}
async function createNative() {
  const options = createOptionsSchema.parse(
    await generateRegistrationOptions({
      rpName: 'Example',
      rpID,
      userName: 'native@example.com',
      userDisplayName: 'Native user',
      supportedAlgorithmIDs: [-7],
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    }),
  );
  const client = clientData('webauthn.create', options.challenge);
  const request = {
    rpId: rpID,
    rpName: options.rp.name,
    userName: options.user.name,
    userDisplayName: options.user.displayName,
    userHandle: options.user.id,
    clientDataHash: client.hash,
    algorithms: [-7],
    excludedCredentialIds: [],
    existing: [],
  };
  const created = await native(createdSchema, { operation: 'create', request });
  const verification = await verifyRegistrationResponse({
    response: {
      id: created.credentialId,
      rawId: created.credentialId,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: client.json,
        attestationObject: created.attestationObject,
        transports: ['internal'],
      },
    },
    expectedChallenge: options.challenge,
    expectedOrigin: origin,
    expectedRPID: rpID,
    requireUserVerification: true,
  });
  expect(verification.verified).toBe(true);
  expect(verification.registrationInfo?.credentialDeviceType).toBe('multiDevice');
  expect(verification.registrationInfo?.credentialBackedUp).toBe(true);
  if (!verification.registrationInfo) throw new Error('Missing verified credential');
  return { created, options, request, credential: verification.registrationInfo.credential };
}

beforeAll(async () => {
  await ready;
  await initializePasskeys(
    await readFile(
      new URL('../packages/passkeys/generated/dovo_pass_passkeys_bg.wasm', import.meta.url),
    ),
  );
});

describe('native passkeys', () => {
  it('verifies native registration and assertions independently, and uses the same keys in both native and WASM engines', async () => {
    const { created, credential, options: registrationOptions } = await createNative();
    const options = getOptionsSchema.parse(
      await generateAuthenticationOptions({ rpID, userVerification: 'required' }),
    );
    const client = clientData('webauthn.get', options.challenge);
    const assertion = await native(assertionSchema, {
      operation: 'get',
      request: {
        rpId: rpID,
        clientDataHash: client.hash,
        allowCredentialIds: [],
        state: created.saved.state,
      },
    });
    expect(
      (
        await verifyAuthenticationResponse({
          response: {
            id: assertion.credentialId,
            rawId: assertion.credentialId,
            type: 'public-key',
            clientExtensionResults: {},
            response: {
              clientDataJSON: client.json,
              authenticatorData: assertion.authenticatorData,
              signature: assertion.signature,
              userHandle: assertion.userHandle,
            },
          },
          expectedChallenge: options.challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          credential,
          requireUserVerification: true,
        })
      ).verified,
    ).toBe(true);
    const wasm = await usePasskey(origin, options, created.saved);
    expect(
      (
        await verifyAuthenticationResponse({
          response: {
            ...wasm,
            authenticatorAttachment: wasm.authenticatorAttachment ?? undefined,
            response: { ...wasm.response, userHandle: wasm.response.userHandle ?? undefined },
          },
          expectedChallenge: options.challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          credential,
          requireUserVerification: true,
        })
      ).verified,
    ).toBe(true);
    const chrome = await createPasskey(origin, registrationOptions, []);
    const nativeFromChrome = await native(assertionSchema, {
      operation: 'get',
      request: {
        rpId: rpID,
        clientDataHash: client.hash,
        allowCredentialIds: [chrome.saved.credentialId],
        state: chrome.saved.state,
      },
    });
    const registration = await verifyRegistrationResponse({
      response: {
        ...chrome.credential,
        authenticatorAttachment: chrome.credential.authenticatorAttachment ?? undefined,
      },
      expectedChallenge: registrationOptions.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
    });
    if (!registration.registrationInfo) throw new Error('Chrome registration failed');
    expect(
      (
        await verifyAuthenticationResponse({
          response: {
            id: nativeFromChrome.credentialId,
            rawId: nativeFromChrome.credentialId,
            type: 'public-key',
            clientExtensionResults: {},
            response: {
              clientDataJSON: client.json,
              authenticatorData: nativeFromChrome.authenticatorData,
              signature: nativeFromChrome.signature,
              userHandle: nativeFromChrome.userHandle,
            },
          },
          expectedChallenge: options.challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          credential: registration.registrationInfo.credential,
          requireUserVerification: true,
        })
      ).verified,
    ).toBe(true);
  });
  it('rejects phishing, excluded credentials, wrong allowed IDs, unsupported algorithms and malformed hashes', async () => {
    const { created, request } = await createNative();
    await expect(
      native(z.string(), { operation: 'validate-rp', origin: 'https://evil.net', rpId: rpID }),
    ).rejects.toThrow();
    await expect(
      native(createdSchema, { operation: 'create', request: { ...request, rpId: 'com' } }),
    ).rejects.toThrow();
    await expect(
      native(createdSchema, {
        operation: 'create',
        request: {
          ...request,
          existing: [created.saved],
          excludedCredentialIds: [created.credentialId],
        },
      }),
    ).rejects.toThrow('excluded');
    await expect(
      native(createdSchema, { operation: 'create', request: { ...request, algorithms: [-257] } }),
    ).rejects.toThrow('unsupported');
    for (const changes of [
      { rpId: 'evil.net' },
      { allowCredentialIds: [encode(random())] },
      { clientDataHash: encode(random(12)) },
    ])
      await expect(
        native(assertionSchema, {
          operation: 'get',
          request: {
            rpId: rpID,
            state: created.saved.state,
            clientDataHash: request.clientDataHash,
            allowCredentialIds: [],
            ...changes,
          },
        }),
      ).rejects.toThrow();
  });
});

const api = process.env.TEST_API_URL;
const cache = (): Cache => ({ get: async () => null, set: async () => {} });
(api ? describe : describe.skip)('native encrypted publishing', () => {
  it('saves and updates native passwords without losing other fields or files, and refuses stale or foreign updates', async () => {
    const owner = new VaultClient(api!, cache());
    const email = `native-password-${uuid()}@example.com`;
    const secret = generateSecretKey(),
      master = 'a separate native password test master password';
    await owner.register(email, master, secret);
    const vaultId = owner.vaults[0]!.id;
    const registration = owner.exportNativeCredentials(vaultId, true).registration!;
    const login = {
      url: 'https://login.example.com',
      username: 'native-account',
      password: 'native-first-secret',
    };
    const saved = await native(nativePasswordSchema, {
      operation: 'save-password',
      registration,
      login,
    });
    await owner.sync();
    const item = owner.vaults[0]!.items.find((i) => i.id === saved.id)!;
    expect(item.fields.find((f) => f.id === 'password')?.value).toBe(login.password);
    const fileId = uuid(),
      bytes = new TextEncoder().encode('private native-password attachment');
    const { created } = await createNative();
    const rich = {
      ...item,
      title: 'Custom account title',
      favorite: true,
      notes: 'Keep these private recovery notes' + 'n'.repeat(99_900),
      fields: [
        ...item.fields,
        {
          id: 'custom',
          label: 'Custom recovery field',
          type: 'secret' as const,
          value: 'private recovery value' + 'c'.repeat(99_900),
        },
      ],
      totp: parseTotpSetup('JBSWY3DPEHPK3PXP'),
      passkeys: [created.saved],
      attachments: [{ id: fileId, name: 'recovery.txt', mime: 'text/plain', size: bytes.length }],
    };
    await owner.saveItem(vaultId, rich, [{ id: fileId, bytes }]);
    const exported = owner
      .exportNativeCredentials(vaultId, true)
      .passwords.find((p) => p.id === saved.id)!;
    expect(exported.record?.revision).toBe(2);
    // Password-only updates must also acknowledge rich records larger than the
    // earlier passkey publisher's 256 KiB response cap.
    expect(exported.record!.payload.data.length).toBeGreaterThan(256 * 1024);
    const update = { ...login, password: 'native-updated-secret' };
    const updated = await native(nativePasswordSchema, {
      operation: 'save-password',
      registration,
      login: update,
      previous: exported.record,
    });
    expect(updated.record?.revision).toBe(3);
    await expect(
      native(nativePasswordSchema, {
        operation: 'save-password',
        registration,
        login: update,
        previous: { ...updated.record!, id: uuid() },
      }),
    ).rejects.toThrow('decrypt');
    await expect(
      native(nativePasswordSchema, {
        operation: 'save-password',
        registration,
        login: { ...update, password: '' },
      }),
    ).rejects.toThrow('fields');
    const second = new VaultClient(api!, cache());
    await second.login(email, master, secret);
    const current = second.vaults[0]!.items.find((i) => i.id === saved.id)!;
    expect(current).toEqual({
      ...rich,
      fields: rich.fields.map((f) => (f.id === 'password' ? { ...f, value: update.password } : f)),
      updatedAt: current.updatedAt,
    });
    expect(await second.attachment(vaultId, saved.id, fileId)).toEqual(bytes);
    await expect(
      native(nativePasswordSchema, {
        operation: 'save-password',
        registration,
        login: { ...update, password: 'stale-update' },
        previous: exported.record,
      }),
    ).rejects.toThrow('409');
    for (const changes of [
      { url: 'https://evil.example.com' },
      { url: 'https://login.example.com:444' },
      { username: 'other-account' },
      { url: 'http://login.example.com' },
    ]) {
      await expect(
        native(nativePasswordSchema, {
          operation: 'save-password',
          registration,
          login: { ...update, ...changes },
          previous: updated.record,
        }),
      ).rejects.toThrow();
    }
    const foreign = await owner.createVault('Other vault');
    await expect(
      native(nativePasswordSchema, {
        operation: 'save-password',
        registration: owner.exportNativeCredentials(foreign, true).registration,
        login: update,
        previous: updated.record,
      }),
    ).rejects.toThrow('selected vault');
    expect(
      owner.exportNativeCredentials(foreign, true).passwords.find((p) => p.id === saved.id)?.record,
    ).toBeUndefined();
    const db = new Pool({
      connectionString:
        process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
    });
    try {
      const row = (await db.query('SELECT value FROM records WHERE id=$1', [saved.id])).rows[0];
      const wire = JSON.stringify(row);
      for (const text of [
        login.username,
        update.password,
        rich.title,
        rich.notes,
        login.url,
        created.saved.state,
      ])
        expect(wire).not.toContain(text);
    } finally {
      await db.end();
    }
    await owner.archiveItem(vaultId, saved.id);
    let backup = z
      .object({ bundle: bundleSchema })
      .parse(JSON.parse(await owner.exportEncrypted()));
    await expect(
      native(nativePasswordSchema, {
        operation: 'save-password',
        registration,
        login: update,
        previous: backup.bundle.vaults
          .find((v) => v.id === vaultId)!
          .records.find((r) => r.id === saved.id),
      }),
    ).rejects.toThrow('does not match');
    expect(
      owner.exportNativeCredentials().passwords.find((p) => p.id === saved.id),
    ).toBeUndefined();
    expect(
      owner.exportNativeCredentials().passkeys.find((p) => p.itemId === saved.id),
    ).toBeUndefined();
    await owner.trashItem(vaultId, saved.id);
    backup = z.object({ bundle: bundleSchema }).parse(JSON.parse(await owner.exportEncrypted()));
    await expect(
      native(nativePasswordSchema, {
        operation: 'save-password',
        registration,
        login: update,
        previous: backup.bundle.vaults
          .find((v) => v.id === vaultId)!
          .records.find((r) => r.id === saved.id),
      }),
    ).rejects.toThrow('does not match');
    owner.lock();
    second.lock();
  });
  it('publishes ciphertext verified/decrypted by libsodium, syncs to another client, and rejects stale epochs and viewer writes', async () => {
    const owner = new VaultClient(api!, cache()),
      member = new VaultClient(api!, cache());
    const password = 'native test master password with many words',
      secret = generateSecretKey();
    const email = `native-${uuid()}@example.com`;
    await owner.register(email, password, secret);
    await member.register(`native-member-${uuid()}@example.com`, password, generateSecretKey());
    const vaultId = owner.vaults[0]!.id;
    const snapshot = owner.exportNativeCredentials(vaultId, true);
    expect(snapshot.registration).toBeDefined();
    expect(snapshot.registration).not.toHaveProperty('boxPrivate');
    expect(owner.exportNativeCredentials().registration).toBeUndefined();
    const { created, request } = await createNative();
    const saved = await native(z.object({ itemId: z.uuid(), vaultId: z.uuid() }), {
      operation: 'publish',
      registration: snapshot.registration,
      saved: created.saved,
    });
    await owner.sync();
    const item = owner.vaults[0]!.items.find((i) => i.id === saved.itemId)!;
    expect(item.passkeys).toEqual([created.saved]);
    const exported = owner.exportNativeCredentials(vaultId, true);
    expect(exported.passkeys[0]?.credentialId).toBe(created.credentialId);
    expect(exported.passkeys[0]?.userHandle).toBe(created.userHandle);
    const second = new VaultClient(api!, cache());
    await second.login(email, password, secret);
    expect(second.vaults[0]!.items.find((i) => i.id === saved.itemId)).toEqual(item);
    const db = new Pool({
      connectionString:
        process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
    });
    try {
      const row = (await db.query('SELECT value FROM records WHERE id=$1', [saved.itemId])).rows[0];
      const wire = JSON.stringify(row);
      for (const text of [
        created.saved.state,
        created.saved.rpId,
        created.saved.userName,
        snapshot.registration!.vault.key,
        snapshot.registration!.signPrivate,
      ])
        expect(wire).not.toContain(text);
    } finally {
      await db.end();
    }
    await expect(
      native(z.unknown(), {
        operation: 'publish',
        registration: { ...snapshot.registration!, signKey: encode(random()) },
        saved: created.saved,
      }),
    ).rejects.toThrow('identity');
    await expect(
      native(z.unknown(), {
        operation: 'publish',
        registration: { ...snapshot.registration!, allowInsecure: false },
        saved: created.saved,
      }),
    ).rejects.toThrow('secure');
    const recipient = await owner.lookup(member.profile.email);
    await owner.share(vaultId, recipient, fingerprint(member.profile), 'editor');
    await member.sync();
    const memberRegistration = member.exportNativeCredentials(vaultId, true).registration;
    await owner.share(vaultId, recipient, fingerprint(member.profile), 'viewer');
    await member.sync();
    expect(() => member.exportNativeCredentials(vaultId, true)).toThrow('writable');
    await expect(
      native(z.unknown(), {
        operation: 'publish',
        registration: memberRegistration,
        saved: created.saved,
      }),
    ).rejects.toThrow('403');
    // DNS names may exceed the vault's 200-character item-title limit.
    const longRp = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.example.com`;
    const longClient = Buffer.from(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: encode(random()),
        origin: `https://${longRp}`,
        crossOrigin: false,
      }),
    );
    const longKey = await native(createdSchema, {
      operation: 'create',
      request: {
        ...request,
        rpId: longRp,
        clientDataHash: createHash('sha256').update(longClient).digest('base64url'),
      },
    });
    const longSaved = await native(z.object({ itemId: z.uuid(), title: z.string().max(200) }), {
      operation: 'publish',
      registration: owner.exportNativeCredentials(vaultId, true).registration,
      saved: longKey.saved,
    });
    await owner.sync();
    expect(
      owner.vaults[0]!.items.find((entry) => entry.id === longSaved.itemId)?.passkeys?.[0]?.rpId,
    ).toBe(longRp);
    await owner.removeMember(vaultId, member.profile.id);
    await expect(
      native(z.unknown(), {
        operation: 'publish',
        registration: snapshot.registration,
        saved: created.saved,
      }),
    ).rejects.toThrow('409');
    owner.lock();
    member.lock();
    second.lock();
  });
});
