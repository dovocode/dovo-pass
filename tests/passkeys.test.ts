import { beforeAll, describe, expect, it } from 'vitest';
import { readFile } from 'node:fs/promises';
import {
  generateRegistrationOptions,
  generateAuthenticationOptions,
  verifyRegistrationResponse,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import {
  initializePasskeys,
  createPasskey,
  usePasskey,
  validateOperation,
  createOptionsSchema,
  getOptionsSchema,
} from '../packages/passkeys/src/index';
import { ready, encode, random } from '../packages/core/src/index';
beforeAll(async () => {
  await ready;
  await initializePasskeys(
    await readFile(
      new URL('../packages/passkeys/generated/dovo_pass_passkeys_bg.wasm', import.meta.url),
    ),
  );
});
const origin = 'https://login.example.com',
  rpID = 'example.com';
describe('website passkeys using passkey-rs', () => {
  it('registers and signs responses accepted by an independent WebAuthn server', async () => {
    const options = createOptionsSchema.parse(
      await generateRegistrationOptions({
        rpName: 'Example',
        rpID,
        userName: 'alice@example.com',
        userDisplayName: 'Alice',
        supportedAlgorithmIDs: [-7],
        attestationType: 'none',
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      }),
    );
    const { credential, saved } = await createPasskey(origin, options, []);
    const registration = await verifyRegistrationResponse({
      response: {
        ...credential,
        authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
      },
      expectedChallenge: options.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
    });
    expect(registration.verified).toBe(true);
    expect(saved.rpId).toBe(rpID);
    expect(saved.userName).toBe('alice@example.com');
    expect(credential.id).toBe(saved.credentialId);
    if (!registration.registrationInfo) throw new Error('Registration was not verified.');
    const request = getOptionsSchema.parse(
      await generateAuthenticationOptions({
        rpID,
        allowCredentials: [{ id: saved.credentialId }],
        userVerification: 'required',
      }),
    );
    // Serialize and restore the stored state, as happens after encrypted sync to another client.
    const restored = JSON.parse(JSON.stringify(saved));
    const assertion = await usePasskey(origin, request, restored);
    const verified = await verifyAuthenticationResponse({
      response: {
        ...assertion,
        authenticatorAttachment: assertion.authenticatorAttachment ?? undefined,
        response: { ...assertion.response, userHandle: assertion.response.userHandle ?? undefined },
      },
      expectedChallenge: request.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: registration.registrationInfo.credential,
      requireUserVerification: true,
    });
    expect(verified.verified).toBe(true);
    await expect(
      createPasskey(
        origin,
        { ...options, excludeCredentials: [{ id: saved.credentialId, type: 'public-key' }] },
        [saved],
      ),
    ).rejects.toBeDefined();
    await expect(
      usePasskey(
        origin,
        { ...request, allowCredentials: [{ id: encode(random()), type: 'public-key' }] },
        saved,
      ),
    ).rejects.toBeDefined();
    await expect(
      usePasskey('https://evil.example.net', { ...request, rpId: 'example.net' }, saved),
    ).rejects.toThrow('another website');
  });
  it('rejects phishing RP IDs, public suffixes, insecure origins and unsupported security extensions', async () => {
    const options = { challenge: encode(random()), rpId: rpID };
    for (const [site, rpId] of [
      ['https://evil.example.net', rpID],
      ['https://example.com', 'com'],
      ['https://example.co.uk', 'co.uk'],
      ['http://example.com', rpID],
      ['https://example.com.evil.net', rpID],
    ])
      await expect(
        validateOperation(site!, { operation: 'get', options: { ...options, rpId } }),
      ).rejects.toBeDefined();
    await expect(
      validateOperation(origin, {
        operation: 'get',
        options: { ...options, extensions: { prf: { eval: { first: encode(random()) } } } },
      }),
    ).rejects.toBeDefined();
    await expect(
      validateOperation(origin, {
        operation: 'get',
        options: { ...options, extensions: { enforceCredentialProtectionPolicy: true } },
      }),
    ).rejects.toBeDefined();
    expect(
      (
        await validateOperation(origin, {
          operation: 'get',
          options: {
            ...options,
            extensions: { credProps: false, enforceCredentialProtectionPolicy: false },
          },
        })
      ).rpId,
    ).toBe(rpID);
    expect((await validateOperation(origin, { operation: 'get', options })).rpId).toBe(rpID);
  });
});
