import { beforeAll, describe, expect, it } from 'vitest';
import {
  ready,
  createAccount,
  rewrapAccount,
  unlockAccount,
  unlockAccountWithRecoveryKey,
  generateSecretKey,
  generateRecoveryKey,
  validateAccountProfile,
  encryptSessionMetadata,
  decryptSessionMetadata,
  generateDeviceKey,
  validateDeviceKey,
  encryptDeviceMetadata,
  decryptDeviceMetadata,
  signDetachedValue,
  verifyValue,
  uuid,
  wipe,
} from '../packages/core/src/index';
beforeAll(() => ready);
const password = 'current account crypto test password';
describe('account credentials and session metadata', () => {
  it('rewraps the same identity under a new password and Secret Key with authenticated revisions', () => {
    const secret = generateSecretKey(),
      nextSecret = generateSecretKey();
    const account = createAccount('crypto@example.test', password, secret);
    const profile = rewrapAccount(
      account.profile,
      account.identity,
      'new account crypto test password',
      nextSecret,
    );
    expect(profile.credentialRevision).toBe(2);
    expect(profile.salt).not.toBe(account.profile.salt);
    validateAccountProfile(profile, account.profile);
    const opened = unlockAccount(profile, 'new account crypto test password', nextSecret);
    expect(opened.public).toEqual(account.identity.public);
    expect(opened.boxPrivate).toEqual(account.identity.boxPrivate);
    expect(opened.signPrivate).toEqual(account.identity.signPrivate);
    expect(() => unlockAccount(profile, password, secret)).toThrow();
    expect(() => unlockAccount(profile, 'new account crypto test password', secret)).toThrow();
    expect(() => validateAccountProfile(account.profile, profile)).toThrow('older');
    expect(() => validateAccountProfile({ ...profile, salt: account.profile.salt })).toThrow(
      'signature',
    );
    expect(() => validateAccountProfile({ ...profile, credentialSignature: undefined })).toThrow(
      'signature',
    );
    for (const value of [password, nextSecret, 'new account crypto test password'])
      expect(JSON.stringify(profile)).not.toContain(value);
    wipe(opened.boxPrivate);
    wipe(opened.signPrivate);
    wipe(account.identity.boxPrivate);
    wipe(account.identity.signPrivate);
  });
  it('keeps unsigned legacy accounts readable while refusing substitutions and bad changes', () => {
    const secret = generateSecretKey(),
      account = createAccount('legacy@example.test', password, secret);
    const {
      credentialRevision: _revision,
      credentialSignature: _signature,
      ...legacy
    } = account.profile;
    const opened = unlockAccount(legacy, password, secret);
    const next = rewrapAccount(legacy, opened, 'new legacy account password', secret);
    validateAccountProfile(next, legacy);
    expect(() => validateAccountProfile({ ...legacy, identity: next.identity }, legacy)).toThrow(
      'substituted',
    );
    expect(() => rewrapAccount(legacy, opened, 'short', secret)).toThrow('12–1024');
    expect(() => rewrapAccount(legacy, opened, 'x'.repeat(1025), secret)).toThrow('12–1024');
    expect(() => rewrapAccount(legacy, opened, password, 'bad-secret-key')).toThrow('DP1');
    wipe(opened.boxPrivate);
    wipe(opened.signPrivate);
    wipe(account.identity.boxPrivate);
    wipe(account.identity.signPrivate);
  });
  it('recovers the same identity with the Recovery Key and rejects wrong or tampered keys', () => {
    const secret = generateSecretKey(),
      account = createAccount('recovery@example.test', password, secret, generateRecoveryKey());
    expect(account.profile.recovery).toBeDefined();
    expect(JSON.stringify(account.profile)).not.toContain(account.recoveryKey);
    const recovered = unlockAccountWithRecoveryKey(account.profile, account.recoveryKey);
    expect(recovered.public).toEqual(account.identity.public);
    expect(recovered.boxPrivate).toEqual(account.identity.boxPrivate);
    expect(recovered.signPrivate).toEqual(account.identity.signPrivate);
    // Recovery is a password/Secret Key reset, not an identity change.
    const nextSecret = generateSecretKey(),
      next = rewrapAccount(
        account.profile,
        recovered,
        'recovered account test password',
        nextSecret,
      );
    expect(next.recovery).toEqual(account.profile.recovery);
    const reopened = unlockAccountWithRecoveryKey(next, account.recoveryKey);
    expect(reopened.public).toEqual(account.identity.public);
    expect(unlockAccount(next, 'recovered account test password', nextSecret).public).toEqual(
      account.identity.public,
    );
    expect(() => unlockAccountWithRecoveryKey(next, generateRecoveryKey())).toThrow();
    expect(() => unlockAccountWithRecoveryKey(next, secret)).toThrow('DR1');
    const {
      credentialRevision: _rev,
      credentialSignature: _sig,
      recovery: _rec,
      ...legacyNoRecovery
    } = next;
    expect(() => unlockAccountWithRecoveryKey(legacyNoRecovery, account.recoveryKey)).toThrow(
      'no Recovery Key',
    );
    expect(() =>
      unlockAccountWithRecoveryKey(
        {
          ...next,
          recovery: {
            ...next.recovery!,
            identity: {
              ...next.recovery!.identity,
              data: `A${next.recovery!.identity.data.slice(1)}`,
            },
          },
        },
        account.recoveryKey,
      ),
    ).toThrow('signature');
    // Rotating the Recovery Key during a credential change replaces the old one.
    const rotatedKey = generateRecoveryKey(),
      rotated = rewrapAccount(
        next,
        reopened,
        'rotated recovery account password',
        nextSecret,
        rotatedKey,
      );
    expect(() => unlockAccountWithRecoveryKey(rotated, account.recoveryKey)).toThrow();
    expect(unlockAccountWithRecoveryKey(rotated, rotatedKey).public).toEqual(
      account.identity.public,
    );
    for (const value of [recovered, reopened]) {
      wipe(value.boxPrivate);
      wipe(value.signPrivate);
    }
    wipe(account.identity.boxPrivate);
    wipe(account.identity.signPrivate);
  });
  it('registers device keys with encrypted labels and verifiable signatures', () => {
    const account = createAccount('devices@example.test', password, generateSecretKey());
    const device = generateDeviceKey();
    expect(validateDeviceKey(device.publicKey, device.signPrivate)).toBe(true);
    expect(validateDeviceKey(generateDeviceKey().publicKey, device.signPrivate)).toBe(false);
    const registration = encryptDeviceMetadata(
      device.id,
      device.publicKey,
      'PRIVATE-DEVICE-LABEL',
      account.identity,
    );
    expect(JSON.stringify(registration)).not.toContain('PRIVATE-DEVICE-LABEL');
    expect(decryptDeviceMetadata(registration, account.identity)).toBe('PRIVATE-DEVICE-LABEL');
    expect(() =>
      decryptDeviceMetadata(
        { ...registration, publicKey: generateDeviceKey().publicKey },
        account.identity,
      ),
    ).toThrow('signature');
    const challenge = { id: uuid(), accountId: account.identity.public.id };
    const signature = signDetachedValue('device-authentication', challenge, device.signPrivate);
    expect(verifyValue('device-authentication', challenge, signature, device.publicKey)).toBe(true);
    expect(
      verifyValue('device-authentication', challenge, signature, generateDeviceKey().publicKey),
    ).toBe(false);
    wipe(device.signPrivate);
    wipe(account.identity.boxPrivate);
    wipe(account.identity.signPrivate);
  });
  it('encrypts session names to the account and binds their signed identity', () => {
    const account = createAccount('sessions@example.test', password, generateSecretKey());
    const metadata = encryptSessionMetadata(uuid(), 'PRIVATE-DEVICE-NAME', account.identity);
    expect(JSON.stringify(metadata)).not.toContain('PRIVATE-DEVICE-NAME');
    expect(decryptSessionMetadata(metadata, account.identity)).toBe('PRIVATE-DEVICE-NAME');
    expect(() => decryptSessionMetadata({ ...metadata, id: uuid() }, account.identity)).toThrow(
      'signature',
    );
    expect(() =>
      decryptSessionMetadata({ ...metadata, accountId: uuid() }, account.identity),
    ).toThrow('signature');
    expect(() => encryptSessionMetadata(uuid(), '', account.identity)).toThrow('1–100');
    expect(() => encryptSessionMetadata(uuid(), 'x'.repeat(101), account.identity)).toThrow(
      '1–100',
    );
    wipe(account.identity.boxPrivate);
    wipe(account.identity.signPrivate);
  });
});
