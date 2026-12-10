import { beforeAll, describe, expect, it } from 'vitest';
import {
  ready,
  createAccount,
  rewrapAccount,
  unlockAccount,
  generateSecretKey,
  validateAccountProfile,
  encryptSessionMetadata,
  decryptSessionMetadata,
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
