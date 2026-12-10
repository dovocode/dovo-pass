import { beforeAll, describe, expect, it } from 'vitest';
import {
  ready,
  createAccount,
  generateSecretKey,
  unlockAccount,
  random,
  uuid,
  encrypt,
  decrypt,
  wrapVaultKey,
  unwrapVaultKey,
  encryptItem,
  decryptItem,
  sealGrant,
  openGrant,
  sealShareLink,
  openShareLink,
  encode,
  generateAgentKeys,
  type Item,
} from '../packages/core/src/index';
beforeAll(() => ready);
const password = 'a long correct master password';
describe('vault confidentiality and integrity', () => {
  it('requires the password and account-specific Secret Key', () => {
    const secret = generateSecretKey(),
      account = createAccount('owner@example.com', password, secret);
    expect(unlockAccount(account.profile, password, secret).public).toEqual(
      account.identity.public,
    );
    expect(() => unlockAccount(account.profile, password, generateSecretKey())).toThrow();
    expect(() => unlockAccount(account.profile, 'wrong password', secret)).toThrow();
    expect(JSON.stringify(account.profile)).not.toContain(secret);
    expect(JSON.stringify(account.profile)).not.toContain(password);
  });
  it('binds encrypted files to their parent and rejects modified ciphertext', () => {
    const key = random(),
      bytes = new TextEncoder().encode('a private passport scan'),
      cipher = encrypt(bytes, key, 'attachment:vault:item:file:1');
    expect(decrypt(cipher, key, 'attachment:vault:item:file:1')).toEqual(bytes);
    expect(() => decrypt(cipher, key, 'attachment:other:item:file:1')).toThrow();
    expect(() =>
      decrypt(
        { ...cipher, data: (cipher.data[0] === 'A' ? 'B' : 'A') + cipher.data.slice(1) },
        key,
        'attachment:vault:item:file:1',
      ),
    ).toThrow();
  });
  it('shares keys only with the intended member and authenticates the sender', () => {
    const owner = createAccount('owner@example.com', password, generateSecretKey()).identity,
      member = createAccount('member@example.com', password, generateSecretKey()).identity,
      other = createAccount('other@example.com', password, generateSecretKey()).identity;
    const key = random(),
      envelope = wrapVaultKey(uuid(), 1, key, member.public, owner);
    expect(unwrapVaultKey(envelope, owner.public, member)).toEqual(key);
    expect(() => unwrapVaultKey(envelope, owner.public, other)).toThrow();
    expect(() => unwrapVaultKey({ ...envelope, epoch: 2 }, owner.public, member)).toThrow();
  });
  it('rejects record substitution, revision changes and forged writes', () => {
    const owner = createAccount('owner@example.com', password, generateSecretKey()).identity,
      key = random();
    const item: Item = {
      id: uuid(),
      kind: 'note',
      title: 'Private note',
      notes: 'a very private note',
      fields: [],
      attachments: [],
      favorite: false,
      updatedAt: new Date().toISOString(),
    };
    const record = encryptItem(item, uuid(), 1, 1, key, owner);
    expect(decryptItem(record, key, owner.public)).toEqual(item);
    expect(JSON.stringify(record)).not.toContain(item.notes);
    expect(() => decryptItem({ ...record, revision: 2 }, key, owner.public)).toThrow();
    expect(() => decryptItem({ ...record, vaultId: uuid() }, key, owner.public)).toThrow();
    const revoking = encryptItem(item, record.vaultId, 1, 2, key, owner, true);
    expect(revoking.revokeGrants).toBe(true);
    const { revokeGrants: _command, ...stripped } = revoking;
    expect(() => decryptItem(stripped, key, owner.public)).toThrow('signature');
  });
  it('gives agents only the explicitly sealed item and enforces signed expiry', () => {
    const owner = createAccount('owner@example.com', password, generateSecretKey()).identity,
      agent = generateAgentKeys();
    const item: Item = {
      id: uuid(),
      kind: 'login',
      title: 'Staging',
      fields: [{ id: 'password', label: 'Token', type: 'secret', value: 'private-api-token' }],
      notes: '',
      attachments: [],
      favorite: false,
      updatedAt: new Date().toISOString(),
    };
    const grant = sealGrant(
      {
        id: uuid(),
        agentId: uuid(),
        vaultId: uuid(),
        itemId: item.id,
        issuerId: owner.public.id,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
      { item, operations: ['http'], allowedOrigins: ['https://api.example.com'] },
      agent.publicKey,
      owner,
    );
    expect(JSON.stringify(grant)).not.toContain('private-api-token');
    expect(openGrant(grant, agent.publicKey, agent.privateKey, owner.public).item).toEqual(item);
    expect(() =>
      openGrant(
        { ...grant, expiresAt: new Date(Date.now() - 1000).toISOString() },
        agent.publicKey,
        agent.privateKey,
        owner.public,
      ),
    ).toThrow();
    const other = generateAgentKeys();
    expect(() => openGrant(grant, other.publicKey, other.privateKey, owner.public)).toThrow();
  });
  it('seals a share-link snapshot to its fragment key only', () => {
    const item: Item = {
      id: uuid(),
      kind: 'login',
      title: 'SHARED-ITEM',
      fields: [{ id: 'password', type: 'secret', label: 'Password', value: 'SHARED-PASSWORD' }],
      notes: 'shared note',
      attachments: [],
      favorite: false,
      updatedAt: new Date().toISOString(),
    };
    const id = uuid(),
      sealed = sealShareLink(id, item);
    expect(JSON.stringify(sealed.ciphertext)).not.toContain('SHARED-PASSWORD');
    expect(openShareLink(id, sealed.key, sealed.ciphertext)).toEqual(item);
    expect(() => openShareLink(id, encode(random()), sealed.ciphertext)).toThrow();
    expect(() => openShareLink(uuid(), sealed.key, sealed.ciphertext)).toThrow();
    expect(() =>
      openShareLink(id, sealed.key, {
        ...sealed.ciphertext,
        data: `${sealed.ciphertext.data[0] === 'A' ? 'B' : 'A'}${sealed.ciphertext.data.slice(1)}`,
      }),
    ).toThrow();
    expect(() => openShareLink(id, 'not-a-key', sealed.ciphertext)).toThrow();
  });
});
