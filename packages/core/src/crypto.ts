import sodium from './sodium';
import { z } from 'zod';
import {
  itemSchema,
  grantContentsSchema,
  type Cipher,
  type PublicIdentity,
  type Profile,
  type Envelope,
  type Item,
  type EncryptedRecord,
  type Grant,
  type GrantContents,
  type Agent,
  type EncryptedAgent,
  type SessionMetadata,
  type DeviceRegistration,
} from './schemas';

export const ready = sodium.ready;
export const KDF = { operations: 3, memory: 64 * 1024 * 1024 } as const;
export const encode = (bytes: Uint8Array): string =>
  sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
export const decode = (value: string): Uint8Array =>
  sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);
export const random = (length = 32): Uint8Array => sodium.randombytes_buf(length);
export const uuid = (): string => {
  const b = random(16);
  b[6] = (b[6]! & 15) | 64;
  b[8] = (b[8]! & 63) | 128;
  const s = [...b].map((n) => n.toString(16).padStart(2, '0')).join('');
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`;
};
export const wipe = (bytes: Uint8Array): void => sodium.memzero(bytes);
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b, 'en'))
      .map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`)
      .join(',')}}`;
  }
  const result = JSON.stringify(value);
  if (result === undefined) throw new Error('Unsupported signed value');
  return result;
}
export function encrypt(bytes: Uint8Array, key: Uint8Array, context: string): Cipher {
  const nonce = random(24);
  return {
    v: 1,
    nonce: encode(nonce),
    data: encode(
      sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes, context, null, nonce, key),
    ),
  };
}
export function decrypt(cipher: Cipher, key: Uint8Array, context: string): Uint8Array {
  if (cipher.v !== 1) throw new Error('Unsupported encryption version');
  return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
    null,
    decode(cipher.data),
    context,
    decode(cipher.nonce),
    key,
  );
}
export function encryptJson(value: unknown, key: Uint8Array, context: string): Cipher {
  return encrypt(sodium.from_string(canonical(value)), key, context);
}
export function decryptJson<T>(
  cipher: Cipher,
  key: Uint8Array,
  context: string,
  schema: z.ZodType<T>,
): T {
  const bytes = decrypt(cipher, key, context);
  try {
    return schema.parse(JSON.parse(sodium.to_string(bytes)));
  } finally {
    wipe(bytes);
  }
}
export const generateSecretKey = (): string => `DP1-${encode(random())}`;
export const generateRecoveryKey = (): string => `DR1-${encode(random())}`;
export function deriveRecoveryKey(recoveryKey: string, salt: string): Uint8Array {
  if (!/^DR1-[A-Za-z0-9_-]{43}$/.test(recoveryKey.trim()))
    throw new Error('Enter the complete DR1 Recovery Key from your Emergency Kit.');
  const secret = decode(recoveryKey.trim().slice(4));
  try {
    return sodium.crypto_pwhash(
      32,
      secret,
      decode(salt),
      KDF.operations,
      KDF.memory,
      sodium.crypto_pwhash_ALG_ARGON2ID13,
    );
  } finally {
    wipe(secret);
  }
}
function wrapIdentityForRecovery(
  accountId: string,
  identity: { boxPrivate: Uint8Array; signPrivate: Uint8Array },
  recoveryKey: string,
): { salt: string; identity: Cipher } {
  const salt = encode(random(16)),
    key = deriveRecoveryKey(recoveryKey, salt);
  try {
    return {
      salt,
      identity: encryptJson(
        { boxPrivate: encode(identity.boxPrivate), signPrivate: encode(identity.signPrivate) },
        key,
        `account:${accountId}:recovery:v1`,
      ),
    };
  } finally {
    wipe(key);
  }
}
export function deriveAccountKey(password: string, secretKey: string, salt: string): Uint8Array {
  if (!/^DP1-[A-Za-z0-9_-]{43}$/.test(secretKey.trim()))
    throw new Error('Enter the complete DP1 Secret Key from your Emergency Kit.');
  const secret = decode(secretKey.trim().slice(4));
  const passwordKey = sodium.crypto_pwhash(
    32,
    password,
    decode(salt),
    KDF.operations,
    KDF.memory,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  );
  const input = new Uint8Array([
    ...sodium.from_string('Dovo Pass account key v1\0'),
    ...passwordKey,
  ]);
  try {
    return sodium.crypto_generichash(32, input, secret);
  } finally {
    wipe(passwordKey);
    wipe(secret);
    wipe(input);
  }
}
const identitySchema = z.object({ boxPrivate: z.string(), signPrivate: z.string() }).strict();
export interface Identity {
  public: PublicIdentity;
  boxPrivate: Uint8Array;
  signPrivate: Uint8Array;
}
const sealedSchema = z
  .object({ v: z.literal(1), ephemeral: z.string(), nonce: z.string(), data: z.string() })
  .strict();
function seal(bytes: Uint8Array, recipient: Uint8Array): string {
  const pair = sodium.crypto_box_keypair(),
    nonce = random(24);
  try {
    return encode(
      sodium.from_string(
        canonical({
          v: 1,
          ephemeral: encode(pair.publicKey),
          nonce: encode(nonce),
          data: encode(sodium.crypto_box_easy(bytes, nonce, recipient, pair.privateKey)),
        }),
      ),
    );
  } finally {
    wipe(pair.privateKey);
  }
}
function unseal(value: string, privateKey: Uint8Array): Uint8Array {
  const box = sealedSchema.parse(JSON.parse(sodium.to_string(decode(value))));
  return sodium.crypto_box_open_easy(
    decode(box.data),
    decode(box.nonce),
    decode(box.ephemeral),
    privateKey,
  );
}
function validBoxPair(publicKey: Uint8Array, privateKey: Uint8Array): boolean {
  const probe = random(16);
  let opened: Uint8Array | undefined;
  try {
    opened = unseal(seal(probe, publicKey), privateKey);
    return probe.every((v, i) => opened![i] === v);
  } catch {
    return false;
  } finally {
    wipe(probe);
    if (opened) wipe(opened);
  }
}
export function createAccount(
  email: string,
  password: string,
  secretKey: string,
  recoveryKey: string = generateRecoveryKey(),
): { profile: Profile; identity: Identity; recoveryKey: string } {
  const accountId = uuid(),
    salt = encode(random(16));
  const box = sodium.crypto_box_keypair(),
    sign = sodium.crypto_sign_keypair();
  const pub: PublicIdentity = {
    id: accountId,
    email: email.trim().toLowerCase(),
    boxKey: encode(box.publicKey),
    signKey: encode(sign.publicKey),
  };
  const key = deriveAccountKey(password, secretKey, salt);
  try {
    const encrypted = encryptJson(
      { boxPrivate: encode(box.privateKey), signPrivate: encode(sign.privateKey) },
      key,
      `account:${accountId}:v1`,
    );
    const identity: Identity = {
      public: pub,
      boxPrivate: box.privateKey,
      signPrivate: sign.privateKey,
    };
    const profile = {
      ...pub,
      salt,
      identity: encrypted,
      recovery: wrapIdentityForRecovery(accountId, identity, recoveryKey),
      credentialRevision: 1,
    };
    return {
      profile: { ...profile, credentialSignature: signValue('account-profile', profile, identity) },
      identity,
      recoveryKey: recoveryKey.trim(),
    };
  } finally {
    wipe(key);
  }
}
/** Authenticates new profiles and rejects rollback/substitution of locally observed credentials. */
export function validateAccountProfile(profile: Profile, previous?: Profile): void {
  const { credentialSignature, ...value } = profile;
  if (profile.credentialRevision !== undefined || credentialSignature !== undefined) {
    if (
      !profile.credentialRevision ||
      !credentialSignature ||
      !verifyValue('account-profile', value, credentialSignature, profile.signKey)
    )
      throw new Error('Account credential signature is invalid.');
  }
  if (previous) {
    if (
      profile.id !== previous.id ||
      profile.email !== previous.email ||
      profile.boxKey !== previous.boxKey ||
      profile.signKey !== previous.signKey
    )
      throw new Error(
        'The server returned a changed account identity. Do not continue without verifying it.',
      );
    const revision = profile.credentialRevision ?? 1,
      known = previous.credentialRevision ?? 1;
    if (revision < known)
      throw new Error('The server returned an older account credential revision.');
    if (revision === known && canonical(profile) !== canonical(previous))
      throw new Error('The server substituted an existing account credential revision.');
  }
}

export function rewrapAccount(
  profile: Profile,
  identity: Identity,
  password: string,
  secretKey: string,
  recoveryKey?: string,
): Profile {
  validateAccountProfile(profile);
  if (password.length < 12 || password.length > 1024)
    throw new Error('Use a master password of 12–1024 characters.');
  const { id, email, boxKey, signKey } = profile;
  if (canonical({ id, email, boxKey, signKey }) !== canonical(identity.public))
    throw new Error('Account identity does not match.');
  const salt = encode(random(16)),
    key = deriveAccountKey(password, secretKey, salt);
  try {
    const next = {
      id,
      email,
      boxKey,
      signKey,
      salt,
      identity: encryptJson(
        { boxPrivate: encode(identity.boxPrivate), signPrivate: encode(identity.signPrivate) },
        key,
        `account:${id}:v1`,
      ),
      ...(recoveryKey
        ? { recovery: wrapIdentityForRecovery(id, identity, recoveryKey) }
        : profile.recovery
          ? { recovery: profile.recovery }
          : {}),
      credentialRevision: (profile.credentialRevision ?? 1) + 1,
    };
    return { ...next, credentialSignature: signValue('account-profile', next, identity) };
  } finally {
    wipe(key);
  }
}
function openIdentity(
  profile: Profile,
  plain: { boxPrivate: string; signPrivate: string },
): Identity {
  const boxPrivate = decode(plain.boxPrivate),
    signPrivate = decode(plain.signPrivate);
  const signPair = sodium.crypto_sign_seed_keypair(signPrivate.slice(0, 32));
  const validSign = encode(signPair.publicKey) === profile.signKey;
  wipe(signPair.privateKey);
  if (!validBoxPair(decode(profile.boxKey), boxPrivate) || !validSign) {
    wipe(boxPrivate);
    wipe(signPrivate);
    throw new Error('Account identity does not match its public keys.');
  }
  return {
    public: {
      id: profile.id,
      email: profile.email,
      boxKey: profile.boxKey,
      signKey: profile.signKey,
    },
    boxPrivate,
    signPrivate,
  };
}
export function unlockAccount(profile: Profile, password: string, secretKey: string): Identity {
  validateAccountProfile(profile);
  const key = deriveAccountKey(password, secretKey, profile.salt);
  try {
    return openIdentity(
      profile,
      decryptJson(profile.identity, key, `account:${profile.id}:v1`, identitySchema),
    );
  } finally {
    wipe(key);
  }
}
export function unlockAccountWithRecoveryKey(profile: Profile, recoveryKey: string): Identity {
  validateAccountProfile(profile);
  if (!profile.recovery)
    throw new Error(
      'This account has no Recovery Key. Sign in with your master password and Secret Key.',
    );
  const key = deriveRecoveryKey(recoveryKey, profile.recovery.salt);
  try {
    return openIdentity(
      profile,
      decryptJson(
        profile.recovery.identity,
        key,
        `account:${profile.id}:recovery:v1`,
        identitySchema,
      ),
    );
  } finally {
    wipe(key);
  }
}
export function restoreIdentity(
  profile: Profile,
  boxPrivate: string,
  signPrivate: string,
): Identity {
  validateAccountProfile(profile);
  const box = decode(boxPrivate),
    sign = decode(signPrivate),
    pair = sodium.crypto_sign_seed_keypair(sign.slice(0, 32));
  try {
    if (!validBoxPair(decode(profile.boxKey), box) || encode(pair.publicKey) !== profile.signKey)
      throw new Error('Stored device identity does not match this account.');
    return {
      public: {
        id: profile.id,
        email: profile.email,
        boxKey: profile.boxKey,
        signKey: profile.signKey,
      },
      boxPrivate: box,
      signPrivate: sign,
    };
  } catch (error) {
    wipe(box);
    wipe(sign);
    throw error;
  } finally {
    wipe(pair.privateKey);
  }
}
export function fingerprint(identity: PublicIdentity): string {
  return encode(
    sodium.crypto_generichash(20, `${identity.id}:${identity.boxKey}:${identity.signKey}`),
  )
    .match(/.{1,5}/g)!
    .join(' ');
}
export const signValue = (purpose: string, value: unknown, identity: Identity): string =>
  encode(sodium.crypto_sign_detached(`${purpose}\0${canonical(value)}`, identity.signPrivate));
export function verifyValue(
  purpose: string,
  value: unknown,
  signature: string,
  signKey: string,
): boolean {
  try {
    return sodium.crypto_sign_verify_detached(
      decode(signature),
      `${purpose}\0${canonical(value)}`,
      decode(signKey),
    );
  } catch {
    return false;
  }
}
export function wrapVaultKey(
  vaultId: string,
  epoch: number,
  key: Uint8Array,
  recipient: PublicIdentity,
  sender: Identity,
): Envelope {
  const value = {
    vaultId,
    epoch,
    senderId: sender.public.id,
    recipientId: recipient.id,
    sealed: seal(key, decode(recipient.boxKey)),
  };
  return { ...value, signature: signValue('vault-key', value, sender) };
}
export function unwrapVaultKey(
  envelope: Envelope,
  sender: PublicIdentity,
  identity: Identity,
): Uint8Array {
  const { signature, ...value } = envelope;
  if (
    envelope.recipientId !== identity.public.id ||
    envelope.senderId !== sender.id ||
    !verifyValue('vault-key', value, signature, sender.signKey)
  )
    throw new Error('Vault key signature is invalid.');
  return unseal(envelope.sealed, identity.boxPrivate);
}
export const vaultContext = (vaultId: string, epoch: number): string => `vault:${vaultId}:${epoch}`;
export const recordContext = (
  r: Pick<EncryptedRecord, 'vaultId' | 'id' | 'epoch' | 'revision'>,
): string => `item:${r.vaultId}:${r.id}:${r.epoch}:${r.revision}`;
export const attachmentContext = (
  vaultId: string,
  itemId: string,
  attachmentId: string,
  epoch: number,
): string => `attachment:${vaultId}:${itemId}:${attachmentId}:${epoch}`;
export function encryptItem(
  item: Item,
  vaultId: string,
  epoch: number,
  revision: number,
  key: Uint8Array,
  identity: Identity,
  revokeGrants = false,
): EncryptedRecord {
  itemSchema.parse(item);
  const base = { id: item.id, vaultId, epoch, revision, authorId: identity.public.id };
  const value = {
    ...base,
    payload: encryptJson(item, key, recordContext(base)),
    ...(revokeGrants ? { revokeGrants: true as const } : {}),
  };
  return { ...value, signature: signValue('record', value, identity) };
}
export function decryptItem(
  record: EncryptedRecord,
  key: Uint8Array,
  author: PublicIdentity,
): Item {
  const { signature, ...value } = record;
  if (record.authorId !== author.id || !verifyValue('record', value, signature, author.signKey))
    throw new Error('Item signature is invalid.');
  const item = decryptJson(record.payload, key, recordContext(record), itemSchema);
  if (item.id !== record.id) throw new Error('Item identity does not match.');
  return item;
}
export function sealShareLink(id: string, item: Item): { key: string; ciphertext: Cipher } {
  itemSchema.parse(item);
  const key = random(32);
  try {
    return { key: encode(key), ciphertext: encryptJson(item, key, `share-link:${id}:v1`) };
  } finally {
    wipe(key);
  }
}
export function openShareLink(id: string, key: string, ciphertext: Cipher): Item {
  const bytes = decode(key.trim());
  try {
    if (bytes.length !== 32) throw new Error('This secure link is incomplete or damaged.');
    return decryptJson(ciphertext, bytes, `share-link:${id}:v1`, itemSchema);
  } finally {
    wipe(bytes);
  }
}
export function generateAgentKeys(): { publicKey: string; privateKey: string } {
  const keys = sodium.crypto_box_keypair();
  try {
    return { publicKey: encode(keys.publicKey), privateKey: encode(keys.privateKey) };
  } finally {
    wipe(keys.privateKey);
  }
}
export function encryptAgent(agent: Agent, identity: Identity): EncryptedAgent {
  const value = {
    id: agent.id,
    ownerId: identity.public.id,
    boxKey: agent.boxKey,
    sealed: seal(
      sodium.from_string(canonical({ name: agent.name })),
      decode(identity.public.boxKey),
    ),
  };
  return { ...value, signature: signValue('agent-metadata', value, identity) };
}
export function decryptAgent(agent: EncryptedAgent, identity: Identity): Agent {
  const { signature, ...value } = agent;
  if (
    agent.ownerId !== identity.public.id ||
    !verifyValue('agent-metadata', value, signature, identity.public.signKey)
  )
    throw new Error('Agent identity signature is invalid.');
  const bytes = unseal(agent.sealed, identity.boxPrivate);
  try {
    const { name } = z
      .object({ name: z.string().min(1).max(100) })
      .strict()
      .parse(JSON.parse(sodium.to_string(bytes)));
    return { id: agent.id, boxKey: agent.boxKey, name };
  } finally {
    wipe(bytes);
  }
}
export function encryptSessionMetadata(
  id: string,
  name: string,
  identity: Identity,
): SessionMetadata {
  z.uuid().parse(id);
  const label = name.trim();
  if (!label || label.length > 100) throw new Error('Use a session name of 1–100 characters.');
  const value = {
    id,
    accountId: identity.public.id,
    sealed: seal(sodium.from_string(canonical({ name: label })), decode(identity.public.boxKey)),
  };
  return { ...value, signature: signValue('session-metadata', value, identity) };
}
export function decryptSessionMetadata(metadata: SessionMetadata, identity: Identity): string {
  const { signature, ...value } = metadata;
  if (
    metadata.accountId !== identity.public.id ||
    !verifyValue('session-metadata', value, signature, identity.public.signKey)
  )
    throw new Error('Session label signature is invalid.');
  const bytes = unseal(metadata.sealed, identity.boxPrivate);
  try {
    return z
      .object({ name: z.string().trim().min(1).max(100) })
      .strict()
      .parse(JSON.parse(sodium.to_string(bytes))).name;
  } finally {
    wipe(bytes);
  }
}
export interface DeviceKey {
  id: string;
  publicKey: string;
  signPrivate: Uint8Array;
}
export function generateDeviceKey(id: string = uuid()): DeviceKey {
  const pair = sodium.crypto_sign_keypair();
  return { id, publicKey: encode(pair.publicKey), signPrivate: pair.privateKey };
}
export function validateDeviceKey(publicKey: string, signPrivate: Uint8Array): boolean {
  try {
    const pair = sodium.crypto_sign_seed_keypair(signPrivate.slice(0, 32));
    const valid = encode(pair.publicKey) === publicKey;
    wipe(pair.privateKey);
    return valid;
  } catch {
    return false;
  }
}
export const signDetachedValue = (
  purpose: string,
  value: unknown,
  signPrivate: Uint8Array,
): string => encode(sodium.crypto_sign_detached(`${purpose}\0${canonical(value)}`, signPrivate));
export function encryptDeviceMetadata(
  id: string,
  publicKey: string,
  label: string,
  identity: Identity,
): { id: string; accountId: string; publicKey: string; sealed: string; signature: string } {
  z.uuid().parse(id);
  const text = label.trim();
  if (!text || text.length > 100) throw new Error('Use a device name of 1–100 characters.');
  const value = {
    id,
    accountId: identity.public.id,
    publicKey,
    sealed: seal(sodium.from_string(canonical({ name: text })), decode(identity.public.boxKey)),
  };
  return { ...value, signature: signValue('device-metadata', value, identity) };
}
export function decryptDeviceMetadata(
  registration: DeviceRegistration,
  identity: Identity,
): string {
  const value = {
    id: registration.id,
    accountId: registration.accountId,
    publicKey: registration.publicKey,
    sealed: registration.sealed,
  };
  if (
    registration.accountId !== identity.public.id ||
    !verifyValue('device-metadata', value, registration.signature, identity.public.signKey)
  )
    throw new Error('Device registration signature is invalid.');
  const bytes = unseal(registration.sealed, identity.boxPrivate);
  try {
    return z
      .object({ name: z.string().trim().min(1).max(100) })
      .strict()
      .parse(JSON.parse(sodium.to_string(bytes))).name;
  } finally {
    wipe(bytes);
  }
}
export function sealGrant(
  base: Omit<Grant, 'sealed' | 'signature'>,
  contents: GrantContents,
  agentPublicKey: string,
  identity: Identity,
): Grant {
  const sealed = seal(
    sodium.from_string(canonical(grantContentsSchema.parse(contents))),
    decode(agentPublicKey),
  );
  const value = { ...base, sealed };
  return { ...value, signature: signValue('agent-grant', value, identity) };
}
export function openGrant(
  grant: Grant,
  publicKey: string,
  privateKey: string,
  issuer: PublicIdentity,
): GrantContents {
  const { signature, ...value } = grant;
  if (grant.issuerId !== issuer.id || !verifyValue('agent-grant', value, signature, issuer.signKey))
    throw new Error('Agent grant signature is invalid.');
  if (Date.parse(grant.expiresAt) <= Date.now()) throw new Error('This agent grant has expired.');
  const privateBytes = decode(privateKey);
  if (!validBoxPair(decode(publicKey), privateBytes)) {
    wipe(privateBytes);
    throw new Error('Agent encryption identity does not match.');
  }
  let bytes: Uint8Array;
  try {
    bytes = unseal(grant.sealed, privateBytes);
  } finally {
    wipe(privateBytes);
  }
  try {
    return grantContentsSchema.parse(JSON.parse(sodium.to_string(bytes)));
  } finally {
    wipe(bytes);
  }
}
export function generatePassword(length = 24): string {
  if (!Number.isInteger(length) || length < 16 || length > 128)
    throw new Error('Password length must be between 16 and 128.');
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-=?';
  return Array.from({ length }, () => alphabet[sodium.randombytes_uniform(alphabet.length)]).join(
    '',
  );
}
