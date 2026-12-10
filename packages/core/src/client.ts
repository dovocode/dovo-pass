import {
  type ImportPlan,
  MAX_IMPORT_ITEMS,
  MAX_IMPORT_BYTES,
  validateImportSize,
} from './transfer';
import { decryptVault, type ViewVault } from './vault';
import { isActiveItem } from './collections';
import { z } from 'zod';
import {
  nativeCredentialsSchema,
  passkeyIndexSchema,
  type NativeCredentials,
} from './native-credentials';
import {
  profileSchema,
  publicIdentitySchema,
  challengeSchema,
  authResponseSchema,
  vaultSnapshotSchema,
  bundleSchema,
  recordSchema,
  blobSchema,
  agentSchema,
  encryptedAgentSchema,
  grantSchema,
  itemSchema,
  itemSaveSchema,
  itemHistorySchema,
  credentialChangeSchema,
  sessionsSchema,
  mfaStatusSchema,
  totpStartSchema,
  recoveryCodesSchema,
  authChallengeResponseSchema,
  shareLinkListSchema,
  shareLinkFetchSchema,
  deviceListSchema,
  deviceStatusSchema,
  type ShareLinkView,
  type MfaStatus,
  type CredentialChange,
  type Bundle,
  type Item,
  type Profile,
  type PublicIdentity,
  type VaultSnapshot,
  type EncryptedBlob,
  type AgentConfiguration,
  type Grant,
  type Agent,
} from './schemas';
import {
  ready,
  createAccount,
  unlockAccount,
  unlockAccountWithRecoveryKey,
  restoreIdentity,
  encode,
  decode,
  signValue,
  fingerprint,
  random,
  uuid,
  wipe,
  encryptJson,
  wrapVaultKey,
  unwrapVaultKey,
  vaultContext,
  encryptItem,
  decryptItem,
  encrypt,
  decrypt,
  attachmentContext,
  generateAgentKeys,
  sealGrant,
  sealShareLink,
  generateDeviceKey,
  validateDeviceKey,
  signDetachedValue,
  encryptDeviceMetadata,
  decryptDeviceMetadata,
  type DeviceKey,
  encryptAgent,
  decryptAgent,
  canonical,
  validateAccountProfile,
  rewrapAccount,
  encryptSessionMetadata,
  decryptSessionMetadata,
  type Identity,
} from './crypto';

export interface Cache {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
}
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}
export class NetworkError extends Error {
  constructor() {
    super('The server is unreachable. Your encrypted local copy is available.');
  }
}
export type { ViewVault } from './vault';
const pendingSchema = itemSaveSchema;
const cacheSchema = z.object({
  bundle: bundleSchema,
  pending: z.array(pendingSchema),
  blobs: z.record(z.string(), blobSchema),
});
type Pending = z.infer<typeof pendingSchema>;
export interface AttachmentInput {
  id: string;
  bytes: Uint8Array;
}
export interface DeviceView {
  id: string;
  label: string;
  createdAt: string;
  revokedAt: string | null;
}
export interface ItemHistoryEntry {
  revision: number;
  supersededAt: string;
  item: Item;
}
export interface SessionView {
  id: string;
  name: string;
  current: boolean;
  createdAt: string | null;
  lastUsedAt: string | null;
  expiresAt: string;
}
export function serverUrl(value: string, allowInsecure = false): string {
  const url = new URL(value);
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/')
    throw new Error('Use a server origin without a path or credentials.');
  if (
    url.protocol !== 'https:' &&
    !(
      url.protocol === 'http:' &&
      (allowInsecure || ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))
    )
  )
    throw new Error('A secure HTTPS server is required.');
  return url.origin;
}
export class VaultClient {
  readonly apiUrl: string;
  private identity: Identity | null = null;
  private deviceKey: DeviceKey | null = null;
  private token: string | null = null;
  private sessionId: string | null = null;
  private bundle: Bundle | null = null;
  private keys = new Map<string, Uint8Array>();
  private pending: Pending[] = [];
  private blobs: Record<string, EncryptedBlob> = {};
  private generation = 0;
  online = true;
  mfaPrompt?: () => Promise<string>;
  constructor(
    apiUrl: string,
    private readonly cache: Cache,
    allowInsecure = false,
    private readonly sessionName = 'Dovo Pass',
  ) {
    this.apiUrl = serverUrl(apiUrl, allowInsecure);
  }
  get profile(): Profile {
    if (!this.bundle) throw new Error('Unlock your account first.');
    return this.bundle.profile;
  }
  get pendingCount(): number {
    return this.pending.length;
  }
  get accountFingerprint(): string {
    return fingerprint(this.profile);
  }
  get unlocked(): boolean {
    return this.identity !== null;
  }
  get currentDeviceId(): string | null {
    return this.deviceKey?.id ?? null;
  }
  private get cacheKey(): string {
    return this.keyFor(this.profile.email);
  }
  private keyFor(email: string): string {
    return `dovo-pass:v1:${this.apiUrl}:${email.trim().toLowerCase()}`;
  }
  private active(): Identity {
    if (!this.identity) throw new Error('Your vault is locked.');
    return this.identity;
  }
  private assertActive(generation: number): void {
    if (generation !== this.generation || !this.identity) throw new Error('Your vault was locked.');
  }
  private async request<T>(
    path: string,
    schema: z.ZodType<T>,
    options: { method?: string; body?: unknown; auth?: boolean } = {},
  ): Promise<T> {
    let response: Response;
    const controller = new AbortController(),
      timeout = setTimeout(() => controller.abort(), 30_000);
    try {
      response = await fetch(`${this.apiUrl}${path}`, {
        method: options.method ?? 'GET',
        headers: {
          ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...(options.auth !== false && this.token
            ? { Authorization: `Bearer ${this.token}` }
            : {}),
        },
        ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
        signal: controller.signal,
      });
    } catch (error) {
      if (
        error instanceof TypeError ||
        (error instanceof Error && ['AbortError', 'TimeoutError'].includes(error.name))
      ) {
        this.online = false;
        throw new NetworkError();
      }
      throw error;
    } finally {
      clearTimeout(timeout);
    }
    const raw: unknown = await response.json();
    if (!response.ok) {
      const parsed = z
        .object({ message: z.union([z.string(), z.array(z.string())]) })
        .safeParse(raw);
      throw new ApiError(
        parsed.success ? String(parsed.data.message) : `Request failed (${response.status}).`,
        response.status,
      );
    }
    return schema.parse(raw);
  }
  private async authenticate(): Promise<void> {
    const identity = this.active(),
      generation = this.generation;
    const challenge = await this.request('/auth/challenge', challengeSchema, {
      method: 'POST',
      body: { accountId: identity.public.id },
      auth: false,
    });
    this.assertActive(generation);
    const metadata = encryptSessionMetadata(uuid(), this.sessionName, identity);
    const first = await this.request('/auth/verify', authChallengeResponseSchema, {
      method: 'POST',
      body: {
        challengeId: challenge.id,
        signature: signValue('authentication', challenge, identity),
        metadata,
        ...(this.deviceKey
          ? {
              deviceId: this.deviceKey.id,
              deviceSignature: signDetachedValue(
                'device-authentication',
                challenge,
                this.deviceKey.signPrivate,
              ),
            }
          : {}),
      },
      auth: false,
    });
    this.assertActive(generation);
    let result = first;
    if (first.mfaRequired) {
      if (!first.mfaChallengeId || !first.mfaToken || !this.mfaPrompt)
        throw new Error(
          'This account requires an authenticator code. Open Dovo Pass interactively to sign in.',
        );
      const code = await this.mfaPrompt();
      this.assertActive(generation);
      result = await this.request('/auth/mfa/verify', authResponseSchema, {
        method: 'POST',
        body: { mfaChallengeId: first.mfaChallengeId, mfaToken: first.mfaToken, code, metadata },
        auth: false,
      });
      this.assertActive(generation);
    }
    if (!result.token) throw new Error('The server did not return a session token.');
    this.token = result.token;
    this.sessionId = result.sessionId ?? null;
    this.online = true;
  }
  private async ensureSession(): Promise<void> {
    this.active();
    if (!this.token) await this.authenticate();
  }
  async prepareCredentialChange(
    currentPassword: string,
    currentSecretKey: string,
    newPassword: string,
    newSecretKey = currentSecretKey,
    recoveryKey?: string,
  ): Promise<CredentialChange> {
    const generation = this.generation;
    this.active();
    if (currentPassword === newPassword && currentSecretKey.trim() === newSecretKey.trim())
      throw new Error('Choose a different master password or regenerate your Secret Key.');
    await this.ensureSession();
    const profile = await this.request('/account/profile', profileSchema);
    this.assertActive(generation);
    validateAccountProfile(profile, this.profile);
    let verified: Identity;
    try {
      verified = unlockAccount(profile, currentPassword, currentSecretKey);
    } catch {
      throw new Error('Your current master password or Secret Key is incorrect.');
    }
    try {
      return {
        expectedRevision: profile.credentialRevision ?? 1,
        profile: rewrapAccount(profile, verified, newPassword, newSecretKey, recoveryKey),
      };
    } finally {
      wipe(verified.boxPrivate);
      wipe(verified.signPrivate);
    }
  }
  async commitCredentialChange(change: CredentialChange): Promise<void> {
    const generation = this.generation,
      identity = this.active();
    const parsed = credentialChangeSchema.parse(change);
    if (parsed.profile.id !== identity.public.id)
      throw new Error('This credential change belongs to another account.');
    validateAccountProfile(parsed.profile);
    await this.ensureSession();
    let result: Profile;
    try {
      result = await this.request('/account/credentials', profileSchema, {
        method: 'PUT',
        body: parsed,
      });
    } catch (error) {
      if (error instanceof NetworkError)
        throw new Error(
          'The credential change could not be confirmed and may have reached the server. Keep both Emergency Kits. Retry this change when connected, or sign in online with the new credentials.',
        );
      throw error;
    }
    this.assertActive(generation);
    if (canonical(result) !== canonical(parsed.profile))
      throw new Error(
        'The server did not confirm the prepared credential change. Keep your new Emergency Kit.',
      );
    this.bundle = { ...this.bundle!, profile: result };
    this.online = true;
    try {
      await this.persist();
    } catch {
      throw new Error(
        'Credentials changed on the server, but the local cache could not be updated. Keep your new Emergency Kit and retry to update the cache.',
      );
    }
  }
  async recoverAccount(
    email: string,
    recoveryKey: string,
    newPassword: string,
    newSecretKey: string,
  ): Promise<void> {
    this.lock();
    const generation = this.generation,
      normalized = email.trim().toLowerCase();
    await ready;
    if (generation !== this.generation) throw new Error('Account recovery was interrupted.');
    const profile = await this.request(
      `/accounts/${encodeURIComponent(normalized)}`,
      profileSchema,
      {
        auth: false,
      },
    );
    if (generation !== this.generation) throw new Error('Account recovery was interrupted.');
    let identity: Identity;
    try {
      identity = unlockAccountWithRecoveryKey(profile, recoveryKey);
    } catch {
      throw new Error(
        'The Recovery Key is incorrect, or this account has no Recovery Key. Check your Emergency Kit.',
      );
    }
    let next: Profile;
    try {
      next = rewrapAccount(profile, identity, newPassword, newSecretKey);
    } finally {
      wipe(identity.boxPrivate);
      wipe(identity.signPrivate);
    }
    const change: CredentialChange = {
      expectedRevision: profile.credentialRevision ?? 1,
      profile: next,
    };
    let result: Profile;
    try {
      result = await this.request('/account/recovery', profileSchema, {
        method: 'PUT',
        body: credentialChangeSchema.parse(change),
        auth: false,
      });
    } catch (error) {
      if (error instanceof NetworkError)
        throw new Error(
          'Account recovery could not be confirmed and may have reached the server. Keep your Recovery Key and retry this recovery, or sign in with the new credentials.',
        );
      throw error;
    }
    if (canonical(result) !== canonical(next))
      throw new Error('The server did not confirm account recovery. Retry with your Recovery Key.');
    await this.login(email, newPassword, newSecretKey);
  }
  async sessions(): Promise<{ sessions: SessionView[]; total: number }> {
    const generation = this.generation,
      identity = this.active();
    await this.ensureSession();
    const result = await this.request('/account/sessions', sessionsSchema);
    this.assertActive(generation);
    return {
      total: result.total,
      sessions: result.sessions.map(({ metadata, ...session }) => {
        if (metadata && metadata.id !== session.id)
          throw new Error('Session metadata does not match its identity.');
        if (this.sessionId && session.current !== (session.id === this.sessionId))
          throw new Error('The server returned a mismatched current session.');
        return {
          ...session,
          name: metadata
            ? decryptSessionMetadata(metadata, identity)
            : 'Unlabeled session (older or native client)',
        };
      }),
    };
  }
  async renameSession(sessionId: string, name: string): Promise<void> {
    const generation = this.generation,
      metadata = encryptSessionMetadata(sessionId, name, this.active());
    await this.ensureSession();
    await this.request(`/account/sessions/${sessionId}`, z.object({ ok: z.boolean() }), {
      method: 'PUT',
      body: metadata,
    });
    this.assertActive(generation);
  }
  async revokeSession(sessionId: string): Promise<void> {
    z.uuid().parse(sessionId);
    const generation = this.generation;
    await this.ensureSession();
    await this.request(`/account/sessions/${sessionId}`, z.object({ ok: z.boolean() }), {
      method: 'DELETE',
    });
    this.assertActive(generation);
  }
  async revokeOtherSessions(): Promise<number> {
    const generation = this.generation;
    await this.ensureSession();
    const result = await this.request(
      '/account/sessions/revoke-others',
      z.object({ revoked: z.number().int().nonnegative() }),
      { method: 'POST' },
    );
    this.assertActive(generation);
    return result.revoked;
  }
  private async mfaProof(
    code: string,
  ): Promise<{ challengeId: string; signature: string; code: string }> {
    const generation = this.generation,
      identity = this.active();
    await this.ensureSession();
    const challenge = await this.request('/auth/challenge', challengeSchema, {
      method: 'POST',
      body: { accountId: identity.public.id },
      auth: false,
    });
    this.assertActive(generation);
    return {
      challengeId: challenge.id,
      signature: signValue('authentication', challenge, identity),
      code,
    };
  }
  async mfaStatus(): Promise<MfaStatus> {
    await this.ensureSession();
    return this.request('/account/mfa/status', mfaStatusSchema);
  }
  async startTotpEnrolment(): Promise<{ secret: string; otpauthUri: string }> {
    await this.ensureSession();
    return this.request('/account/mfa/totp/start', totpStartSchema, { method: 'POST', body: {} });
  }
  async confirmTotpEnrolment(code: string): Promise<string[]> {
    await this.ensureSession();
    const result = await this.request('/account/mfa/totp/confirm', recoveryCodesSchema, {
      method: 'POST',
      body: { code },
    });
    return result.recoveryCodes;
  }
  async regenerateRecoveryCodes(code: string): Promise<string[]> {
    const proof = await this.mfaProof(code);
    const result = await this.request('/account/mfa/recovery-codes', recoveryCodesSchema, {
      method: 'POST',
      body: proof,
    });
    return result.recoveryCodes;
  }
  async disableTotp(code: string): Promise<void> {
    const proof = await this.mfaProof(code);
    await this.request('/account/mfa/totp/disable', z.object({ ok: z.boolean() }), {
      method: 'POST',
      body: proof,
    });
  }
  async enrolCurrentDevice(label: string): Promise<string> {
    if (this.deviceKey) {
      const known = (await this.devices()).find((device) => device.id === this.deviceKey!.id);
      if (known && !known.revokedAt) return this.deviceKey.id;
      wipe(this.deviceKey.signPrivate);
      this.deviceKey = null;
    }
    const generation = this.generation,
      identity = this.active();
    await this.ensureSession();
    this.assertActive(generation);
    const device = generateDeviceKey();
    try {
      await this.request('/account/devices', z.object({ id: z.string() }), {
        method: 'POST',
        body: encryptDeviceMetadata(device.id, device.publicKey, label, identity),
      });
    } catch (error) {
      wipe(device.signPrivate);
      throw error;
    }
    if (generation !== this.generation || !this.identity) {
      wipe(device.signPrivate);
      throw new Error('Device enrolment was interrupted.');
    }
    this.deviceKey = device;
    return device.id;
  }
  exportDeviceKey(): string | null {
    if (!this.deviceKey) return null;
    return JSON.stringify({
      id: this.deviceKey.id,
      publicKey: this.deviceKey.publicKey,
      signPrivate: encode(this.deviceKey.signPrivate),
    });
  }
  importDeviceKey(value: string): void {
    const parsed = z
      .object({
        id: z.uuid(),
        publicKey: z.string().length(43),
        signPrivate: z.string(),
      })
      .strict()
      .parse(JSON.parse(value));
    const signPrivate = decode(parsed.signPrivate);
    if (!validateDeviceKey(parsed.publicKey, signPrivate)) {
      wipe(signPrivate);
      throw new Error('This device key does not match its public key.');
    }
    if (this.deviceKey) wipe(this.deviceKey.signPrivate);
    this.deviceKey = { id: parsed.id, publicKey: parsed.publicKey, signPrivate };
  }
  async devices(): Promise<DeviceView[]> {
    const identity = this.active();
    await this.ensureSession();
    const result = await this.request('/account/devices', deviceListSchema);
    return result.devices.map((device) => ({
      id: device.id,
      label: decryptDeviceMetadata(device, identity),
      createdAt: device.createdAt,
      revokedAt: device.revokedAt,
    }));
  }
  async revokeDevice(deviceId: string): Promise<void> {
    z.uuid().parse(deviceId);
    await this.ensureSession();
    await this.request(`/account/devices/${deviceId}`, z.object({ ok: z.boolean() }), {
      method: 'DELETE',
    });
    if (this.deviceKey?.id === deviceId) {
      wipe(this.deviceKey.signPrivate);
      this.deviceKey = null;
    }
  }
  private async persist(): Promise<void> {
    if (this.bundle)
      await this.cache.set(
        this.cacheKey,
        JSON.stringify({ bundle: this.bundle, pending: this.pending, blobs: this.blobs }),
      );
  }
  async register(
    email: string,
    password: string,
    secretKey: string,
    recoveryKey?: string,
  ): Promise<string> {
    if (password.length < 12) throw new Error('Use a master password of at least 12 characters.');
    if (this.deviceKey) {
      wipe(this.deviceKey.signPrivate);
      this.deviceKey = null;
    }
    const generation = this.generation;
    await ready;
    if (generation !== this.generation) throw new Error('Account setup was interrupted.');
    const account = createAccount(email, password, secretKey, recoveryKey);
    try {
      await this.request('/accounts', z.object({ id: z.string() }), {
        method: 'POST',
        body: account.profile,
        auth: false,
      });
      if (generation !== this.generation)
        throw new Error('Account setup was interrupted. Sign in with your Emergency Kit.');
      this.identity = account.identity;
      this.bundle = { profile: account.profile, vaults: [] };
      await this.persist();
      await this.authenticate();
      await this.createVault('Personal');
      return account.recoveryKey;
    } catch (error) {
      if (this.identity !== account.identity) {
        wipe(account.identity.boxPrivate);
        wipe(account.identity.signPrivate);
      }
      throw error;
    }
  }
  async login(email: string, password: string, secretKey: string): Promise<void> {
    const deviceKey = this.deviceKey
      ? { ...this.deviceKey, signPrivate: new Uint8Array(this.deviceKey.signPrivate) }
      : null;
    this.lock();
    this.deviceKey = deviceKey;
    const generation = this.generation,
      normalized = email.trim().toLowerCase();
    await ready;
    if (generation !== this.generation) throw new Error('Unlock was interrupted.');
    const raw = await this.cache.get(this.keyFor(normalized));
    const cached = raw ? cacheSchema.parse(JSON.parse(raw)) : null;
    let profile: Profile;
    try {
      profile = await this.request(`/accounts/${encodeURIComponent(normalized)}`, profileSchema, {
        auth: false,
      });
      this.online = true;
    } catch (error) {
      if (!(error instanceof NetworkError) || !cached) throw error;
      profile = cached.bundle.profile;
      this.online = false;
    }
    if (generation !== this.generation) throw new Error('Unlock was interrupted.');
    validateAccountProfile(profile, cached?.bundle.profile);
    try {
      this.identity = unlockAccount(profile, password, secretKey);
    } catch {
      throw new Error(
        'The master password or Secret Key is incorrect, or the account data was modified.',
      );
    }
    this.bundle = cached ? { ...cached.bundle, profile } : { profile, vaults: [] };
    this.pending = cached?.pending ?? [];
    this.blobs = cached?.blobs ?? {};
    try {
      this.loadKeys();
      await this.persist();
      if (this.online) {
        await this.sync();
        await this.agents();
      }
    } catch (error) {
      if (error instanceof NetworkError && cached) {
        this.online = false;
        return;
      }
      this.lock();
      throw error;
    }
  }
  lock(): void {
    this.generation++;
    if (this.identity) {
      wipe(this.identity.boxPrivate);
      wipe(this.identity.signPrivate);
    }
    for (const key of this.keys.values()) wipe(key);
    this.keys.clear();
    if (this.deviceKey) wipe(this.deviceKey.signPrivate);
    this.deviceKey = null;
    this.identity = null;
    this.token = null;
    this.sessionId = null;
    this.bundle = null;
    this.pending = [];
    this.blobs = {};
  }
  exportDeviceIdentity(): string {
    const identity = this.active();
    return JSON.stringify({
      profile: this.profile,
      boxPrivate: encode(identity.boxPrivate),
      signPrivate: encode(identity.signPrivate),
      ...(this.deviceKey
        ? {
            device: {
              id: this.deviceKey.id,
              publicKey: this.deviceKey.publicKey,
              signPrivate: encode(this.deviceKey.signPrivate),
            },
          }
        : {}),
    });
  }
  exportNativeCredentials(registrationVaultId?: string, allowInsecure = false): NativeCredentials {
    const identity = this.active();
    const vaults = this.vaults;
    const target = registrationVaultId
      ? vaults.find((v) => v.id === registrationVaultId)
      : undefined;
    if (registrationVaultId && (!target || target.role === 'viewer'))
      throw new Error('Choose a writable vault for system credential saves.');
    return nativeCredentialsSchema.parse({
      version: 2,
      id: uuid(),
      passwords: vaults.flatMap((v) =>
        v.items
          .filter((i) => i.kind === 'login' && isActiveItem(i))
          .map((item) => ({
            id: item.id,
            title: item.title,
            url: item.fields.find((f) => f.id === 'website')?.value ?? '',
            username: item.fields.find((f) => f.id === 'username')?.value ?? '',
            password: item.fields.find((f) => f.id === 'password')?.value ?? '',
            record:
              v.id === target?.id && !this.pending.some((p) => p.record.id === item.id)
                ? this.vault(v.id).records.find((r) => r.id === item.id)
                : undefined,
          }))
          .filter((p) => p.url && p.password),
      ),
      passkeys: vaults.flatMap((v) =>
        v.items.filter(isActiveItem).flatMap((item) =>
          (item.passkeys ?? []).map((passkey) => {
            const index = passkeyIndexSchema.parse(JSON.parse(passkey.state));
            if (
              index.rpId !== passkey.rpId ||
              encode(new Uint8Array(index.credentialId)) !== passkey.credentialId
            )
              throw new Error('Passkey index does not match its stored key.');
            return {
              ...passkey,
              itemId: item.id,
              vaultId: v.id,
              title: item.title,
              userHandle: encode(new Uint8Array(index.userHandle)),
            };
          }),
        ),
      ),
      ...(target
        ? {
            registration: {
              apiUrl: this.apiUrl,
              accountId: identity.public.id,
              signKey: identity.public.signKey,
              signPrivate: encode(identity.signPrivate),
              allowInsecure,
              vault: {
                id: target.id,
                name: target.name,
                epoch: this.vault(target.id).epoch,
                key: encode(this.keys.get(target.id)!),
              },
            },
          }
        : {}),
    });
  }
  async resumeDevice(value: string): Promise<void> {
    this.lock();
    const generation = this.generation;
    await ready;
    if (generation !== this.generation) throw new Error('Device unlock was interrupted.');
    const device = z
      .object({
        profile: profileSchema,
        boxPrivate: z.string(),
        signPrivate: z.string(),
        device: z
          .object({
            id: z.uuid(),
            publicKey: z.string().length(43),
            signPrivate: z.string(),
          })
          .strict()
          .optional(),
      })
      .strict()
      .parse(JSON.parse(value));
    const raw = await this.cache.get(this.keyFor(device.profile.email));
    if (!raw)
      throw new Error(
        'No encrypted local vault is available. Sign in with your master password and Secret Key.',
      );
    if (generation !== this.generation) throw new Error('Device unlock was interrupted.');
    const cached = cacheSchema.parse(JSON.parse(raw));
    if (
      cached.bundle.profile.id !== device.profile.id ||
      cached.bundle.profile.boxKey !== device.profile.boxKey ||
      cached.bundle.profile.signKey !== device.profile.signKey
    )
      throw new Error('Device identity does not match the local vault.');
    const known =
      (cached.bundle.profile.credentialRevision ?? 1) > (device.profile.credentialRevision ?? 1)
        ? cached.bundle.profile
        : device.profile;
    validateAccountProfile(
      known,
      known === device.profile ? cached.bundle.profile : device.profile,
    );
    let profile = known,
      fetched = false;
    try {
      profile = await this.request(`/accounts/${encodeURIComponent(known.email)}`, profileSchema, {
        auth: false,
      });
      validateAccountProfile(profile, known);
      fetched = true;
    } catch (error) {
      if (!(error instanceof NetworkError)) throw error;
    }
    if (generation !== this.generation) throw new Error('Device unlock was interrupted.');
    this.identity = restoreIdentity(profile, device.boxPrivate, device.signPrivate);
    if (device.device) this.importDeviceKey(JSON.stringify(device.device));
    this.bundle = { ...cached.bundle, profile };
    this.pending = cached.pending;
    this.blobs = cached.blobs;
    try {
      if (this.deviceKey && fetched) {
        try {
          const challenge = await this.request('/auth/challenge', challengeSchema, {
            method: 'POST',
            body: { accountId: this.identity.public.id },
            auth: false,
          });
          this.assertActive(generation);
          const status = await this.request('/auth/device-status', deviceStatusSchema, {
            method: 'POST',
            body: {
              challengeId: challenge.id,
              deviceId: this.deviceKey.id,
              signature: signDetachedValue('device-status', challenge, this.deviceKey.signPrivate),
            },
            auth: false,
          });
          if (!status.registered)
            throw new Error(
              status.revoked
                ? 'This device has been revoked. Sign in with your master password and Secret Key.'
                : 'This device is no longer registered. Sign in with your master password and Secret Key.',
            );
        } catch (error) {
          if (!(error instanceof NetworkError)) throw error;
        }
        this.assertActive(generation);
      }
      this.loadKeys();
      await this.persist();
      await this.sync();
      await this.agents();
    } catch (error) {
      if (error instanceof NetworkError) this.online = false;
      else {
        this.lock();
        throw error;
      }
    }
  }
  async logout(): Promise<void> {
    try {
      if (this.token)
        await this.request('/auth/logout', z.object({ ok: z.boolean() }), { method: 'POST' });
    } catch (error) {
      // An expired or revoked bearer has already ended on the server.
      if (!(error instanceof ApiError && error.status === 401)) throw error;
    } finally {
      this.lock();
    }
  }
  private loadKeys(vaults = this.bundle!.vaults): void {
    const identity = this.active();
    const nextKeys = new Map<string, Uint8Array>();
    try {
      for (const vault of vaults) {
        if (vault.envelope.vaultId !== vault.id || vault.envelope.epoch !== vault.epoch)
          throw new Error('Vault key version does not match.');
        const sender = vault.members.find((m) => m.user.id === vault.envelope.senderId)?.user;
        if (!sender) throw new Error('Vault key sender is not a member.');
        if (nextKeys.has(vault.id)) throw new Error('Duplicate vault identity.');
        const key = unwrapVaultKey(vault.envelope, sender, identity);
        nextKeys.set(vault.id, key);
        this.vaultView(vault, key);
      }
    } catch (error) {
      for (const key of nextKeys.values()) wipe(key);
      throw error;
    }
    for (const key of this.keys.values()) wipe(key);
    this.keys = nextKeys;
  }
  private vaultView(v: VaultSnapshot, key: Uint8Array): ViewVault {
    return decryptVault(v, key, this.profile);
  }
  get vaults(): ViewVault[] {
    this.active();
    return this.bundle!.vaults.map((v) => this.vaultView(v, this.keys.get(v.id)!));
  }
  private validateIncoming(vaults: VaultSnapshot[], baseline = this.bundle!.vaults): void {
    const known = new Map<string, PublicIdentity>([[this.profile.id, this.profile]]);
    for (const vault of baseline)
      for (const member of vault.members) known.set(member.user.id, member.user);
    for (const vault of vaults) {
      for (const member of vault.members) {
        const pinned = known.get(member.user.id);
        if (
          pinned &&
          (pinned.boxKey !== member.user.boxKey || pinned.signKey !== member.user.signKey)
        )
          throw new Error(
            'A known member identity changed. Verify their fingerprint before continuing.',
          );
        known.set(member.user.id, member.user);
      }
      const old = baseline.find((v) => v.id === vault.id);
      if (!old) continue;
      if (vault.epoch < old.epoch)
        throw new Error('The server returned an older vault key version.');
      if (vault.epoch === old.epoch && canonical(vault.metadata) !== canonical(old.metadata))
        throw new Error('Vault metadata changed without a new key version.');
      for (const record of vault.records) {
        const previous = old.records.find((r) => r.id === record.id);
        if (!previous) continue;
        if (record.revision < previous.revision)
          throw new Error('The server returned an older item revision.');
        if (record.revision === previous.revision && canonical(record) !== canonical(previous))
          throw new Error('The server substituted an existing item revision.');
      }
    }
  }
  private vault(vaultId: string): VaultSnapshot {
    this.active();
    const v = this.bundle!.vaults.find((v) => v.id === vaultId);
    if (!v) throw new Error('Vault not found.');
    return v;
  }
  async sync(): Promise<void> {
    const generation = this.generation;
    this.active();
    await this.ensureSession();
    for (const pending of [...this.pending]) {
      await this.request(
        `/vaults/${pending.record.vaultId}/items/${pending.record.id}`,
        recordSchema,
        { method: 'PUT', body: pending },
      );
      this.assertActive(generation);
      this.pending = this.pending.filter((p) => p !== pending);
      await this.persist();
    }
    const vaults = await this.request('/vaults', z.array(vaultSnapshotSchema));
    this.assertActive(generation);
    this.validateIncoming(vaults);
    this.loadKeys(vaults);
    const invalidated = new Set(
      this.bundle!.vaults.filter(
        (old) => !vaults.some((v) => v.id === old.id && v.epoch === old.epoch),
      ).flatMap((v) => v.records.map((r) => r.id)),
    );
    for (const [id, blob] of Object.entries(this.blobs))
      if (invalidated.has(blob.itemId)) delete this.blobs[id];
    this.bundle = { profile: this.profile, vaults };
    const attachments = new Set(
      this.vaults.flatMap((v) => v.items.flatMap((i) => i.attachments.map((a) => a.id))),
    );
    for (const id of Object.keys(this.blobs)) if (!attachments.has(id)) delete this.blobs[id];
    this.online = true;
    await this.persist();
  }
  async createVault(name: string): Promise<string> {
    const identity = this.active(),
      generation = this.generation,
      id = uuid(),
      key = random();
    try {
      await this.request('/vaults', z.object({ id: z.string() }), {
        method: 'POST',
        body: {
          id,
          metadata: encryptJson(
            { name: z.string().trim().min(1).max(100).parse(name) },
            key,
            vaultContext(id, 1),
          ),
          envelope: wrapVaultKey(id, 1, key, identity.public, identity),
        },
      });
      this.assertActive(generation);
      await this.sync();
      return id;
    } finally {
      wipe(key);
    }
  }
  private item(vaultId: string, itemId: string): Item | undefined {
    const vault = this.vault(vaultId),
      record = vault.records.find((r) => r.id === itemId);
    if (!record) return;
    const author = vault.members.find((m) => m.user.id === record.authorId);
    if (!author) throw new Error('Item author is not a vault member.');
    return decryptItem(record, this.keys.get(vaultId)!, author.user);
  }
  async saveItem(
    vaultId: string,
    item: Item,
    attachments: AttachmentInput[] = [],
    expected?: Item,
  ): Promise<void> {
    item = itemSchema.parse(item);
    const identity = this.active(),
      generation = this.generation,
      vault = this.vault(vaultId),
      key = this.keys.get(vaultId)!;
    if (vault.members.find((m) => m.user.id === identity.public.id)?.role === 'viewer')
      throw new Error('This vault is read-only.');
    if (expected && canonical(this.item(vaultId, item.id)) !== canonical(expected))
      throw new Error('This item changed while editing. Reopen it before saving.');
    const current = vault.records.find((r) => r.id === item.id),
      queued = this.pending.find((p) => p.record.id === item.id);
    const revision = queued?.record.revision ?? (current?.revision ?? 0) + 1;
    const record = encryptItem(
      item,
      vaultId,
      vault.epoch,
      revision,
      key,
      identity,
      !isActiveItem(item) || queued?.record.revokeGrants === true,
    );
    const blobs = attachments.map((a) => {
      const meta = item.attachments.find((m) => m.id === a.id);
      if (!meta || meta.size !== a.bytes.length || a.bytes.length > 5 * 1024 * 1024)
        throw new Error('Invalid attachment size.');
      return {
        id: a.id,
        itemId: item.id,
        payload: encrypt(a.bytes, key, attachmentContext(vaultId, item.id, a.id, vault.epoch)),
      };
    });
    const request: Pending = {
      record,
      blobs: [
        ...(queued?.blobs ?? []).filter(
          (b) => item.attachments.some((a) => a.id === b.id) && !blobs.some((n) => n.id === b.id),
        ),
        ...blobs,
      ],
      attachmentIds: item.attachments.map((a) => a.id),
    };
    try {
      if (!this.online) throw new NetworkError();
      await this.request(`/vaults/${vaultId}/items/${item.id}`, recordSchema, {
        method: 'PUT',
        body: request,
      });
      this.assertActive(generation);
      this.pending = this.pending.filter((p) => p.record.id !== item.id);
    } catch (error) {
      if (!(error instanceof NetworkError)) throw error;
      this.assertActive(generation);
      this.online = false;
      this.pending = [...this.pending.filter((p) => p.record.id !== item.id), request];
    }
    this.assertActive(generation);
    vault.records = [...vault.records.filter((r) => r.id !== item.id), record];
    for (const [id, blob] of Object.entries(this.blobs))
      if (blob.itemId === item.id && !item.attachments.some((a) => a.id === id))
        delete this.blobs[id];
    for (const blob of blobs) this.blobs[blob.id] = blob;
    await this.persist();
  }
  async archiveItem(vaultId: string, itemId: string, archived = true): Promise<void> {
    const item = this.item(vaultId, itemId);
    if (!item) throw new Error('Item not found.');
    if (item.trashedAt) throw new Error('Restore this item from trash first.');
    if (!!item.archivedAt === archived) return;
    await this.saveItem(
      vaultId,
      {
        ...item,
        archivedAt: archived ? new Date().toISOString() : undefined,
        updatedAt: new Date().toISOString(),
      },
      [],
      item,
    );
  }
  async trashItem(vaultId: string, itemId: string): Promise<void> {
    const item = this.item(vaultId, itemId);
    if (!item) throw new Error('Item not found.');
    if (item.trashedAt) return;
    await this.saveItem(
      vaultId,
      { ...item, trashedAt: new Date().toISOString(), updatedAt: new Date().toISOString() },
      [],
      item,
    );
  }
  async restoreItem(vaultId: string, itemId: string): Promise<void> {
    const item = this.item(vaultId, itemId);
    if (!item) throw new Error('Item not found.');
    if (!item.trashedAt) return;
    await this.saveItem(
      vaultId,
      { ...item, trashedAt: undefined, updatedAt: new Date().toISOString() },
      [],
      item,
    );
  }
  async itemHistory(vaultId: string, itemId: string): Promise<ItemHistoryEntry[]> {
    const vault = this.vault(vaultId);
    await this.ensureSession();
    const result = await this.request(
      `/vaults/${vaultId}/items/${itemId}/history`,
      itemHistorySchema,
    );
    const key = this.keys.get(vaultId)!;
    const entries: ItemHistoryEntry[] = [];
    for (const { record, supersededAt } of result.history) {
      if (record.epoch !== vault.epoch) continue;
      const author = vault.members.find((m) => m.user.id === record.authorId);
      if (!author) continue;
      entries.push({
        revision: record.revision,
        supersededAt,
        item: decryptItem(record, key, author.user),
      });
    }
    return entries;
  }
  async restoreItemRevision(vaultId: string, itemId: string, revision: number): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new Error('Item not found.');
    await this.ensureSession();
    if (!this.online) throw new Error('Go online and sync before restoring an earlier revision.');
    const entry = (await this.itemHistory(vaultId, itemId)).find((e) => e.revision === revision);
    if (!entry) throw new Error('That revision is no longer available.');
    const stillAttached = new Set(current.attachments.map((a) => a.id));
    await this.saveItem(
      vaultId,
      {
        ...entry.item,
        attachments: entry.item.attachments.filter((a) => stillAttached.has(a.id)),
        updatedAt: new Date().toISOString(),
      },
      [],
      current,
    );
  }
  async createShareLink(
    vaultId: string,
    itemId: string,
    options: { expiresInHours?: number; maxViews?: number } = {},
  ): Promise<{ id: string; key: string }> {
    const item = this.item(vaultId, itemId);
    if (!item) throw new Error('Item not found.');
    if (
      options.expiresInHours !== undefined &&
      (!Number.isInteger(options.expiresInHours) ||
        options.expiresInHours < 1 ||
        options.expiresInHours > 8760)
    )
      throw new Error('Link expiry must be between 1 hour and 1 year.');
    if (
      options.maxViews !== undefined &&
      (!Number.isInteger(options.maxViews) || options.maxViews < 1 || options.maxViews > 1000)
    )
      throw new Error('Link view limit must be between 1 and 1000.');
    await this.ensureSession();
    const linkId = uuid(),
      { key, ciphertext } = sealShareLink(linkId, item);
    await this.request('/share-links', z.object({ id: z.string() }), {
      method: 'POST',
      body: {
        id: linkId,
        vaultId,
        itemId,
        ciphertext,
        ...(options.expiresInHours
          ? { expiresAt: new Date(Date.now() + options.expiresInHours * 3_600_000).toISOString() }
          : {}),
        ...(options.maxViews ? { maxViews: options.maxViews } : {}),
      },
    });
    return { id: linkId, key };
  }
  async listShareLinks(): Promise<ShareLinkView[]> {
    await this.ensureSession();
    const result = await this.request('/share-links', shareLinkListSchema);
    return result.links;
  }
  async revokeShareLink(linkId: string): Promise<void> {
    await this.ensureSession();
    await this.request(`/share-links/${linkId}`, z.object({ ok: z.boolean() }), {
      method: 'DELETE',
    });
  }
  async fetchShareLink(linkId: string): Promise<z.infer<typeof shareLinkFetchSchema>> {
    return this.request(`/share-links/${linkId}`, shareLinkFetchSchema, { auth: false });
  }
  async permanentlyDeleteItem(vaultId: string, itemId: string): Promise<void> {
    const generation = this.generation,
      vault = this.vault(vaultId),
      record = vault.records.find((r) => r.id === itemId);
    if (!record) throw new Error('Item not found.');
    if (!this.item(vaultId, itemId)?.trashedAt)
      throw new Error('Move the item to trash before permanently deleting it.');
    if (this.pending.some((p) => p.record.id === itemId))
      throw new Error('Sync this item before deleting it.');
    await this.request(
      `/vaults/${vaultId}/items/${itemId}/${record.revision}`,
      z.object({ ok: z.boolean() }),
      { method: 'DELETE' },
    );
    this.assertActive(generation);
    vault.records = vault.records.filter((r) => r.id !== itemId);
    for (const [id, blob] of Object.entries(this.blobs))
      if (blob.itemId === itemId) delete this.blobs[id];
    await this.persist();
  }
  async attachment(vaultId: string, itemId: string, attachmentId: string): Promise<Uint8Array> {
    const generation = this.generation,
      vault = this.vault(vaultId);
    let blob = this.blobs[attachmentId];
    if (!blob) {
      blob = await this.request(`/vaults/${vaultId}/blobs/${attachmentId}`, blobSchema);
      this.assertActive(generation);
      this.blobs[attachmentId] = blob;
      await this.persist();
    }
    if (blob.itemId !== itemId || blob.id !== attachmentId)
      throw new Error('Attachment belongs to another item.');
    return decrypt(
      blob.payload,
      this.keys.get(vaultId)!,
      attachmentContext(vaultId, itemId, attachmentId, vault.epoch),
    );
  }
  async lookup(email: string): Promise<PublicIdentity> {
    this.active();
    return this.request(
      `/directory/${encodeURIComponent(email.trim().toLowerCase())}`,
      publicIdentitySchema,
    );
  }
  async share(
    vaultId: string,
    recipient: PublicIdentity,
    verifiedFingerprint: string,
    role: 'editor' | 'viewer',
  ): Promise<void> {
    if (verifiedFingerprint.replace(/\s/g, '') !== fingerprint(recipient).replace(/\s/g, ''))
      throw new Error(
        'The recipient fingerprint does not match. Verify it with them through another channel.',
      );
    const vault = this.vault(vaultId),
      generation = this.generation;
    await this.request(`/vaults/${vaultId}/members`, z.object({ ok: z.boolean() }), {
      method: 'POST',
      body: {
        role,
        envelope: wrapVaultKey(
          vaultId,
          vault.epoch,
          this.keys.get(vaultId)!,
          recipient,
          this.active(),
        ),
      },
    });
    this.assertActive(generation);
    await this.sync();
  }
  async removeMember(vaultId: string, memberId: string): Promise<void> {
    await this.sync();
    const vault = this.vault(vaultId),
      generation = this.generation,
      identity = this.active(),
      oldKey = this.keys.get(vaultId)!,
      key = random(),
      epoch = vault.epoch + 1;
    try {
      const source = await this.request(`/vaults/${vaultId}/blobs`, z.array(blobSchema));
      this.assertActive(generation);
      const blobs = source.map((b) => {
        const bytes = decrypt(
          b.payload,
          oldKey,
          attachmentContext(vaultId, b.itemId, b.id, vault.epoch),
        );
        try {
          return {
            ...b,
            payload: encrypt(bytes, key, attachmentContext(vaultId, b.itemId, b.id, epoch)),
          };
        } finally {
          wipe(bytes);
        }
      });
      const name = this.vaults.find((v) => v.id === vaultId)!.name;
      const records = vault.records.map((r) => {
        const author = vault.members.find((m) => m.user.id === r.authorId)!.user;
        return encryptItem(
          decryptItem(r, oldKey, author),
          vaultId,
          epoch,
          r.revision + 1,
          key,
          identity,
        );
      });
      const envelopes = vault.members
        .filter((m) => m.user.id !== memberId)
        .map((m) => wrapVaultKey(vaultId, epoch, key, m.user, identity));
      await this.request(`/vaults/${vaultId}/remove/${memberId}`, z.object({ ok: z.boolean() }), {
        method: 'POST',
        body: {
          epoch,
          metadata: encryptJson({ name }, key, vaultContext(vaultId, epoch)),
          envelopes,
          records,
          blobs,
        },
      });
      this.assertActive(generation);
      for (const b of blobs) this.blobs[b.id] = b;
      await this.sync();
    } finally {
      wipe(key);
    }
  }
  async createAgent(name: string): Promise<AgentConfiguration> {
    const identity = this.active(),
      generation = this.generation,
      keys = generateAgentKeys();
    const agent = agentSchema.parse({ id: uuid(), name: name.trim(), boxKey: keys.publicKey });
    const encrypted = encryptAgent(agent, identity);
    const result = await this.request(
      '/agents',
      z.object({ agent: encryptedAgentSchema, token: z.string() }),
      {
        method: 'POST',
        body: encrypted,
      },
    );
    this.assertActive(generation);
    const saved = decryptAgent(result.agent, identity);
    if (saved.id !== agent.id || saved.boxKey !== agent.boxKey)
      throw new Error('The server returned a different agent identity.');
    return {
      ...saved,
      token: result.token,
      privateKey: keys.privateKey,
      issuer: identity.public,
      apiUrl: this.apiUrl,
    };
  }
  async agents(): Promise<Agent[]> {
    const identity = this.active(),
      generation = this.generation;
    const values = await this.request(
      '/agents',
      z.array(z.union([encryptedAgentSchema, agentSchema])),
    );
    this.assertActive(generation);
    const agents: Agent[] = [];
    for (const value of values) {
      if ('name' in value) {
        const encrypted = encryptAgent(value, identity);
        await this.request(`/agents/${value.id}`, z.object({ ok: z.boolean() }), {
          method: 'PUT',
          body: encrypted,
        });
        this.assertActive(generation);
        agents.push(value);
      } else agents.push(decryptAgent(value, identity));
    }
    return agents;
  }
  async grants(): Promise<Grant[]> {
    this.active();
    return this.request('/grants', z.array(grantSchema));
  }
  async grant(
    vaultId: string,
    itemId: string,
    agent: { id: string; boxKey: string },
    minutes: number,
    operations: ('environment' | 'http')[],
    allowedOrigins: string[],
  ): Promise<string> {
    if (!Number.isFinite(minutes) || minutes < 1 || minutes > 1440)
      throw new Error('Choose an expiry between 1 minute and 24 hours.');
    const item = this.vaults.find((v) => v.id === vaultId)?.items.find((i) => i.id === itemId);
    if (!item) throw new Error('Select an item first.');
    if (!isActiveItem(item)) throw new Error('Restore this item before granting agent access.');
    if (this.pending.some((p) => p.record.id === itemId))
      throw new Error('Sync this item before granting agent access.');
    const revision = this.vault(vaultId).records.find((r) => r.id === itemId)!.revision;
    const origins = allowedOrigins.map((origin) => {
      const url = new URL(origin);
      if (url.protocol !== 'https:' || url.origin !== origin)
        throw new Error('Agent HTTP destinations must be exact HTTPS origins.');
      return origin;
    });
    if (operations.includes('http') && !origins.length)
      throw new Error('Specify an HTTPS destination for HTTP access.');
    // A password grant does not implicitly authorize a second factor or signing key.
    const { totp: _totp, passkeys: _passkeys, ...delegatedItem } = item;
    const grant = sealGrant(
      {
        id: uuid(),
        agentId: agent.id,
        vaultId,
        itemId,
        issuerId: this.profile.id,
        itemRevision: revision,
        expiresAt: new Date(Date.now() + minutes * 60_000).toISOString(),
      },
      { item: delegatedItem, operations, allowedOrigins: origins },
      agent.boxKey,
      this.active(),
    );
    await this.request('/grants', z.object({ id: z.string() }), { method: 'POST', body: grant });
    return grant.id;
  }
  async revokeGrant(grantId: string): Promise<void> {
    await this.request(`/grants/${grantId}`, z.object({ ok: z.boolean() }), { method: 'DELETE' });
  }
  async importItems(
    vaultId: string,
    plan: ImportPlan,
    onProgress?: (done: number, total: number) => void,
  ): Promise<{ imported: number; skipped: number; queued: number }> {
    const generation = this.generation;
    this.active();
    const views = this.vaults;
    if (views.find((v) => v.id === vaultId)?.role === 'viewer')
      throw new Error('Choose a writable import vault.');
    this.vault(vaultId);
    if (!plan.entries.length || plan.entries.length > MAX_IMPORT_ITEMS)
      throw new Error('Import between 1 and 10,000 items.');
    const existing = new Map(
      views.flatMap((v) => v.items.map((item) => [item.id, { vaultId: v.id, item }] as const)),
    );
    const existingFiles = new Map(
      views.flatMap((v) =>
        v.items.flatMap((item) => item.attachments.map((file) => [file.id, item.id] as const)),
      ),
    );
    const ids = new Set<string>(),
      fileIds = new Set<string>();
    let totalBytes = 0;
    // Validate every item and file before the first write. Retain generated IDs on
    // partial failure so retrying the same plan cannot create duplicate copies.
    for (const entry of plan.entries) {
      if (!itemSchema.safeParse(entry.item).success) throw new Error('An import item is invalid.');
      if (ids.has(entry.item.id)) throw new Error('Duplicate import item identity.');
      ids.add(entry.item.id);
      const files = new Map(entry.attachments.map((a) => [a.id, a.bytes]));
      if (files.size !== entry.attachments.length || files.size !== entry.item.attachments.length)
        throw new Error('Import attachments are incomplete.');
      for (const meta of entry.item.attachments) {
        const bytes = files.get(meta.id),
          previousOwner = existingFiles.get(meta.id);
        if (
          !bytes ||
          bytes.length !== meta.size ||
          fileIds.has(meta.id) ||
          (previousOwner && previousOwner !== entry.item.id)
        )
          throw new Error('Import attachment size or identity changed.');
        fileIds.add(meta.id);
        totalBytes += bytes.length;
        if (totalBytes > MAX_IMPORT_BYTES) throw new Error('Import attachments exceed 64 MiB.');
      }
      const previous = existing.get(entry.item.id);
      if (
        previous &&
        (previous.vaultId !== vaultId || canonical(previous.item) !== canonical(entry.item))
      )
        throw new Error('An imported item changed. Reopen the source to import a separate copy.');
    }
    let imported = 0,
      skipped = 0;
    for (const entry of plan.entries) {
      this.assertActive(generation);
      // Recheck the current encrypted record after each awaited write without
      // decrypting every vault again. A concurrent sync/edit must never be overwritten.
      const location = this.bundle!.vaults.find((v) =>
        v.records.some((r) => r.id === entry.item.id),
      );
      if (location) {
        const record = location.records.find((r) => r.id === entry.item.id)!;
        const author = location.members.find((m) => m.user.id === record.authorId);
        if (
          location.id !== vaultId ||
          !author ||
          canonical(decryptItem(record, this.keys.get(location.id)!, author.user)) !==
            canonical(entry.item)
        )
          throw new Error('An imported item changed. Reopen the source to import a separate copy.');
        skipped++;
      } else {
        const member = this.vault(vaultId).members.find((m) => m.user.id === this.profile.id);
        if (member?.role === 'viewer')
          throw new Error('Import access changed. Choose a writable vault.');
        await this.saveItem(vaultId, entry.item, entry.attachments);
        this.assertActive(generation);
        imported++;
      }
      onProgress?.(imported + skipped, plan.entries.length);
    }
    const queued = this.pending.filter((p) => ids.has(p.record.id)).length;
    return { imported, skipped, queued };
  }
  async exportEncrypted(): Promise<string> {
    this.active();
    const generation = this.generation;
    if (this.bundle!.vaults.reduce((sum, v) => sum + v.records.length, 0) > MAX_IMPORT_ITEMS)
      throw new Error('Encrypted backups currently support at most 10,000 items.');
    for (const vault of this.vaults)
      for (const item of vault.items)
        for (const attachment of item.attachments) {
          if (!this.blobs[attachment.id]) {
            const blob = await this.request(
              `/vaults/${vault.id}/blobs/${attachment.id}`,
              blobSchema,
            );
            this.assertActive(generation);
            this.blobs[attachment.id] = blob;
          }
        }
    this.assertActive(generation);
    await this.persist();
    const manifest = {
      format: 'dovo-pass-backup-v2' as const,
      apiUrl: this.apiUrl,
      bundle: this.bundle,
      pending: this.pending,
      blobs: this.blobs,
    };
    const value = JSON.stringify(
      { ...manifest, signature: signValue('backup-manifest', manifest, this.active()) },
      null,
      2,
    );
    validateImportSize(value);
    return value;
  }

  exportLocalDrafts(): string {
    this.active();
    return JSON.stringify(
      {
        format: 'dovo-pass-local-drafts-v1',
        apiUrl: this.apiUrl,
        bundle: this.bundle,
        pending: this.pending,
        blobs: this.blobs,
      },
      null,
      2,
    );
  }
  async discardPendingChanges(): Promise<void> {
    const generation = this.generation;
    await this.ensureSession();
    const vaults = await this.request('/vaults', z.array(vaultSnapshotSchema));
    this.assertActive(generation);
    for (const pending of this.pending) {
      const record = vaults.flatMap((v) => v.records).find((r) => r.id === pending.record.id);
      if (record && record.revision < pending.record.revision - 1)
        throw new Error('The server returned an older item revision.');
    }
    // Local drafts may legitimately replace a server revision with the same number.
    const withoutDrafts = this.bundle!.vaults.map((v) => ({
      ...v,
      records: v.records.filter((r) => !this.pending.some((p) => p.record.id === r.id)),
    }));
    this.validateIncoming(vaults, withoutDrafts);
    this.loadKeys(vaults);
    this.bundle = { profile: this.profile, vaults };
    this.pending = [];
    this.blobs = {};
    await this.persist();
  }
}
