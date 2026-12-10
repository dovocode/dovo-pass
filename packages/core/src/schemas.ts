import { z } from 'zod';
import { tagsSchema } from './collections';

export const id = z.uuid();
export const b64 = z
  .string()
  .min(1)
  .max(15_000_000)
  .regex(/^[A-Za-z0-9_-]+$/);
export const publicKey = b64.length(43);
export const signature = b64.length(86);
export const cipherSchema = z
  .object({ v: z.literal(1), nonce: b64.length(32), data: b64.min(22) })
  .strict();
export type Cipher = z.infer<typeof cipherSchema>;
export const publicIdentitySchema = z
  .object({
    id,
    email: z.email().max(254),
    boxKey: publicKey,
    signKey: publicKey,
  })
  .strict();
export type PublicIdentity = z.infer<typeof publicIdentitySchema>;
export const recoverySchema = z.object({ salt: b64.length(22), identity: cipherSchema }).strict();
export const profileSchema = publicIdentitySchema.extend({
  salt: b64.length(22),
  identity: cipherSchema,
  recovery: recoverySchema.optional(),
  credentialRevision: z.number().int().positive().optional(),
  credentialSignature: signature.optional(),
});
export type Profile = z.infer<typeof profileSchema>;
export const registrationSchema = profileSchema;
export const credentialChangeSchema = z
  .object({
    expectedRevision: z.number().int().positive(),
    profile: profileSchema,
  })
  .strict();
export type CredentialChange = z.infer<typeof credentialChangeSchema>;
export const challengeSchema = z
  .object({
    id,
    accountId: id,
    nonce: b64.max(100),
    expiresAt: z.iso.datetime(),
    purpose: z.enum(['auth', 'mfa']).optional(),
    secretHash: z.string().max(200).optional(),
    deviceId: id.optional(),
  })
  .strict();
export const mfaStatusSchema = z
  .object({
    configured: z.boolean(),
    enabled: z.boolean(),
    pending: z.boolean(),
    recoveryCodesRemaining: z.number().int().nonnegative(),
  })
  .strict();
export type MfaStatus = z.infer<typeof mfaStatusSchema>;
export const totpStartSchema = z
  .object({ secret: z.string().min(16).max(64), otpauthUri: z.string().max(500) })
  .strict();
export const recoveryCodesSchema = z
  .object({ recoveryCodes: z.array(z.string().max(30)).min(1).max(20) })
  .strict();
export const authChallengeResponseSchema = z
  .object({
    token: b64.max(100).optional(),
    expiresAt: z.iso.datetime().optional(),
    sessionId: id.optional(),
    mfaRequired: z.boolean().optional(),
    mfaChallengeId: id.optional(),
    mfaToken: z.string().min(32).max(200).optional(),
  })
  .strict();
export const authResponseSchema = z.object({
  token: b64.max(100),
  expiresAt: z.iso.datetime(),
  sessionId: id.optional(),
});
export const sessionMetadataSchema = z
  .object({
    id,
    accountId: id,
    sealed: b64.max(4000),
    signature,
  })
  .strict();
export type SessionMetadata = z.infer<typeof sessionMetadataSchema>;
export const deviceRegistrationSchema = z
  .object({
    id,
    accountId: id,
    publicKey,
    sealed: b64.max(4000),
    signature,
  })
  .strict();
export type DeviceRegistration = z.infer<typeof deviceRegistrationSchema>;
export const deviceViewSchema = deviceRegistrationSchema
  .extend({
    createdAt: z.iso.datetime(),
    revokedAt: z.iso.datetime().nullable(),
  })
  .strict();
export const deviceListSchema = z.object({ devices: z.array(deviceViewSchema).max(100) }).strict();
export const deviceStatusSchema = z
  .object({ registered: z.boolean(), revoked: z.boolean() })
  .strict();
export const sessionSchema = z
  .object({
    id,
    createdAt: z.iso.datetime().nullable(),
    lastUsedAt: z.iso.datetime().nullable(),
    expiresAt: z.iso.datetime(),
    current: z.boolean(),
    metadata: sessionMetadataSchema.nullable(),
  })
  .strict();
export const sessionsSchema = z
  .object({ sessions: z.array(sessionSchema).max(200), total: z.number().int().nonnegative() })
  .strict();
export const roleSchema = z.enum(['owner', 'editor', 'viewer']);
export type Role = z.infer<typeof roleSchema>;
export const envelopeSchema = z
  .object({
    vaultId: id,
    epoch: z.number().int().positive(),
    senderId: id,
    recipientId: id,
    sealed: b64.max(1000),
    signature,
  })
  .strict();
export type Envelope = z.infer<typeof envelopeSchema>;
export const memberSchema = z.object({ user: publicIdentitySchema, role: roleSchema });
export const vaultSchema = z.object({
  id,
  epoch: z.number().int().positive(),
  metadata: cipherSchema,
  envelope: envelopeSchema,
  members: z.array(memberSchema).max(100),
});
export type Vault = z.infer<typeof vaultSchema>;
export const createVaultSchema = z
  .object({ id, metadata: cipherSchema, envelope: envelopeSchema })
  .strict();
export const fieldSchema = z
  .object({
    id: z.string().min(1).max(100),
    label: z.string().min(1).max(100),
    type: z.enum(['text', 'secret', 'date', 'url', 'email', 'multiline']),
    value: z.string().max(100_000),
  })
  .strict();
export type Field = z.infer<typeof fieldSchema>;
export const attachmentMetaSchema = z
  .object({
    id,
    name: z.string().min(1).max(255),
    mime: z.string().max(200),
    size: z
      .number()
      .int()
      .min(0)
      .max(5 * 1024 * 1024),
  })
  .strict();
export type AttachmentMeta = z.infer<typeof attachmentMetaSchema>;
export const totpSchema = z
  .object({
    secret: z
      .string()
      .min(16)
      .max(1024)
      .regex(/^[A-Z2-7]+$/),
    issuer: z.string().max(200),
    account: z.string().max(200),
    algorithm: z.enum(['SHA1', 'SHA256', 'SHA512']),
    digits: z.union([z.literal(6), z.literal(8)]),
    period: z.number().int().min(1).max(300),
  })
  .strict();
export type Totp = z.infer<typeof totpSchema>;
export const passkeySchema = z
  .object({
    credentialId: b64.max(2000),
    rpId: z.string().min(1).max(253),
    userName: z.string().max(200),
    userDisplayName: z.string().max(200),
    state: z.string().min(1).max(20000),
  })
  .strict();
export type WebsitePasskey = z.infer<typeof passkeySchema>;
export const itemSchema = z
  .object({
    id,
    kind: z.enum(['login', 'note', 'passport', 'document']),
    title: z.string().min(1).max(200),
    fields: z.array(fieldSchema).max(100),
    notes: z.string().max(100_000),
    attachments: z.array(attachmentMetaSchema).max(20),
    favorite: z.boolean(),
    tags: tagsSchema.optional(),
    archivedAt: z.iso.datetime().optional(),
    trashedAt: z.iso.datetime().optional(),
    updatedAt: z.iso.datetime(),
    totp: totpSchema.optional(),
    passkeys: z.array(passkeySchema).max(20).optional(),
  })
  .strict();
export type Item = z.infer<typeof itemSchema>;
export const recordSchema = z
  .object({
    id,
    vaultId: id,
    epoch: z.number().int().positive(),
    revision: z.number().int().positive(),
    payload: cipherSchema,
    authorId: id,
    revokeGrants: z.literal(true).optional(),
    signature,
  })
  .strict();
export type EncryptedRecord = z.infer<typeof recordSchema>;
export const itemHistorySchema = z
  .object({
    history: z
      .array(z.object({ record: recordSchema, supersededAt: z.iso.datetime() }).strict())
      .max(50),
  })
  .strict();
export const blobSchema = z.object({ id, itemId: id, payload: cipherSchema }).strict();
export type EncryptedBlob = z.infer<typeof blobSchema>;
export const shareLinkCreateSchema = z
  .object({
    id,
    vaultId: id,
    itemId: id,
    ciphertext: cipherSchema,
    expiresAt: z.iso.datetime().optional(),
    maxViews: z.number().int().positive().max(1000).optional(),
  })
  .strict();
export const shareLinkViewSchema = z
  .object({
    id,
    vaultId: id,
    itemId: id,
    views: z.number().int().nonnegative(),
    maxViews: z.number().int().positive().max(1000).optional(),
    expiresAt: z.iso.datetime().optional(),
    revokedAt: z.iso.datetime().nullable().optional(),
    createdAt: z.iso.datetime().optional(),
  })
  .strict();
export type ShareLinkView = z.infer<typeof shareLinkViewSchema>;
export const shareLinkListSchema = z
  .object({ links: z.array(shareLinkViewSchema).max(100) })
  .strict();
export const shareLinkFetchSchema = z
  .object({
    ciphertext: cipherSchema,
    expiresAt: z.iso.datetime().optional(),
    views: z.number().int().nonnegative(),
  })
  .strict();
export const itemSaveSchema = z
  .object({
    record: recordSchema,
    blobs: z.array(blobSchema).max(20),
    attachmentIds: z.array(id).max(20),
  })
  .strict();
export const vaultSnapshotSchema = vaultSchema.extend({ records: z.array(recordSchema) });
export type VaultSnapshot = z.infer<typeof vaultSnapshotSchema>;
export const shareSchema = z
  .object({ envelope: envelopeSchema, role: z.enum(['editor', 'viewer']) })
  .strict();
export const rotateSchema = z
  .object({
    epoch: z.number().int().positive(),
    metadata: cipherSchema,
    envelopes: z.array(envelopeSchema).min(1).max(100),
    records: z.array(recordSchema),
    blobs: z.array(blobSchema),
  })
  .strict();
export const grantSchema = z
  .object({
    id,
    agentId: id,
    vaultId: id,
    itemId: id,
    issuerId: id,
    itemRevision: z.number().int().positive().optional(),
    expiresAt: z.iso.datetime(),
    sealed: b64.max(1_500_000),
    signature,
  })
  .strict();
export type Grant = z.infer<typeof grantSchema>;
export const agentSchema = z
  .object({ id, name: z.string().min(1).max(100), boxKey: publicKey })
  .strict();
export type Agent = z.infer<typeof agentSchema>;
export const encryptedAgentSchema = z
  .object({ id, ownerId: id, boxKey: publicKey, sealed: b64.max(4000), signature })
  .strict();
export type EncryptedAgent = z.infer<typeof encryptedAgentSchema>;
export const agentConfigurationSchema = agentSchema.extend({
  apiUrl: z.url(),
  token: b64.max(100),
  privateKey: b64.max(100),
  issuer: publicIdentitySchema,
});
export type AgentConfiguration = z.infer<typeof agentConfigurationSchema>;
export const grantContentsSchema = z
  .object({
    item: itemSchema,
    operations: z.array(z.enum(['environment', 'http'])).min(1),
    allowedOrigins: z.array(z.url()).max(20),
  })
  .strict();
export type GrantContents = z.infer<typeof grantContentsSchema>;
export const bundleSchema = z.object({
  profile: profileSchema,
  vaults: z.array(vaultSnapshotSchema),
});
export type Bundle = z.infer<typeof bundleSchema>;
export const deviceUnlockPayloadSchema = z
  .object({ apiUrl: z.string(), identity: z.string().max(20000) })
  .strict();

export const templates: Record<Item['kind'], { label: string; fields: Omit<Field, 'value'>[] }> = {
  login: {
    label: 'Login',
    fields: [
      { id: 'username', label: 'Username', type: 'email' },
      { id: 'password', label: 'Password', type: 'secret' },
      { id: 'website', label: 'Website', type: 'url' },
    ],
  },
  note: { label: 'Secure note', fields: [] },
  passport: {
    label: 'Passport',
    fields: [
      { id: 'name', label: 'Full name', type: 'text' },
      { id: 'number', label: 'Passport number', type: 'secret' },
      { id: 'nationality', label: 'Nationality', type: 'text' },
      { id: 'birth', label: 'Date of birth', type: 'date' },
      { id: 'issued', label: 'Issue date', type: 'date' },
      { id: 'expires', label: 'Expiry date', type: 'date' },
      { id: 'authority', label: 'Issuing authority', type: 'text' },
    ],
  },
  document: {
    label: 'Custom document',
    fields: [{ id: 'number', label: 'Document number', type: 'secret' }],
  },
};
