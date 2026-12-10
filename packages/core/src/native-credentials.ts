import { z } from 'zod';
import { b64, id, passkeySchema, publicKey, recordSchema } from './schemas';

export const nativePasswordSchema = z
  .object({
    id,
    title: z.string().min(1).max(200),
    url: z.string().max(100_000),
    username: z.string().max(100_000),
    password: z.string().max(100_000),
    // A trusted baseline for updates in the selected writable vault only.
    record: recordSchema.optional(),
  })
  .strict();
export const nativePasskeySchema = passkeySchema
  .extend({
    itemId: id,
    vaultId: id,
    title: z.string().min(1).max(200),
    userHandle: b64.max(86),
  })
  .strict();
export const nativeCredentialsSchema = z
  .object({
    version: z.literal(2),
    id,
    passwords: z.array(nativePasswordSchema).max(10000),
    passkeys: z.array(nativePasskeySchema).max(10000),
    registration: z
      .object({
        apiUrl: z.url(),
        accountId: id,
        signKey: publicKey,
        signPrivate: b64.length(86),
        vault: z
          .object({
            id,
            name: z.string().max(100),
            epoch: z.number().int().positive(),
            key: publicKey,
          })
          .strict(),
        allowInsecure: z.boolean(),
      })
      .strict()
      .optional(),
  })
  .strict();
export type NativeCredentials = z.infer<typeof nativeCredentialsSchema>;

// Only public indexing fields are read here. The opaque private key state is
// interpreted by passkey-rs in the native provider, never by platform signing code.
export const passkeyIndexSchema = z.object({
  credentialId: z.array(z.number().int().min(0).max(255)).min(1).max(1500),
  rpId: z.string(),
  userHandle: z.array(z.number().int().min(0).max(255)).min(1).max(64),
});
