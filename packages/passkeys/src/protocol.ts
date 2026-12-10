import { b64 } from '@dovo/core/schemas';
import { z } from 'zod';

const descriptor = z
  .object({
    id: b64.max(2000),
    type: z.literal('public-key'),
    transports: z.array(z.enum(['usb', 'nfc', 'ble', 'internal', 'hybrid'])).optional(),
  })
  .strict();
export const createOptionsSchema = z
  .object({
    challenge: b64.min(22).max(1400),
    rp: z.object({ id: z.string().max(253).optional(), name: z.string().min(1).max(200) }).strict(),
    user: z
      .object({ id: b64.max(86), name: z.string().max(200), displayName: z.string().max(200) })
      .strict(),
    pubKeyCredParams: z
      .array(z.object({ type: z.literal('public-key'), alg: z.number().int() }).strict())
      .min(1)
      .max(30),
    timeout: z.number().nonnegative().optional(),
    excludeCredentials: z.array(descriptor).max(100).optional(),
    authenticatorSelection: z
      .object({
        authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
        residentKey: z.enum(['discouraged', 'preferred', 'required']).optional(),
        requireResidentKey: z.boolean().optional(),
        userVerification: z.enum(['discouraged', 'preferred', 'required']).optional(),
      })
      .strict()
      .optional(),
    attestation: z.enum(['none', 'indirect', 'direct']).optional(),
    extensions: z
      .object({
        credProps: z.boolean().optional(),
        enforceCredentialProtectionPolicy: z.literal(false).optional(),
      })
      .strict()
      .optional(),
    hints: z.array(z.string()).max(10).optional(),
  })
  .strict();
export const getOptionsSchema = z
  .object({
    challenge: b64.min(22).max(1400),
    rpId: z.string().max(253).optional(),
    timeout: z.number().nonnegative().optional(),
    allowCredentials: z.array(descriptor).max(100).optional(),
    userVerification: z.enum(['discouraged', 'preferred', 'required']).optional(),
    extensions: z
      .object({
        // Chrome's JSON parser includes disabled registration-only defaults on get().
        credProps: z.literal(false).optional(),
        enforceCredentialProtectionPolicy: z.literal(false).optional(),
      })
      .strict()
      .optional(),
    hints: z.array(z.string()).max(10).optional(),
  })
  .strict();
export type CreateOptions = z.infer<typeof createOptionsSchema>;
export type GetOptions = z.infer<typeof getOptionsSchema>;
export const operationSchema = z.discriminatedUnion('operation', [
  z.object({ operation: z.literal('create'), options: createOptionsSchema }).strict(),
  z.object({ operation: z.literal('get'), options: getOptionsSchema }).strict(),
]);
export type PasskeyOperation = z.infer<typeof operationSchema>;

const common = {
  id: b64.max(2000),
  rawId: b64.max(2000),
  type: z.literal('public-key'),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).nullable().optional(),
  clientExtensionResults: z
    .object({ credProps: z.object({ rk: z.boolean() }).optional() })
    .strict(),
};
export const registrationCredentialSchema = z
  .object({
    ...common,
    response: z
      .object({
        clientDataJSON: b64.max(10000),
        attestationObject: b64.max(20000),
        authenticatorData: b64.max(10000).optional(),
        publicKey: b64.max(10000).optional(),
        publicKeyAlgorithm: z.number().int().optional(),
        transports: z.array(z.string()).optional(),
      })
      .strict(),
  })
  .strict();
export const authenticationCredentialSchema = z
  .object({
    ...common,
    response: z
      .object({
        clientDataJSON: b64.max(10000),
        authenticatorData: b64.max(10000),
        signature: b64.max(10000),
        userHandle: b64.max(1000).nullable().optional(),
      })
      .strict(),
  })
  .strict();
export const credentialSchema = z.union([
  registrationCredentialSchema,
  authenticationCredentialSchema,
]);
export type CredentialJson = z.infer<typeof credentialSchema>;
