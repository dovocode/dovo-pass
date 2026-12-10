import init, { create_passkey, use_passkey, validate_rp } from '../generated/dovo_pass_passkeys';
import { passkeySchema, type WebsitePasskey } from '@dovo/core';
import { z } from 'zod';
import {
  operationSchema,
  registrationCredentialSchema,
  authenticationCredentialSchema,
  type PasskeyOperation,
  type CreateOptions,
  type GetOptions,
} from './protocol';
export * from './protocol';

let initialized: Promise<unknown> | undefined;
export function initializePasskeys(bytes?: Uint8Array): Promise<unknown> {
  return (initialized ??= init({
    module_or_path: bytes
      ? new Uint8Array(bytes).buffer
      : new URL('../generated/dovo_pass_passkeys_bg.wasm', import.meta.url),
  }));
}
export async function validateOperation(
  origin: string,
  input: unknown,
): Promise<PasskeyOperation & { rpId: string }> {
  const operation = operationSchema.parse(input);
  await initializePasskeys();
  const rpId = await validate_rp(
    origin,
    operation.operation === 'create' ? operation.options.rp.id : operation.options.rpId,
  );
  return { ...operation, rpId };
}
/** Call only after freshly verifying the user and obtaining explicit consent. */
export async function createPasskey(
  origin: string,
  options: CreateOptions,
  existing: WebsitePasskey[],
) {
  await validateOperation(origin, { operation: 'create', options });
  return z
    .object({ credential: registrationCredentialSchema, saved: passkeySchema })
    .strict()
    .parse(
      JSON.parse(
        await create_passkey(
          origin,
          JSON.stringify(options),
          `[${existing.map((p) => p.state).join(',')}]`,
        ),
      ),
    );
}
/** Call only after freshly verifying the user and obtaining explicit consent. */
export async function usePasskey(origin: string, options: GetOptions, passkey: WebsitePasskey) {
  const { rpId } = await validateOperation(origin, { operation: 'get', options });
  if (passkey.rpId !== rpId) throw new Error('This passkey belongs to another website.');
  return authenticationCredentialSchema.parse(
    JSON.parse(await use_passkey(origin, JSON.stringify(options), passkey.state)),
  );
}
