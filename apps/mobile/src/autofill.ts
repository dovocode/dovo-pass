import { NativeModules } from 'react-native';
import { z } from 'zod';
import { nativeCredentialsSchema, type NativeCredentials } from '@dovo/core';
interface NativeAutofill {
  save(value: string, expected: string): Promise<void>;
  clear(): Promise<void>;
  beginRefresh(): Promise<unknown>;
  status(): Promise<unknown>;
  openSettings(kind: 'passwords' | 'credentials'): Promise<void>;
}
const statusSchema = z.object({
  passwordsEnabled: z.boolean(),
  passkeysEnabled: z.boolean(),
  passkeysAvailable: z.boolean(),
  configured: z.boolean(),
});
export type AutofillStatus = z.infer<typeof statusSchema>;
function module(): NativeAutofill {
  const parsed = z
    .object({
      save: z.custom<NativeAutofill['save']>((v) => typeof v === 'function'),
      clear: z.custom<NativeAutofill['clear']>((v) => typeof v === 'function'),
      beginRefresh: z.custom<NativeAutofill['beginRefresh']>((v) => typeof v === 'function'),
      status: z.custom<NativeAutofill['status']>((v) => typeof v === 'function'),
      openSettings: z.custom<NativeAutofill['openSettings']>((v) => typeof v === 'function'),
    })
    .safeParse(NativeModules.DovoAutofill);
  if (!parsed.success) throw new Error('Install a native Dovo Pass build to use system autofill.');
  return parsed.data;
}
export const Autofill = {
  save: (credentials: NativeCredentials, expected: string) => {
    const value = JSON.stringify(nativeCredentialsSchema.parse(credentials));
    if (new TextEncoder().encode(value).byteLength > 4 * 1024 * 1024)
      throw new Error('The system credential snapshot exceeds 4 MiB.');
    return module().save(value, expected);
  },
  clear: () => module().clear(),
  beginRefresh: async () => z.string().parse(await module().beginRefresh()),
  status: async () => statusSchema.parse(await module().status()),
  openSettings: (kind: 'passwords' | 'credentials') => module().openSettings(kind),
};
