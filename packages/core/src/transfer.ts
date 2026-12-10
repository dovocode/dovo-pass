import Papa from 'papaparse';
import { z } from 'zod';
import {
  blobSchema,
  bundleSchema,
  itemSchema,
  itemSaveSchema,
  signature,
  type Item,
  type EncryptedBlob,
  type PublicIdentity,
} from './schemas';
import {
  ready,
  unlockAccount,
  unwrapVaultKey,
  decrypt,
  attachmentContext,
  uuid,
  wipe,
  canonical,
  verifyValue,
} from './crypto';
import { decryptVault } from './vault';
import { parseTotpSetup } from './otp';
import { isActiveItem } from './collections';

export const MAX_IMPORT_BYTES = 64 * 1024 * 1024;
export const MAX_IMPORT_ITEMS = 10_000;
export const importFormats = ['dovo-backup', '1password-csv', 'proton-csv', 'browser-csv'] as const;
export type ImportFormat = (typeof importFormats)[number];
export const importFormatLabels: Record<ImportFormat, string> = {
  'dovo-backup': 'Dovo Pass encrypted backup',
  '1password-csv': '1Password CSV',
  'proton-csv': 'Proton Pass CSV',
  'browser-csv': 'Browser CSV',
};
export interface ImportEntry {
  item: Item;
  attachments: { id: string; bytes: Uint8Array }[];
}
export interface ImportPlan {
  format: ImportFormat;
  entries: ImportEntry[];
  warnings: string[];
}
export function disposeImport(plan: ImportPlan): void {
  for (const entry of plan.entries)
    for (const attachment of entry.attachments) wipe(attachment.bytes);
  plan.entries.length = 0;
}
export function validateImportSize(value: string): void {
  if (
    value.length > MAX_IMPORT_BYTES ||
    new TextEncoder().encode(value).byteLength > MAX_IMPORT_BYTES
  )
    throw new Error('Import files must be at most 64 MiB.');
}
// Round-trip validation also works with React Native's TextDecoder polyfill,
// which does not implement the fatal option. Never silently alter imported secrets.
export function decodeImportFile(bytes: Uint8Array): string {
  if (bytes.length > MAX_IMPORT_BYTES) throw new Error('Import files must be at most 64 MiB.');
  const content =
    bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? bytes.subarray(3) : bytes;
  const value = new TextDecoder().decode(content),
    encoded = new TextEncoder().encode(value);
  try {
    if (encoded.length !== content.length || encoded.some((byte, index) => byte !== content[index]))
      throw new Error('Import files must use valid UTF-8.');
    return value;
  } finally {
    wipe(encoded);
  }
}
const legacyBackupSchema = z
  .object({
    format: z.literal('dovo-pass-backup-v1'),
    apiUrl: z.url(),
    bundle: bundleSchema,
    pending: z.array(itemSaveSchema).max(MAX_IMPORT_ITEMS),
    blobs: z.record(z.string(), blobSchema),
  })
  .strict();

const backupSchema = z.discriminatedUnion('format', [
  legacyBackupSchema,
  legacyBackupSchema.extend({ format: z.literal('dovo-pass-backup-v2'), signature }),
]);

async function backup(value: string, password: string, secretKey: string): Promise<ImportPlan> {
  let json: unknown;
  try {
    json = JSON.parse(value);
  } catch {
    throw new Error('The backup is not valid JSON.');
  }
  const parsed = backupSchema.safeParse(json);
  if (!parsed.success) throw new Error('This is not a supported Dovo Pass encrypted backup.');
  await ready;
  let identity;
  try {
    identity = unlockAccount(parsed.data.bundle.profile, password, secretKey);
  } catch {
    throw new Error(
      'The backup password or Secret Key is incorrect, or its account identity was modified.',
    );
  }
  const plan: ImportPlan = {
    format: 'dovo-backup',
    entries: [],
    warnings: [
      'Restores copies into the selected vault. Original sharing, account settings and agent grants are not restored.',
    ],
  };
  const temporary: Uint8Array[] = [];
  try {
    const data = parsed.data,
      blobs = new Map<string, EncryptedBlob>();
    if (data.format === 'dovo-pass-backup-v2') {
      const { signature, ...manifest } = data;
      if (!verifyValue('backup-manifest', manifest, signature, identity.public.signKey))
        throw new Error('The backup manifest signature is invalid. Its contents were modified.');
    } else {
      plan.warnings.push(
        'This legacy backup has no signed manifest. Removal of whole items or vaults cannot be detected.',
      );
    }
    for (const [id, blob] of Object.entries(data.blobs)) {
      if (blob.id !== id) throw new Error('An encrypted backup file has a substituted identity.');
      blobs.set(id, blob);
    }
    const records = new Map(
      data.bundle.vaults.flatMap((v) => v.records.map((r) => [r.id, r] as const)),
    );
    const pendingIds = new Set<string>();
    for (const draft of data.pending) {
      const record = records.get(draft.record.id);
      if (
        !record ||
        pendingIds.has(draft.record.id) ||
        canonical(record) !== canonical(draft.record)
      )
        throw new Error('The backup contains an inconsistent local draft.');
      pendingIds.add(draft.record.id);
      for (const blob of draft.blobs) {
        const existing = blobs.get(blob.id);
        if (
          blob.itemId !== draft.record.id ||
          !draft.attachmentIds.includes(blob.id) ||
          (existing && canonical(existing) !== canonical(blob))
        )
          throw new Error('The backup contains an inconsistent draft attachment.');
        blobs.set(blob.id, blob);
      }
    }
    const vaultIds = new Set<string>(),
      itemIds = new Set<string>(),
      attachmentIds = new Set<string>();
    const known = new Map<string, PublicIdentity>([[identity.public.id, identity.public]]);
    let totalBytes = 0;
    for (const vault of data.bundle.vaults) {
      if (
        vaultIds.has(vault.id) ||
        vault.envelope.vaultId !== vault.id ||
        vault.envelope.epoch !== vault.epoch
      )
        throw new Error('The backup contains an invalid vault identity or key version.');
      vaultIds.add(vault.id);
      for (const member of vault.members) {
        const old = known.get(member.user.id);
        if (old && (old.boxKey !== member.user.boxKey || old.signKey !== member.user.signKey))
          throw new Error('The backup contains conflicting member identities.');
        known.set(member.user.id, member.user);
      }
      const sender = vault.members.find((m) => m.user.id === vault.envelope.senderId)?.user;
      if (!sender) throw new Error('The backup key sender is not a vault member.');
      const key = unwrapVaultKey(vault.envelope, sender, identity);
      try {
        const view = decryptVault(vault, key, data.bundle.profile);
        for (const original of view.items) {
          if (itemIds.has(original.id))
            throw new Error('The backup contains a duplicate item identity.');
          itemIds.add(original.id);
          if (itemIds.size > MAX_IMPORT_ITEMS)
            throw new Error('Import at most 10,000 items at a time.');
          const attachments: ImportEntry['attachments'] = [];
          const metas: Item['attachments'] = [];
          for (const meta of original.attachments) {
            if (attachmentIds.has(meta.id))
              throw new Error('The backup contains duplicate attachment identities.');
            attachmentIds.add(meta.id);
            const blob = blobs.get(meta.id);
            if (!blob || blob.itemId !== original.id)
              throw new Error('An attachment is missing or belongs to another item.');
            const bytes = decrypt(
              blob.payload,
              key,
              attachmentContext(vault.id, original.id, meta.id, vault.epoch),
            );
            temporary.push(bytes);
            if (bytes.length !== meta.size) throw new Error('An attachment has an incorrect size.');
            totalBytes += bytes.length;
            if (totalBytes > MAX_IMPORT_BYTES)
              throw new Error('Decrypted attachments exceed the 64 MiB import limit.');
            const id = uuid();
            metas.push({ ...meta, id });
            attachments.push({ id, bytes });
          }
          plan.entries.push({ item: { ...original, id: uuid(), attachments: metas }, attachments });
        }
      } finally {
        wipe(key);
      }
    }
    if (!plan.entries.length) throw new Error('The backup contains no items.');
    if (plan.entries.some((e) => !isActiveItem(e.item)))
      plan.warnings.push(
        'Archived and trashed items keep their state. Look in Archive or Trash after restoring.',
      );
    return plan;
  } catch (error) {
    for (const bytes of temporary) wipe(bytes);
    disposeImport(plan);
    throw error;
  } finally {
    wipe(identity.boxPrivate);
    wipe(identity.signPrivate);
  }
}
const normalizeHeader = (value: string) =>
  value
    .trim()
    .toLowerCase()
    .replace(/[\s_-]/g, '');
function csv(value: string, format: Exclude<ImportFormat, 'dovo-backup'>): ImportPlan {
  const plan: ImportPlan = {
    format,
    entries: [],
    warnings: [
      'CSV cannot transfer attachments or website passkey keys. Keep your original export until migration is verified.',
    ],
  };
  let headers: string[] | undefined,
    labels: string[] = [],
    rowNumber = 0,
    custom = false;
  const consumed = new Set([
    'title',
    'name',
    'url',
    'urls',
    'website',
    'username',
    'email',
    'password',
    'notes',
    'note',
    'totp',
    'otpauth',
    'favorite',
    'type',
  ]);
  Papa.parse<string[]>(value, {
    delimiter: ',',
    skipEmptyLines: 'greedy',
    step(result, parser) {
      rowNumber++;
      const fail = (message: string): never => {
        parser.abort();
        throw new Error(`CSV row ${rowNumber}: ${message}`);
      };
      if (result.errors.length) fail('malformed CSV. No items were imported.');
      const row = result.data;
      if (rowNumber === 1 && row[0]) row[0] = row[0].replace(/^\uFEFF/, '');
      if (!headers) {
        headers = row.map(normalizeHeader);
        labels = row.map((v) => v.trim());
        if (new Set(headers).size !== headers.length || headers.some((h) => !h))
          fail('column names must be unique and nonempty.');
        const title = headers.includes('title') || headers.includes('name');
        const login = headers.includes('username') || headers.includes('email');
        if (
          !title ||
          !headers.includes('password') ||
          !login ||
          !headers.some((h) => ['url', 'urls', 'website'].includes(h))
        )
          fail('expected name/title, URL, username/email and password columns.');
        if (format === 'proton-csv' && !headers.includes('type'))
          fail('expected a Proton Pass type column.');
        return;
      }
      if (row.length !== headers.length) fail('column count does not match the header.');
      if (plan.entries.length >= MAX_IMPORT_ITEMS) fail('import at most 10,000 items at a time.');
      const values = new Map(headers.map((h, i) => [h, row[i] ?? '']));
      const get = (...keys: string[]) =>
        keys.map((k) => values.get(k)).find((v) => v !== undefined && v !== '') ?? '';
      const type = get('type').toLowerCase();
      const kind = type === 'note' ? 'note' : type && type !== 'login' ? 'document' : 'login';
      const title = get('title', 'name') || 'Imported item';
      const fields: Item['fields'] = [];
      function field(
        id: string,
        label: string,
        value: string,
        type: Item['fields'][number]['type'],
      ) {
        if (value) fields.push({ id, label, type, value });
      }
      field('username', 'Username', get('username', 'email'), 'text');
      if (get('email') && get('username') && get('email') !== get('username'))
        field('email', 'Email', get('email'), 'email');
      field('password', 'Password', get('password'), 'secret');
      const urls = get('urls') || get('url', 'website');
      // Proton's legacy URL column contains only default matches, separated by
      // comma-space. Keep its structured autofillUrls/modes as secret custom data;
      // never activate exact/never entries as Dovo autofill URLs.
      const websites =
        format === 'proton-csv' || get('urls')
          ? urls
              .split(', ')
              .map((v) => v.trim())
              .filter(Boolean)
          : urls
            ? [urls]
            : [];
      websites.forEach((url, i) =>
        field(
          i === 0 ? 'website' : `website-${i}`,
          i === 0 ? 'Website' : `Website ${i + 1}`,
          url,
          'url',
        ),
      );
      if (kind === 'document') {
        field('source-type', 'Imported type', get('type'), 'text');
        custom = true;
      }
      for (const [i, header] of headers.entries()) {
        if (consumed.has(header) || !row[i]) continue;
        field(`imported-${i}`, labels[i]!, row[i]!, 'secret');
        custom = true;
      }
      let totp: Item['totp'];
      const setup = get('totp', 'otpauth');
      if (setup) {
        try {
          totp = parseTotpSetup(setup);
        } catch {
          fail('invalid or unsupported OTP setup. Fix the source or choose another export.');
        }
      }
      const parsed = itemSchema.safeParse({
        id: uuid(),
        kind,
        title,
        fields,
        notes: get('notes', 'note'),
        attachments: [],
        favorite: ['true', '1', 'yes'].includes(get('favorite').toLowerCase()),
        updatedAt: new Date().toISOString(),
        ...(totp ? { totp } : {}),
      });
      if (!parsed.success)
        fail('item exceeds supported field/title limits. No data was truncated.');
      else plan.entries.push({ item: parsed.data, attachments: [] });
    },
  });
  if (!headers || !plan.entries.length) throw new Error('The CSV contains no items.');
  if (custom)
    plan.warnings.push(
      'Source tags, archive flags, timestamps and unsupported item details are retained as custom fields; their original behaviors are not applied.',
    );
  return plan;
}
export async function prepareImport(
  format: ImportFormat,
  value: string,
  credentials?: { password: string; secretKey: string },
): Promise<ImportPlan> {
  validateImportSize(value);
  if (format === 'dovo-backup') {
    if (!credentials) throw new Error('Enter the original backup account password and Secret Key.');
    return backup(value, credentials.password, credentials.secretKey);
  }
  return csv(value, format);
}
