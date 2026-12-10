import Papa from 'papaparse';
import { unzipSync } from 'fflate';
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
export const importFormats = [
  'dovo-backup',
  '1password-csv',
  '1password-1pux',
  'proton-csv',
  'proton-zip',
  'browser-csv',
] as const;
export type ImportFormat = (typeof importFormats)[number];
export const importFormatLabels: Record<ImportFormat, string> = {
  'dovo-backup': 'Dovo Pass encrypted backup',
  '1password-csv': '1Password CSV',
  '1password-1pux': '1Password 1PUX',
  'proton-csv': 'Proton Pass CSV',
  'proton-zip': 'Proton Pass ZIP (JSON)',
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
function csv(
  value: string,
  format: Exclude<ImportFormat, 'dovo-backup' | '1password-1pux' | 'proton-zip'>,
): ImportPlan {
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
type PuxFieldType = Item['fields'][number]['type'];
const puxRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
const puxString = (value: unknown): string => (typeof value === 'string' ? value : '');
const puxArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
function puxDateValue(value: unknown): string | undefined {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    const date = new Date(value * 1000);
    return Number.isNaN(date.getTime()) ? undefined : date.toISOString().slice(0, 10);
  }
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}/.test(value)) return value.slice(0, 10);
  return undefined;
}
function puxFieldValue(
  raw: unknown,
): { value: string; type: PuxFieldType; totp?: string } | undefined {
  if (typeof raw === 'string') return raw ? { value: raw, type: 'text' } : undefined;
  if (typeof raw === 'number' || typeof raw === 'boolean')
    return { value: String(raw), type: 'text' };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const value = raw as Record<string, unknown>;
  if (typeof value.totp === 'string' && value.totp)
    return { value: value.totp, type: 'secret', totp: value.totp };
  const typed: [string, PuxFieldType][] = [
    ['concealed', 'secret'],
    ['string', 'text'],
    ['url', 'url'],
    ['email', 'email'],
    ['phone', 'text'],
    ['menu', 'text'],
    ['gender', 'text'],
    ['reference', 'text'],
  ];
  for (const [key, type] of typed)
    if (typeof value[key] === 'string' && value[key]) return { value: value[key] as string, type };
  const date = puxDateValue(value.date);
  if (date) return { value: date, type: 'date' };
  if (typeof value.monthYear === 'string' && value.monthYear)
    return { value: value.monthYear, type: 'text' };
  if (value.monthYear && typeof value.monthYear === 'object') {
    const monthYear = value.monthYear as Record<string, unknown>;
    if (typeof monthYear.month === 'number' && typeof monthYear.year === 'number')
      return {
        value: `${monthYear.year}-${String(monthYear.month).padStart(2, '0')}`,
        type: 'text',
      };
  }
  const parts: string[] = [];
  const collect = (entry: Record<string, unknown>, depth: number): void => {
    if (depth > 3) return;
    for (const [key, leaf] of Object.entries(entry)) {
      if (typeof leaf === 'string' && leaf) parts.push(`${key}: ${leaf}`);
      else if (typeof leaf === 'number' || typeof leaf === 'boolean')
        parts.push(`${key}: ${String(leaf)}`);
      else if (leaf && typeof leaf === 'object' && !Array.isArray(leaf))
        collect(leaf as Record<string, unknown>, depth + 1);
    }
  };
  collect(value, 0);
  return parts.length ? { value: parts.join('\n'), type: 'secret' } : undefined;
}
function puxMime(name: string): string {
  const extension = name.split('.').pop()?.toLowerCase() ?? '';
  const types: Record<string, string> = {
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    gif: 'image/gif',
    webp: 'image/webp',
    pdf: 'application/pdf',
    txt: 'text/plain',
    md: 'text/markdown',
    json: 'application/json',
    csv: 'text/csv',
    mp4: 'video/mp4',
    mp3: 'audio/mpeg',
    zip: 'application/zip',
  };
  return types[extension] ?? 'application/octet-stream';
}
function onePux(bytes: Uint8Array): ImportPlan {
  const plan: ImportPlan = {
    format: '1password-1pux',
    entries: [],
    warnings: [
      '1PUX document attachments up to 5 MiB each are imported; larger files are skipped. Password history is appended to notes. Keep your original export until migration is verified.',
    ],
  };
  let files: Record<string, Uint8Array>,
    fileCount = 0,
    skippedFiles = 0;
  try {
    files = unzipSync(bytes, {
      filter(file) {
        if (file.name === 'export.data') {
          if (file.originalSize > MAX_IMPORT_BYTES) throw new Error('export.data is too large.');
          return true;
        }
        if (file.name.startsWith('files/')) {
          if (file.originalSize > 5 * 1024 * 1024) {
            skippedFiles++;
            return false;
          }
          if (++fileCount > 1000) throw new Error('The 1PUX file contains too many attachments.');
          return true;
        }
        return false;
      },
    });
  } catch {
    throw new Error('This is not a valid 1PUX ZIP archive. No items were imported.');
  }
  const dataBytes = files['export.data'];
  if (!dataBytes) throw new Error('This 1PUX file has no export.data. No items were imported.');
  let json: unknown;
  try {
    json = JSON.parse(decodeImportFile(dataBytes));
  } catch {
    throw new Error('The 1PUX export.data is not valid JSON. No items were imported.');
  }
  let custom = false;
  for (const account of puxArray(puxRecord(json).accounts)) {
    for (const vault of puxArray(puxRecord(account).vaults)) {
      for (const rawItem of puxArray(puxRecord(vault).items)) {
        if (plan.entries.length >= MAX_IMPORT_ITEMS)
          throw new Error('Import at most 10,000 items at a time.');
        const item = puxRecord(rawItem),
          overview = puxRecord(item.overview),
          details = puxRecord(item.details),
          fields: Item['fields'] = [],
          usedIds = new Set<string>(),
          seenText = new Set<string>();
        let totp: Item['totp'],
          hasLoginField = false;
        const addField = (id: string, label: string, value: string, type: PuxFieldType): void => {
          if (!value) return;
          const textKey = `${label}\0${value}`;
          if (seenText.has(textKey)) return;
          seenText.add(textKey);
          let candidate = id || 'field',
            suffix = 2;
          while (usedIds.has(candidate)) candidate = `${id || 'field'}-${suffix++}`;
          usedIds.add(candidate);
          fields.push({ id: candidate, label: label.slice(0, 100), type, value });
        };
        for (const rawField of puxArray(details.loginFields)) {
          const loginField = puxRecord(rawField),
            value = puxString(loginField.value);
          if (!value) continue;
          hasLoginField = true;
          const designation = puxString(loginField.designation);
          if (designation === 'username') addField('username', 'Username', value, 'email');
          else if (designation === 'password') addField('password', 'Password', value, 'secret');
          else {
            const typeCode = puxString(loginField.fieldType) || puxString(loginField.type);
            const type: PuxFieldType =
              typeCode === 'P'
                ? 'secret'
                : typeCode === 'U'
                  ? 'url'
                  : typeCode === 'E'
                    ? 'email'
                    : typeCode === 'A'
                      ? 'multiline'
                      : 'text';
            addField(
              puxString(loginField.id) || puxString(loginField.name) || 'login-field',
              puxString(loginField.name) || 'Login field',
              value,
              type,
            );
          }
        }
        const urls = [
          ...(puxString(overview.url) ? [puxString(overview.url)] : []),
          ...puxArray(overview.urls)
            .map((entry) => puxString(puxRecord(entry).url))
            .filter((url) => url && url !== puxString(overview.url)),
        ];
        urls.forEach((url, index) =>
          addField(
            index === 0 ? 'website' : `website-${index + 1}`,
            index === 0 ? 'Website' : `Website ${index + 1}`,
            url,
            'url',
          ),
        );
        let passportSection = false;
        for (const rawSection of puxArray(details.sections)) {
          const section = puxRecord(rawSection),
            sectionTitle = puxString(section.title);
          if (/passport/i.test(sectionTitle)) passportSection = true;
          for (const rawField of puxArray(section.fields)) {
            const sectionField = puxRecord(rawField),
              title = puxString(sectionField.title) || sectionTitle || 'Field';
            if (/passport/i.test(title)) passportSection = true;
            const extracted = puxFieldValue(sectionField.value);
            if (!extracted) continue;
            const wantsTotp = extracted.totp !== undefined || /one-time|totp|otp/i.test(title);
            if (wantsTotp && !totp) {
              try {
                totp = parseTotpSetup(extracted.value);
                continue;
              } catch {
                custom = true;
              }
            }
            if (extracted.totp) custom = true;
            addField(
              puxString(sectionField.id)
                .replace(/[^A-Za-z0-9_-]/g, '-')
                .slice(0, 100) || 'field',
              title,
              extracted.value,
              extracted.type,
            );
          }
        }
        const documentAttributes = puxRecord(details.documentAttributes),
          isDocument = Object.keys(documentAttributes).length > 0;
        const notes = puxString(details.notesPlain);
        const history = puxArray(details.passwordHistory)
          .map((entry) => puxRecord(entry))
          .filter((entry) => puxString(entry.value))
          .map(
            (entry) =>
              `- ${puxString(entry.value)}${
                typeof entry.time === 'number' && entry.time > 0
                  ? ` (${new Date(entry.time * 1000).toISOString()})`
                  : ''
              }`,
          );
        const updatedAt =
          typeof item.updatedAt === 'number' && item.updatedAt > 0
            ? new Date(item.updatedAt * 1000).toISOString()
            : new Date().toISOString();
        const attachments: ImportEntry['attachments'] = [],
          metas: Item['attachments'] = [];
        if (isDocument) {
          const documentId = puxString(documentAttributes.documentId),
            fileName = puxString(documentAttributes.fileName),
            entryName =
              Object.keys(files).find(
                (name) => documentId && name.startsWith(`files/${documentId}`),
              ) ??
              Object.keys(files).find(
                (name) => name.startsWith('files/') && fileName && name.endsWith(fileName),
              );
          if (entryName) {
            const fileBytes = files[entryName]!;
            if (fileBytes.length <= 5 * 1024 * 1024) {
              const id = uuid(),
                name = fileName || entryName.split('___').slice(1).join('___') || 'attachment';
              metas.push({ id, name, mime: puxMime(name), size: fileBytes.length });
              attachments.push({ id, bytes: new Uint8Array(fileBytes) });
            } else skippedFiles++;
          }
        }
        const kind: Item['kind'] = isDocument
          ? 'document'
          : passportSection
            ? 'passport'
            : hasLoginField || urls.length
              ? 'login'
              : fields.length === 0
                ? 'note'
                : 'document';
        const parsed = itemSchema.safeParse({
          id: uuid(),
          kind,
          title: puxString(overview.title) || 'Imported item',
          fields,
          notes: history.length
            ? `${notes}${notes ? '\n\n' : ''}Previous passwords (imported):\n${history.join('\n')}`
            : notes,
          attachments: metas,
          favorite: typeof item.favIndex === 'number' ? item.favIndex > 0 : false,
          tags: puxArray(overview.tags).filter((tag): tag is string => typeof tag === 'string'),
          ...(puxString(item.state) === 'archived' ? { archivedAt: updatedAt } : {}),
          updatedAt,
          ...(totp ? { totp } : {}),
        });
        if (!parsed.success)
          throw new Error(
            `1PUX item ${plan.entries.length + 1} exceeds supported limits. No items were imported.`,
          );
        plan.entries.push({ item: parsed.data, attachments });
      }
    }
  }
  if (!plan.entries.length)
    throw new Error('The 1PUX file contains no items. No items were imported.');
  if (skippedFiles)
    plan.warnings.push(`${skippedFiles} 1PUX attachment(s) exceeded 5 MiB and were skipped.`);
  if (custom)
    plan.warnings.push(
      'Unsupported 1PUX field values were preserved as secret text fields; their original behavior is not applied.',
    );
  return plan;
}
function protonZip(bytes: Uint8Array): ImportPlan {
  const plan: ImportPlan = {
    format: 'proton-zip',
    entries: [],
    warnings: [
      'Proton ZIP imports are parsed locally. Document attachments up to 5 MiB each are imported; larger files are skipped. Folder organization is not imported. Keep your original export until migration is verified.',
    ],
  };
  let files: Record<string, Uint8Array>,
    fileCount = 0,
    skippedFiles = 0,
    hasPgp = false,
    dataName = '';
  try {
    files = unzipSync(bytes, {
      filter(file) {
        if (file.name.endsWith('data.pgp')) {
          hasPgp = true;
          return false;
        }
        if (file.name.endsWith('data.json')) {
          if (file.originalSize > MAX_IMPORT_BYTES)
            throw new Error('Proton export data is too large.');
          dataName = file.name;
          return true;
        }
        if (file.name.includes('/files/') || file.name.startsWith('files/')) {
          if (file.originalSize > 5 * 1024 * 1024) {
            skippedFiles++;
            return false;
          }
          if (++fileCount > 1000)
            throw new Error('The Proton export contains too many attachments.');
          return true;
        }
        return false;
      },
    });
  } catch {
    throw new Error('This is not a valid Proton Pass ZIP archive. No items were imported.');
  }
  if (!files[dataName]) {
    if (hasPgp)
      throw new Error(
        'This Proton export is PGP-encrypted (data.pgp). Export an unencrypted ZIP from Proton Pass instead.',
      );
    throw new Error('This Proton ZIP has no data.json. No items were imported.');
  }
  let json: unknown;
  try {
    json = JSON.parse(decodeImportFile(files[dataName]!));
  } catch {
    throw new Error('The Proton data.json is not valid JSON. No items were imported.');
  }
  const vaultsRaw = puxRecord(json).vaults,
    vaultList = Array.isArray(vaultsRaw) ? vaultsRaw : Object.values(puxRecord(vaultsRaw));
  if (!vaultList.length)
    throw new Error('The Proton export has no vaults. No items were imported.');
  let custom = false,
    folders = 0,
    aliasSeen = false;
  const epochIso = (value: unknown): string => {
    if (typeof value === 'number' && value > 0) {
      const date = new Date(value * 1000);
      if (!Number.isNaN(date.getTime())) return date.toISOString();
    }
    return new Date().toISOString();
  };
  for (const vault of vaultList) {
    for (const rawItem of puxArray(puxRecord(vault).items)) {
      if (plan.entries.length >= MAX_IMPORT_ITEMS)
        throw new Error('Import at most 10,000 items at a time.');
      const raw = puxRecord(rawItem),
        data = puxRecord(raw.data),
        metadata = puxRecord(data.metadata),
        content = puxRecord(data.content),
        fields: Item['fields'] = [],
        usedIds = new Set<string>(),
        seenText = new Set<string>();
      let totp: Item['totp'];
      const addField = (id: string, label: string, value: string, type: PuxFieldType): void => {
        if (!value) return;
        const textKey = `${label}\0${value}`;
        if (seenText.has(textKey)) return;
        seenText.add(textKey);
        let candidate = id || 'field',
          suffix = 2;
        while (usedIds.has(candidate)) candidate = `${id || 'field'}-${suffix++}`;
        usedIds.add(candidate);
        fields.push({ id: candidate, label: label.slice(0, 100), type, value });
      };
      const addExtraField = (rawField: unknown, prefix = ''): void => {
        const field = puxRecord(rawField),
          fieldData = puxRecord(field.data),
          name = puxString(field.fieldName) || 'Field',
          label = prefix ? `${prefix}: ${name}` : name,
          kind = puxString(field.type);
        if (kind === 'totp') {
          const uri = puxString(fieldData.totpUri) || puxString(fieldData.totp);
          if (!totp && uri) {
            try {
              totp = parseTotpSetup(uri);
              return;
            } catch {
              custom = true;
            }
          }
          addField('field', label, uri, 'secret');
          return;
        }
        if (kind === 'timestamp') {
          const timestamp = fieldData.timestamp;
          const seconds =
            typeof timestamp === 'number'
              ? timestamp
              : typeof timestamp === 'object' && timestamp !== null
                ? Number(puxRecord(timestamp).seconds)
                : Number.NaN;
          if (Number.isFinite(seconds) && seconds > 0)
            addField('field', label, new Date(seconds * 1000).toISOString().slice(0, 10), 'date');
          return;
        }
        const value =
          puxString(fieldData.content) || puxString(fieldData.text) || puxString(field.content);
        if (value) addField('field', label, value, kind === 'hidden' ? 'secret' : 'text');
      };
      const addSections = (sections: unknown[]): void => {
        for (const rawSection of sections) {
          const section = puxRecord(rawSection),
            prefix = puxString(section.sectionName);
          for (const field of puxArray(section.sectionFields ?? section.fields))
            addExtraField(field, prefix);
        }
      };
      const addStringFields = (
        source: Record<string, unknown>,
        spec: [string, string, PuxFieldType][],
      ): void => {
        for (const [key, label, type] of spec) {
          const value = source[key];
          if (typeof value === 'string' && value) addField(key, label, value, type);
          else if (typeof value === 'number' && value) addField(key, label, String(value), type);
        }
      };
      const type = puxString(data.type);
      let kind: Item['kind'] = 'document';
      if (type === 'login') {
        kind = 'login';
        const username = puxString(content.itemUsername),
          email = puxString(content.itemEmail);
        if (username) addField('username', 'Username', username, 'text');
        if (email && email !== username)
          addField('email', 'Email', email, username ? 'email' : 'text');
        if (!username && !email) {
          // Preserve an empty login shape like CSV imports do.
        }
        addField('password', 'Password', puxString(content.password), 'secret');
        const urls = puxArray(content.urls).filter(
          (url): url is string => typeof url === 'string' && Boolean(url),
        );
        urls.forEach((url, index) =>
          addField(
            index === 0 ? 'website' : `website-${index + 1}`,
            index === 0 ? 'Website' : `Website ${index + 1}`,
            url,
            'url',
          ),
        );
        const rules = puxArray(content.autofillUrls)
          .map((entry) => puxString(puxRecord(entry).url))
          .filter(Boolean);
        if (rules.length && JSON.stringify(rules) !== JSON.stringify(urls)) {
          addField(
            'autofill-rules',
            'Proton autofill URL rules (not applied)',
            JSON.stringify(content.autofillUrls),
            'secret',
          );
          custom = true;
        }
        const totpUri = puxString(content.totpUri);
        if (totpUri) {
          try {
            totp = parseTotpSetup(totpUri);
          } catch {
            addField('totp-setup', 'TOTP setup', totpUri, 'secret');
            custom = true;
          }
        }
        if (puxArray(content.passkeys).length) {
          const passkeyText = JSON.stringify(content.passkeys);
          if (passkeyText.length <= 90_000)
            addField('proton-passkeys', 'Proton passkey data', passkeyText, 'secret');
          custom = true;
        }
      } else if (type === 'note') {
        kind = 'note';
      } else if (type === 'creditCard') {
        addStringFields(content, [
          ['cardholderName', 'Cardholder name', 'text'],
          ['number', 'Card number', 'secret'],
          ['verificationNumber', 'Verification number', 'secret'],
          ['expirationDate', 'Expiration', 'text'],
          ['pin', 'PIN', 'secret'],
        ]);
        const cardType = content.cardType;
        if (cardType && cardType !== 0 && cardType !== '0')
          addField('card-type', 'Card type', String(cardType), 'text');
      } else if (type === 'identity') {
        addStringFields(content, [
          ['fullName', 'Full name', 'text'],
          ['firstName', 'First name', 'text'],
          ['middleName', 'Middle name', 'text'],
          ['lastName', 'Last name', 'text'],
          ['email', 'Email', 'email'],
          ['phoneNumber', 'Phone', 'text'],
          ['secondPhoneNumber', 'Second phone', 'text'],
          ['birthdate', 'Birthdate', 'date'],
          ['gender', 'Gender', 'text'],
          ['organization', 'Organization', 'text'],
          ['streetAddress', 'Street address', 'multiline'],
          ['zipOrPostalCode', 'ZIP / postal code', 'text'],
          ['city', 'City', 'text'],
          ['stateOrProvince', 'State / province', 'text'],
          ['countryOrRegion', 'Country / region', 'text'],
          ['floor', 'Floor', 'text'],
          ['county', 'County', 'text'],
          ['socialSecurityNumber', 'Social security number', 'secret'],
          ['passportNumber', 'Passport number', 'secret'],
          ['licenseNumber', 'License number', 'secret'],
          ['website', 'Website', 'url'],
          ['personalWebsite', 'Personal website', 'url'],
          ['workEmail', 'Work email', 'email'],
          ['workPhoneNumber', 'Work phone', 'text'],
          ['company', 'Company', 'text'],
          ['jobTitle', 'Job title', 'text'],
          ['xHandle', 'X handle', 'text'],
          ['linkedin', 'LinkedIn', 'text'],
          ['reddit', 'Reddit', 'text'],
          ['facebook', 'Facebook', 'text'],
          ['yahoo', 'Yahoo', 'text'],
          ['instagram', 'Instagram', 'text'],
        ]);
        for (const key of [
          'extraPersonalDetails',
          'extraAddressDetails',
          'extraContactDetails',
          'extraWorkDetails',
        ])
          for (const field of puxArray(content[key])) addExtraField(field);
        addSections(puxArray(content.extraSections));
        kind =
          puxString(content.passportNumber) || puxString(content.licenseNumber)
            ? 'passport'
            : 'document';
      } else if (type === 'custom') {
        addSections(puxArray(content.sections));
      } else if (type === 'sshKey') {
        addField('public-key', 'Public key', puxString(content.publicKey), 'multiline');
        addField('private-key', 'Private key', puxString(content.privateKey), 'secret');
        addSections(puxArray(content.sections));
      } else if (type === 'wifi') {
        addField('ssid', 'SSID', puxString(content.ssid), 'text');
        addField('password', 'Password', puxString(content.password), 'secret');
        const security = content.security;
        if (security && security !== 0 && security !== '0')
          addField('security', 'Security', String(security), 'text');
        addSections(puxArray(content.sections));
      } else if (type === 'alias') {
        aliasSeen = true;
        addField('alias-email', 'Alias email', puxString(raw.aliasEmail), 'email');
      } else if (type) {
        const text = JSON.stringify(content);
        if (text && text !== '{}') addField('proton-data', 'Proton item data', text, 'secret');
        custom = true;
      }
      for (const field of puxArray(data.extraFields)) addExtraField(field);
      if (raw.folderId != null) folders++;
      const updatedAt = epochIso(raw.modifyTime),
        attachments: ImportEntry['attachments'] = [],
        metas: Item['attachments'] = [];
      for (const rawFile of puxArray(raw.files)) {
        const record = puxRecord(rawFile),
          wanted =
            typeof rawFile === 'string'
              ? rawFile
              : puxString(record.name) ||
                puxString(record.fileName) ||
                puxString(record.fileID) ||
                puxString(record.id);
        const candidates = Object.keys(files).filter(
          (name) => name.includes('/files/') || name.startsWith('files/'),
        );
        const entryName =
          candidates.find((name) => name.split('/').pop() === wanted) ??
          candidates.find((name) => wanted && name.endsWith(wanted)) ??
          candidates.find((name) => wanted && name.includes(wanted));
        if (!entryName) {
          if (wanted) skippedFiles++;
          continue;
        }
        const fileBytes = files[entryName]!,
          basename = entryName.split('/').pop() ?? 'attachment',
          id = uuid();
        metas.push({ id, name: basename, mime: puxMime(basename), size: fileBytes.length });
        attachments.push({ id, bytes: new Uint8Array(fileBytes) });
      }
      const parsed = itemSchema.safeParse({
        id: uuid(),
        kind,
        title: puxString(metadata.name) || 'Imported item',
        fields,
        notes: puxString(metadata.note),
        attachments: metas,
        favorite: raw.pinned === true,
        ...(raw.state === 2 ? { trashedAt: updatedAt } : {}),
        updatedAt,
        ...(totp ? { totp } : {}),
      });
      if (!parsed.success)
        throw new Error(
          `Proton item ${plan.entries.length + 1} exceeds supported limits. No items were imported.`,
        );
      plan.entries.push({ item: parsed.data, attachments });
    }
  }
  if (!plan.entries.length)
    throw new Error('The Proton export contains no items. No items were imported.');
  if (skippedFiles)
    plan.warnings.push(`${skippedFiles} Proton attachment(s) were skipped or missing.`);
  if (folders)
    plan.warnings.push(
      'Proton folder organization is not imported; items land in the selected vault.',
    );
  if (aliasSeen)
    plan.warnings.push(
      'Proton alias addresses are preserved as text only; forwarding stays with Proton Mail.',
    );
  if (custom)
    plan.warnings.push(
      'Unsupported Proton fields were preserved as secret text fields; their original behavior is not applied.',
    );
  return plan;
}
export async function prepareImport(
  format: ImportFormat,
  value: string | Uint8Array,
  credentials?: { password: string; secretKey: string },
): Promise<ImportPlan> {
  if (format === '1password-1pux' || format === 'proton-zip') {
    if (!(value instanceof Uint8Array))
      throw new Error(
        format === '1password-1pux'
          ? 'Select the 1PUX ZIP file to import.'
          : 'Select the Proton Pass ZIP file to import.',
      );
    if (value.length > MAX_IMPORT_BYTES) throw new Error('Import files must be at most 64 MiB.');
    return format === '1password-1pux' ? onePux(value) : protonZip(value);
  }
  if (typeof value !== 'string') throw new Error('This import format expects a text file.');
  validateImportSize(value);
  if (format === 'dovo-backup') {
    if (!credentials) throw new Error('Enter the original backup account password and Secret Key.');
    return backup(value, credentials.password, credentials.secretKey);
  }
  return csv(value, format);
}
