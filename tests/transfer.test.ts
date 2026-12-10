import { beforeAll, describe, expect, it, vi, afterEach } from 'vitest';
import { strToU8, zipSync } from 'fflate';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import {
  ready,
  createAccount,
  generateSecretKey,
  random,
  uuid,
  wrapVaultKey,
  encryptJson,
  vaultContext,
  encryptItem,
  encrypt,
  attachmentContext,
  parseTotpSetup,
  prepareImport,
  disposeImport,
  decodeImportFile,
  MAX_IMPORT_ITEMS,
  MAX_IMPORT_BYTES,
  type Item,
} from '../packages/core/src/index';
const password = 'original long master password';
let secretKey: string;
function fixture() {
  const { profile, identity } = createAccount('source@example.com', password, secretKey);
  const key = random(),
    vaultId = uuid(),
    attachmentId = uuid();
  const bytes = new TextEncoder().encode('private passport scan');
  const item: Item = {
    id: uuid(),
    kind: 'passport',
    title: 'Private passport',
    notes: 'Private travel notes',
    fields: [{ id: 'number', label: 'Passport number', type: 'secret', value: 'PRIVATE-NUMBER' }],
    attachments: [{ id: attachmentId, name: 'scan.txt', mime: 'text/plain', size: bytes.length }],
    favorite: true,
    updatedAt: '2026-01-01T00:00:00.000Z',
    totp: parseTotpSetup('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'),
    passkeys: [
      {
        credentialId: 'a'.repeat(22),
        rpId: 'example.com',
        userName: 'name',
        userDisplayName: 'Display',
        state: 'PRIVATE-KEY-MATERIAL',
      },
    ],
  };
  const record = encryptItem(item, vaultId, 1, 1, key, identity);
  const blob = {
    id: attachmentId,
    itemId: item.id,
    payload: encrypt(bytes, key, attachmentContext(vaultId, item.id, attachmentId, 1)),
  };
  const data = {
    format: 'dovo-pass-backup-v1',
    apiUrl: 'https://unreachable.example.com',
    bundle: {
      profile,
      vaults: [
        {
          id: vaultId,
          epoch: 1,
          metadata: encryptJson({ name: 'Private vault' }, key, vaultContext(vaultId, 1)),
          envelope: wrapVaultKey(vaultId, 1, key, identity.public, identity),
          members: [{ user: identity.public, role: 'owner' }],
          records: [record],
        },
      ],
    },
    pending: [{ record, blobs: [blob], attachmentIds: [blob.id] }],
    blobs: { [blob.id]: blob },
  };
  return { data, item, blob, bytes };
}
let original: ReturnType<typeof fixture>;
beforeAll(async () => {
  await ready;
  secretKey = generateSecretKey();
  original = fixture();
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});
const credentials = () => ({ password, secretKey });

describe('local migration parsing', () => {
  it('reads UTF-8, BOM, multiline quoted secrets and literal spreadsheet formulas without alteration', async () => {
    const csv =
      '\uFEFFTitle,Url,Username,Password,Notes,OTPAuth,Tags\r\n"Bank, main",https://bank.example.com,user,"a""b,=SUM(1)\nnext","こんにちは\n🌎",GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ,"personal,bank"';
    const plan = await prepareImport(
      '1password-csv',
      decodeImportFile(new TextEncoder().encode(csv)),
    );
    expect(plan.entries).toHaveLength(1);
    const item = plan.entries[0]!.item;
    expect(item.title).toBe('Bank, main');
    expect(item.fields.find((f) => f.id === 'password')?.value).toBe('a"b,=SUM(1)\nnext');
    expect(item.notes).toBe('こんにちは\n🌎');
    expect(item.totp?.secret).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    expect(item.fields.find((f) => f.label === 'Tags')).toMatchObject({
      type: 'secret',
      value: 'personal,bank',
    });
    expect(plan.warnings.join(' ')).toContain('custom fields');
    disposeImport(plan);
  });
  it('supports the mobile UTF-8 polyfill and rejects malformed bytes rather than changing a password', () => {
    const require = createRequire(new URL('../apps/mobile/package.json', import.meta.url));
    const polyfill = runInNewContext(
      readFileSync(require.resolve('fast-text-encoding'), 'utf8') +
        '; ({ TextDecoder, TextEncoder })',
      { Uint8Array, Uint16Array, ArrayBuffer },
    );
    vi.stubGlobal('TextDecoder', polyfill.TextDecoder);
    vi.stubGlobal('TextEncoder', polyfill.TextEncoder);
    expect(decodeImportFile(new TextEncoder().encode('Hello 🌎\nこんにちは'))).toBe(
      'Hello 🌎\nこんにちは',
    );
    for (const bytes of [
      [0x80],
      [0xc0, 0x80],
      [0xe0, 0x80, 0x80],
      [0xf0, 0x80, 0x80, 0x80],
      [0xff],
      [0xed, 0xa0, 0x80],
    ])
      expect(() => decodeImportFile(new Uint8Array(bytes))).toThrow('valid UTF-8');
  });
  it('reads actual Proton columns, preserves alias/card data and never enables non-default URL rules', async () => {
    const rows = [
      [
        'type',
        'name',
        'url',
        'autofillUrls',
        'email',
        'username',
        'password',
        'note',
        'totp',
        'createTime',
        'modifyTime',
        'vault',
      ],
      [
        'login',
        'Proton login',
        'https://one.example.com, https://two.example.com',
        '[{"url":"https://never.example.com","mode":2}]',
        'mail@example.com',
        'user',
        'pass',
        'notes',
        '',
        '1700000000',
        '1700000001',
        'Personal',
      ],
      ['note', 'Note', '', '', '', '', '', 'secure note', '', '', '', 'Personal'],
      [
        'creditCard',
        'Card',
        '',
        '',
        '',
        '',
        '',
        '{"number":"4111111111111111","note":"hi"}',
        '',
        '',
        '',
        'Personal',
      ],
      ['alias', 'Alias', '', '', 'alias@example.com', '', '', '', '', '', '', 'Personal'],
    ];
    const csv = rows
      .map((r) => r.map((c) => '"' + c.replaceAll('"', '""') + '"').join(','))
      .join('\n');
    const plan = await prepareImport('proton-csv', csv);
    const [login, note, card, alias] = plan.entries.map((e) => e.item);
    expect(login!.fields.filter((f) => f.type === 'url').map((f) => f.value)).toEqual([
      'https://one.example.com',
      'https://two.example.com',
    ]);
    expect(login!.fields.find((f) => f.label === 'autofillUrls')).toMatchObject({
      type: 'secret',
      value: rows[1]![3],
    });
    expect(login!.fields.find((f) => f.id === 'email')?.value).toBe('mail@example.com');
    expect(note).toMatchObject({ kind: 'note', notes: 'secure note' });
    expect(card).toMatchObject({ kind: 'document', notes: rows[3]![7] });
    expect(alias!.fields.find((f) => f.id === 'username')?.value).toBe('alias@example.com');
  });
  it('rejects invalid rows, duplicate columns, unsupported OTP and limits with errors that omit source secrets', async () => {
    const secret = 'SENSITIVE-IMPORTED-PASSWORD';
    for (const csv of [
      `name,url,username,password,password\na,https://example.com,b,${secret},c`,
      `name,url,username,password\na,https://example.com,b,"${secret}`,
      `name,url,username,password\na,https://example.com,b,${secret},extra`,
      `name,url,username,password,totp\na,https://example.com,b,${secret},INVALID`,
      `name,url,username,password\n${'n'.repeat(201)},https://example.com,b,${secret}`,
    ]) {
      const error = await prepareImport('browser-csv', csv).then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(error).toBeInstanceOf(Error);
      expect(String(error)).not.toContain(secret);
    }
    await expect(
      prepareImport(
        'browser-csv',
        'name,url,username,password\n' + 'n,https://example.com,u,p\n'.repeat(MAX_IMPORT_ITEMS + 1),
      ),
    ).rejects.toThrow('10,000');
    await expect(prepareImport('browser-csv', ' '.repeat(MAX_IMPORT_BYTES + 1))).rejects.toThrow(
      '64 MiB',
    );
  });
});
describe('encrypted backup restore', () => {
  it('decrypts records/files locally without source-server access, assigns new identities and wipes file buffers', async () => {
    const network = vi.fn(() => {
      throw new Error('No network allowed.');
    });
    vi.stubGlobal('fetch', network);
    const plan = await prepareImport('dovo-backup', JSON.stringify(original.data), credentials());
    expect(network).not.toHaveBeenCalled();
    expect(plan.warnings.join(' ')).toContain('legacy backup');
    const restored = plan.entries[0]!;
    expect(restored.item).toEqual({
      ...original.item,
      id: restored.item.id,
      attachments: [{ ...original.item.attachments[0]!, id: restored.item.attachments[0]!.id }],
    });
    expect(restored.item.id).not.toBe(original.item.id);
    expect(restored.item.attachments[0]!.id).not.toBe(original.blob.id);
    expect(restored.attachments[0]!.bytes).toEqual(original.bytes);
    const held = restored.attachments[0]!.bytes;
    disposeImport(plan);
    expect(held.every((b) => b === 0)).toBe(true);
    expect(plan.entries).toHaveLength(0);
  });
  it('rejects incorrect credentials and modified/missing/substituted records, keys, drafts or files', async () => {
    await expect(
      prepareImport('dovo-backup', JSON.stringify(original.data), {
        ...credentials(),
        password: 'wrong',
      }),
    ).rejects.toThrow('incorrect');
    await expect(
      prepareImport('dovo-backup', JSON.stringify(original.data), {
        ...credentials(),
        secretKey: generateSecretKey(),
      }),
    ).rejects.toThrow('incorrect');
    const changes: ((d: typeof original.data) => void)[] = [
      (d) => {
        d.bundle.vaults[0]!.records[0]!.signature = 'a'.repeat(86);
        d.pending = [];
      },
      (d) => {
        d.bundle.vaults[0]!.envelope.recipientId = uuid();
      },
      (d) => {
        d.bundle.vaults[0]!.epoch++;
      },
      (d) => {
        d.bundle.vaults.push(structuredClone(d.bundle.vaults[0]!));
      },
      (d) => {
        d.bundle.vaults[0]!.records.push(structuredClone(d.bundle.vaults[0]!.records[0]!));
      },
      (d) => {
        d.pending[0]!.record.revision++;
      },
      (d) => {
        d.pending[0]!.record.id = uuid();
      },
      (d) => {
        d.blobs = {};
        d.pending = [];
      },
      (d) => {
        d.blobs[original.blob.id]!.id = uuid();
      },
      (d) => {
        d.blobs[original.blob.id]!.itemId = uuid();
        d.pending = [];
      },
      (d) => {
        const blob = d.blobs[original.blob.id]!;
        blob.payload.data = (blob.payload.data[0] === 'A' ? 'B' : 'A') + blob.payload.data.slice(1);
        d.pending = [];
      },
    ];
    for (const change of changes) {
      const data = structuredClone(original.data);
      change(data);
      await expect(
        prepareImport('dovo-backup', JSON.stringify(data), credentials()),
      ).rejects.toThrow();
    }
    await expect(prepareImport('dovo-backup', '{PRIVATE-SECRET', credentials())).rejects.toThrow(
      'not valid JSON',
    );
    await expect(
      prepareImport(
        'dovo-backup',
        JSON.stringify({ ...original.data, format: 'dovo-pass-local-drafts-v1' }),
        credentials(),
      ),
    ).rejects.toThrow('not a supported');
  });
});
describe('1Password 1PUX parsing', () => {
  function pux(items: unknown[], files: Record<string, Uint8Array> = {}): Uint8Array {
    return zipSync({
      'export.attributes': strToU8(
        JSON.stringify({ version: 3, description: '1Password Unencrypted Export', createdAt: 1 }),
      ),
      'export.data': strToU8(
        JSON.stringify({
          accounts: [
            {
              attrs: { uuid: 'acct-1', email: 'wendy@example.com' },
              vaults: [{ attrs: { uuid: 'vault-1', name: 'Personal' }, items }],
            },
          ],
        }),
      ),
      ...files,
    });
  }
  it('maps logins, custom secret fields, TOTP, history, tags and document files', async () => {
    const pdf = new TextEncoder().encode('PRIVATE-PDF-BYTES');
    const plan = await prepareImport(
      '1password-1pux',
      pux(
        [
          {
            uuid: 'item-1',
            favIndex: 1,
            state: 'active',
            createdAt: 1614298956,
            updatedAt: 1635346445,
            categoryUuid: '001',
            overview: {
              title: 'Dropbox',
              url: 'https://www.dropbox.com/',
              tags: ['Work'],
            },
            details: {
              loginFields: [
                { value: 'wendy@example.com', designation: 'username', fieldType: 'E' },
                { value: 'PUX-PASSWORD-1', designation: 'password', fieldType: 'P' },
              ],
              notesPlain: 'note from 1p',
              passwordHistory: [{ value: 'PUX-OLD-PASSWORD', time: 1458322355 }],
              sections: [
                {
                  title: 'Security',
                  name: 'Section_x',
                  fields: [
                    { title: 'PIN', id: 'pin', value: { concealed: 'PUX-PIN-1234' } },
                    {
                      title: 'One-time password',
                      id: 'otp',
                      value: { totp: 'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' },
                    },
                    {
                      title: 'Recovery email',
                      id: 'remail',
                      value: { email: 'backup@example.com' },
                    },
                    { title: 'Signup date', id: 'sdate', value: { date: 1614298956 } },
                  ],
                },
              ],
            },
          },
          {
            uuid: 'item-2',
            state: 'archived',
            updatedAt: 1635346445,
            overview: { title: 'Passport scan', urls: [] },
            details: {
              documentAttributes: {
                fileName: 'scan.pdf',
                documentId: 'doc1',
                decryptedSize: pdf.length,
              },
            },
          },
          {
            uuid: 'item-3',
            overview: { title: 'Plain note' },
            details: { notesPlain: 'just a note' },
          },
        ],
        { 'files/doc1___scan.pdf': pdf },
      ),
    );
    expect(plan.entries).toHaveLength(3);
    const [login, document, note] = plan.entries;
    expect(login!.item).toMatchObject({
      kind: 'login',
      title: 'Dropbox',
      favorite: true,
      tags: ['Work'],
    });
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({ id: 'username', value: 'wendy@example.com' }),
    );
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({ id: 'password', type: 'secret', value: 'PUX-PASSWORD-1' }),
    );
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({ id: 'website', type: 'url', value: 'https://www.dropbox.com/' }),
    );
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({ label: 'PIN', type: 'secret', value: 'PUX-PIN-1234' }),
    );
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({ label: 'Signup date', type: 'date', value: '2021-02-26' }),
    );
    expect(login!.item.totp?.secret).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    expect(login!.item.notes).toContain('PUX-OLD-PASSWORD');
    expect(login!.item.archivedAt).toBeUndefined();
    expect(document!.item.kind).toBe('document');
    expect(document!.item.archivedAt).toBe('2021-10-27T14:54:05.000Z');
    expect(document!.attachments).toHaveLength(1);
    expect(document!.item.attachments[0]).toMatchObject({
      name: 'scan.pdf',
      mime: 'application/pdf',
      size: pdf.length,
    });
    expect(new TextDecoder().decode(document!.attachments[0]!.bytes)).toBe('PRIVATE-PDF-BYTES');
    expect(note!.item.kind).toBe('note');
    disposeImport(plan);
  });
  it('rejects non-ZIP input, missing export.data and oversized documents without leaking secrets', async () => {
    await expect(
      prepareImport('1password-1pux', strToU8('PUX-PASSWORD-1 not a zip')),
    ).rejects.toThrow('not a valid 1PUX ZIP');
    const noData = zipSync({ 'export.attributes': strToU8('{}') });
    await expect(prepareImport('1password-1pux', noData)).rejects.toThrow('no export.data');
    const bigFile = pux(
      [
        {
          uuid: 'item-big',
          overview: { title: 'Big doc' },
          details: {
            documentAttributes: {
              fileName: 'big.bin',
              documentId: 'big1',
              decryptedSize: 6_000_000,
            },
          },
        },
      ],
      { 'files/big1___big.bin': new Uint8Array(6 * 1024 * 1024) },
    );
    const bigPlan = await prepareImport('1password-1pux', bigFile);
    expect(bigPlan.entries).toHaveLength(1);
    expect(bigPlan.entries[0]!.attachments).toHaveLength(0);
    expect(bigPlan.warnings.join('\n')).toContain('were skipped');
    disposeImport(bigPlan);
    const stringError = await prepareImport('1password-1pux', 'PUX-PASSWORD-1 as text').catch(
      (e: unknown) => e,
    );
    expect((stringError as Error).message).toContain('ZIP file');
  });
});
describe('Proton Pass ZIP import', () => {
  it('maps logins, notes, cards and custom items with attachments', async () => {
    const pdf = new TextEncoder().encode('PROTON-PDF-BYTES');
    const plan = await prepareImport(
      'proton-zip',
      zipSync({
        'Proton Pass/data.json': strToU8(
          JSON.stringify({
            version: '5.0.0',
            vaults: {
              share1: {
                name: 'Default vault',
                items: [
                  {
                    itemId: 'i1',
                    shareId: 'share1',
                    folderId: 'f1',
                    state: 1,
                    pinned: true,
                    createTime: 1700000000,
                    modifyTime: 1700000100,
                    files: ['scan.pdf'],
                    data: {
                      type: 'login',
                      metadata: { name: 'Bank', note: 'bank note' },
                      content: {
                        itemUsername: 'proton-user',
                        itemEmail: 'proton@example.com',
                        password: 'PROTON-PASSWORD',
                        urls: ['https://bank.example.com'],
                        totpUri: 'otpauth://totp/bank?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
                        passkeys: [],
                        autofillUrls: [
                          { url: 'https://bank.example.com', mode: 1 },
                          { url: 'https://never.example.com', mode: 2 },
                        ],
                      },
                      extraFields: [
                        {
                          fieldName: 'Membership number',
                          type: 'hidden',
                          data: { content: 'PROTON-HIDDEN-1' },
                        },
                      ],
                    },
                  },
                  {
                    itemId: 'i2',
                    shareId: 'share1',
                    folderId: null,
                    state: 2,
                    pinned: false,
                    modifyTime: 1700000200,
                    files: [],
                    data: {
                      type: 'note',
                      metadata: { name: 'Trashed note', note: 'proton note body' },
                      content: {},
                      extraFields: [],
                    },
                  },
                  {
                    itemId: 'i3',
                    state: 1,
                    modifyTime: 1700000300,
                    files: [],
                    data: {
                      type: 'creditCard',
                      metadata: { name: 'My card', note: '' },
                      content: {
                        cardholderName: 'Wendy Appleseed',
                        number: '4111111111111111',
                        verificationNumber: '123',
                        expirationDate: '2030-12',
                        pin: '4321',
                      },
                      extraFields: [],
                    },
                  },
                  {
                    itemId: 'i4',
                    state: 1,
                    modifyTime: 1700000400,
                    files: [],
                    data: {
                      type: 'custom',
                      metadata: { name: 'Badge', note: '' },
                      content: {
                        sections: [
                          {
                            sectionName: 'Work',
                            sectionFields: [
                              {
                                fieldName: 'Badge ID',
                                type: 'text',
                                data: { content: 'PROTON-BADGE' },
                              },
                            ],
                          },
                        ],
                      },
                      extraFields: [],
                    },
                  },
                ],
              },
            },
          }),
        ),
        'Proton Pass/files/scan.pdf': pdf,
      }),
    );
    expect(plan.entries).toHaveLength(4);
    const [login, note, card, custom] = plan.entries;
    expect(login!.item).toMatchObject({ kind: 'login', title: 'Bank', favorite: true });
    expect(login!.item.notes).toBe('bank note');
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({ id: 'username', value: 'proton-user' }),
    );
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({ id: 'password', type: 'secret', value: 'PROTON-PASSWORD' }),
    );
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({ id: 'website', value: 'https://bank.example.com' }),
    );
    expect(login!.item.fields).toContainEqual(
      expect.objectContaining({
        label: 'Membership number',
        type: 'secret',
        value: 'PROTON-HIDDEN-1',
      }),
    );
    const rules = login!.item.fields.find((f) => f.id === 'autofill-rules');
    expect(rules?.value).toContain('never.example.com');
    expect(login!.item.totp?.secret).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    expect(login!.attachments).toHaveLength(1);
    expect(new TextDecoder().decode(login!.attachments[0]!.bytes)).toBe('PROTON-PDF-BYTES');
    expect(note!.item.kind).toBe('note');
    expect(note!.item.trashedAt).toBe('2023-11-14T22:16:40.000Z');
    expect(card!.item.fields).toContainEqual(
      expect.objectContaining({ label: 'Card number', type: 'secret', value: '4111111111111111' }),
    );
    expect(custom!.item.fields).toContainEqual(
      expect.objectContaining({ label: 'Work: Badge ID', value: 'PROTON-BADGE' }),
    );
    expect(plan.warnings.join('\n')).toContain('Folder organization is not imported');
    disposeImport(plan);
  });
  it('rejects PGP-only exports and ZIPs without data.json', async () => {
    const pgpOnly = zipSync({
      'Proton Pass/data.pgp': strToU8('PROTON-PASSWORD encrypted blob'),
    });
    const error = await prepareImport('proton-zip', pgpOnly).catch((e: unknown) => e);
    expect((error as Error).message).toContain('PGP-encrypted');
    expect((error as Error).message).not.toContain('PROTON-PASSWORD');
    await expect(
      prepareImport('proton-zip', zipSync({ 'other.txt': strToU8('x') })),
    ).rejects.toThrow('no data.json');
  });
});
