import { beforeAll, afterEach, describe, expect, it, vi } from 'vitest';
import { Pool } from 'pg';
import { strToU8, zipSync } from 'fflate';
import {
  ready,
  VaultClient,
  generateSecretKey,
  uuid,
  prepareImport,
  disposeImport,
  fingerprint,
  parseTotpSetup,
  type Cache,
  type Item,
  type ImportPlan,
} from '../packages/core/src/index';
const api = process.env.TEST_API_URL;
const suite = api ? describe : describe.skip;
const password = 'migration test long master password';
function cache(): Cache & { values: Map<string, string> } {
  const values = new Map<string, string>();
  return {
    values,
    get: async (key) => values.get(key) ?? null,
    set: async (key, value) => {
      values.set(key, value);
    },
  };
}
async function account() {
  const local = cache(),
    client = new VaultClient(api!, local),
    secretKey = generateSecretKey();
  await client.register(`migration-${uuid()}@example.com`, password, secretKey);
  return { client, local, secretKey };
}
function note(title: string): Item {
  return {
    id: uuid(),
    kind: 'note',
    title,
    notes: 'private migration notes',
    fields: [],
    attachments: [],
    favorite: false,
    updatedAt: new Date().toISOString(),
  };
}
beforeAll(() => ready);
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
suite('encrypted migration against central API', () => {
  it('restores a shared source backup into another account with files/factors intact, ciphertext-only storage and idempotent retries', async () => {
    const source = await account(),
      editor = await account(),
      destination = await account();
    const vaultId = source.client.vaults[0]!.id;
    const recipient = await source.client.lookup(editor.client.profile.email);
    await source.client.share(vaultId, recipient, fingerprint(recipient), 'editor');
    await editor.client.sync();
    const bytes = new TextEncoder().encode('PRIVATE-IMPORTED-ATTACHMENT'),
      fileId = uuid();
    const item: Item = {
      ...note('PRIVATE-IMPORTED-TITLE'),
      kind: 'login',
      fields: [
        { id: 'password', label: 'Password', type: 'secret', value: 'PRIVATE-IMPORTED-PASSWORD' },
      ],
      attachments: [
        { id: fileId, name: 'private-scan.txt', mime: 'text/plain', size: bytes.length },
      ],
      totp: parseTotpSetup('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'),
      passkeys: [
        {
          credentialId: 'b'.repeat(22),
          rpId: 'private.example.com',
          userName: 'private',
          userDisplayName: 'Private',
          state: 'PRIVATE-IMPORTED-PASSKEY',
        },
      ],
    };
    await editor.client.saveItem(vaultId, item, [{ id: fileId, bytes }]);
    await source.client.sync();
    const exported = await source.client.exportEncrypted();
    source.client.lock();
    editor.client.lock();
    const wire: string[] = [],
      originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (...args: Parameters<typeof fetch>) => {
        if (args[1]?.body) wire.push(String(args[1].body));
        const response = await originalFetch(...args);
        wire.push(await response.clone().text());
        return response;
      }),
    );
    const plan = await prepareImport('dovo-backup', exported, {
      password,
      secretKey: source.secretKey,
    });
    expect(fetch).not.toHaveBeenCalled();
    const tampered = JSON.parse(exported);
    tampered.bundle.vaults[0].records = [];
    tampered.pending = [];
    await expect(
      prepareImport('dovo-backup', JSON.stringify(tampered), {
        password,
        secretKey: source.secretKey,
      }),
    ).rejects.toThrow('manifest signature');
    const changedUrl = JSON.parse(exported);
    changedUrl.apiUrl = 'https://substituted.example.com';
    await expect(
      prepareImport('dovo-backup', JSON.stringify(changedUrl), {
        password,
        secretKey: source.secretKey,
      }),
    ).rejects.toThrow('manifest signature');
    const targetId = destination.client.vaults[0]!.id;
    expect(await destination.client.importItems(targetId, plan)).toEqual({
      imported: 1,
      skipped: 0,
      queued: 0,
    });
    expect(await destination.client.importItems(targetId, plan)).toEqual({
      imported: 0,
      skipped: 1,
      queued: 0,
    });
    const restored = destination.client.vaults[0]!.items[0]!;
    expect(restored).toEqual(plan.entries[0]!.item);
    expect(restored.id).not.toBe(item.id);
    expect(
      await destination.client.attachment(targetId, restored.id, restored.attachments[0]!.id),
    ).toEqual(bytes);
    const second = new VaultClient(api!, cache());
    await second.login(destination.client.profile.email, password, destination.secretKey);
    expect(second.vaults[0]!.items[0]).toEqual(restored);
    const db = new Pool({
      connectionString:
        process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
    });
    try {
      const stored = (await db.query('SELECT value FROM records WHERE vault_id=$1', [targetId]))
        .rows;
      for (const data of [
        wire.join(''),
        [...destination.local.values.values()].join(''),
        JSON.stringify(stored),
      ])
        for (const value of [
          item.title,
          item.notes,
          'PRIVATE-IMPORTED-PASSWORD',
          'PRIVATE-IMPORTED-ATTACHMENT',
          item.totp!.secret,
          'PRIVATE-IMPORTED-PASSKEY',
        ])
          expect(data).not.toContain(value);
    } finally {
      await db.end();
    }
    disposeImport(plan);
    destination.client.lock();
    second.lock();
  });
  it('validates the entire plan before writing, rejects viewers and prevents attachment identity collisions', async () => {
    const owner = await account(),
      viewer = await account();
    const vaultId = owner.client.vaults[0]!.id,
      recipient = await owner.client.lookup(viewer.client.profile.email);
    await owner.client.share(vaultId, recipient, fingerprint(recipient), 'viewer');
    await viewer.client.sync();
    const plan: ImportPlan = {
      format: 'browser-csv',
      entries: [
        { item: note('first'), attachments: [] },
        { item: note('second'), attachments: [] },
      ],
      warnings: [],
    };
    await expect(viewer.client.importItems(vaultId, plan)).rejects.toThrow('writable');
    plan.entries[1]!.item.attachments = [
      { id: uuid(), name: 'missing.txt', mime: 'text/plain', size: 1 },
    ];
    await expect(owner.client.importItems(vaultId, plan)).rejects.toThrow('incomplete');
    await owner.client.sync();
    expect(owner.client.vaults[0]!.items).toHaveLength(0);
    const fileId = uuid();
    for (const entry of plan.entries) {
      entry.item.attachments = [{ id: fileId, name: 'same.txt', mime: 'text/plain', size: 1 }];
      entry.attachments = [{ id: fileId, bytes: new Uint8Array([42]) }];
    }
    await expect(owner.client.importItems(vaultId, plan)).rejects.toThrow('identity changed');
    expect(owner.client.vaults[0]!.items).toHaveLength(0);
    disposeImport(plan);
    owner.client.lock();
    viewer.client.lock();
  });
  it('resumes partial imports without duplicates, rejects changed imported items and stops after lock', async () => {
    const { client } = await account(),
      vaultId = client.vaults[0]!.id;
    const plan = await prepareImport(
      'browser-csv',
      'name,url,username,password\nFirst,https://a.example.com,one,p1\nSecond,https://b.example.com,two,p2\nThird,https://c.example.com,three,p3',
    );
    const originalFetch = globalThis.fetch;
    let failed = false;
    vi.stubGlobal(
      'fetch',
      vi.fn((...args: Parameters<typeof fetch>) => {
        if (!failed && String(args[0]).endsWith(`/items/${plan.entries[1]!.item.id}`)) {
          failed = true;
          return Promise.resolve(
            Response.json({ message: 'Deliberate import interruption' }, { status: 409 }),
          );
        }
        return originalFetch(...args);
      }),
    );
    const progress: number[] = [];
    await expect(client.importItems(vaultId, plan, (done) => progress.push(done))).rejects.toThrow(
      'interruption',
    );
    expect(progress).toEqual([1]);
    expect(client.vaults[0]!.items).toHaveLength(1);
    expect(await client.importItems(vaultId, plan)).toEqual({ imported: 2, skipped: 1, queued: 0 });
    expect(client.vaults[0]!.items).toHaveLength(3);
    await client.saveItem(vaultId, { ...plan.entries[0]!.item, notes: 'edited after import' });
    await expect(client.importItems(vaultId, plan)).rejects.toThrow('changed');
    const another: ImportPlan = {
      format: 'browser-csv',
      entries: [
        { item: note('fourth'), attachments: [] },
        { item: note('fifth'), attachments: [] },
      ],
      warnings: [],
    };
    await expect(client.importItems(vaultId, another, () => client.lock())).rejects.toThrow(
      'locked',
    );
    vi.unstubAllGlobals();
    disposeImport(plan);
    disposeImport(another);
  });
  it('imports offline as ciphertext drafts and retries the same plan after reconnecting without creating duplicates', async () => {
    const { client, local } = await account(),
      vaultId = client.vaults[0]!.id;
    const plan = await prepareImport(
      'browser-csv',
      'name,url,username,password\nOffline private,https://offline.example.com,private-user,PRIVATE-OFFLINE-SECRET',
    );
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new TypeError('offline'))),
    );
    expect(await client.importItems(vaultId, plan)).toEqual({ imported: 1, skipped: 0, queued: 1 });
    expect(await client.importItems(vaultId, plan)).toEqual({ imported: 0, skipped: 1, queued: 1 });
    expect([...local.values.values()].join('')).not.toContain('PRIVATE-OFFLINE-SECRET');
    vi.stubGlobal('fetch', originalFetch);
    await client.sync();
    expect(client.pendingCount).toBe(0);
    expect(client.vaults[0]!.items).toHaveLength(1);
    disposeImport(plan);
    client.lock();
  });
  it('imports a 1PUX export with document attachments into the selected vault', async () => {
    const destination = await account(),
      vaultId = destination.client.vaults[0]!.id,
      pdf = new TextEncoder().encode('PUX-INTEGRATION-PDF'),
      wire: string[] = [];
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (...args: Parameters<typeof fetch>) => {
        if (args[1]?.body) wire.push(String(args[1].body));
        return originalFetch(...args);
      }),
    );
    const plan = await prepareImport(
      '1password-1pux',
      zipSync({
        'export.attributes': strToU8(JSON.stringify({ version: 3 })),
        'export.data': strToU8(
          JSON.stringify({
            accounts: [
              {
                attrs: { uuid: 'acct-1' },
                vaults: [
                  {
                    attrs: { uuid: 'vault-1', name: 'Personal' },
                    items: [
                      {
                        uuid: 'i1',
                        overview: { title: 'PUX-INT-LOGIN', url: 'https://example.com/' },
                        details: {
                          loginFields: [
                            { value: 'pux-user', designation: 'username' },
                            { value: 'PUX-INT-PASSWORD', designation: 'password' },
                          ],
                        },
                      },
                      {
                        uuid: 'i2',
                        overview: { title: 'PUX-INT-DOC' },
                        details: {
                          documentAttributes: {
                            fileName: 'doc.pdf',
                            documentId: 'doc9',
                            decryptedSize: pdf.length,
                          },
                        },
                      },
                    ],
                  },
                ],
              },
            ],
          }),
        ),
        'files/doc9___doc.pdf': pdf,
      }),
    );
    const outcome = await destination.client.importItems(vaultId, plan);
    vi.unstubAllGlobals();
    expect(outcome).toEqual({ imported: 2, skipped: 0, queued: 0 });
    for (const body of wire) {
      expect(body).not.toContain('PUX-INT-PASSWORD');
      expect(body).not.toContain('PUX-INTEGRATION-PDF');
    }
    const fresh = new VaultClient(api!, cache());
    await fresh.login(destination.client.profile.email, password, destination.secretKey);
    const items = fresh.vaults[0]!.items;
    expect(items.map((i) => i.title)).toEqual(
      expect.arrayContaining(['PUX-INT-LOGIN', 'PUX-INT-DOC']),
    );
    const login = items.find((i) => i.title === 'PUX-INT-LOGIN')!;
    expect(login.fields.find((f) => f.id === 'password')!.value).toBe('PUX-INT-PASSWORD');
    const document = items.find((i) => i.title === 'PUX-INT-DOC')!;
    expect(document.attachments).toHaveLength(1);
    const meta = document.attachments[0]!;
    expect(new TextDecoder().decode(await fresh.attachment(vaultId, document.id, meta.id))).toBe(
      'PUX-INTEGRATION-PDF',
    );
    disposeImport(plan);
  });
});
