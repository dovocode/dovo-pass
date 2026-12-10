import { beforeAll, afterEach, describe, expect, it, vi } from 'vitest';
import { Pool } from 'pg';
import {
  ready,
  VaultClient,
  generateSecretKey,
  uuid,
  encode,
  fingerprint,
  prepareImport,
  disposeImport,
  isActiveItem,
  matchesItemSearch,
  type Cache,
  type Item,
} from '../packages/core/src/index';
import { AgentBroker } from '../apps/agent/src/broker';
const api = process.env.TEST_API_URL,
  suite = api ? describe : describe.skip;
const password = 'collection lifecycle testing master password';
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
  await client.register(`lifecycle-${uuid()}@example.com`, password, secretKey);
  return { client, local, secretKey };
}
function login(): Item {
  const credentialId = new Uint8Array(16).fill(7);
  return {
    id: uuid(),
    kind: 'login',
    title: 'PRIVATE-LIFECYCLE-TITLE',
    tags: ['PRIVATE-LIFECYCLE-TAG'],
    fields: [
      { id: 'username', label: 'Username', type: 'text', value: 'private-user' },
      { id: 'password', label: 'Password', type: 'secret', value: 'PRIVATE-LIFECYCLE-PASSWORD' },
      { id: 'website', label: 'Website', type: 'url', value: 'https://login.example.com' },
    ],
    notes: 'Private lifecycle note',
    attachments: [],
    favorite: true,
    updatedAt: '2026-01-01T00:00:00.000Z',
    passkeys: [
      {
        credentialId: encode(credentialId),
        rpId: 'example.com',
        userName: 'private-user',
        userDisplayName: 'Private',
        state: JSON.stringify({
          rpId: 'example.com',
          credentialId: [...credentialId],
          userHandle: [1, 2, 3],
        }),
      },
    ],
  };
}
beforeAll(() => ready);
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
suite('credential lifecycle against central API', () => {
  it('preserves encrypted records/files through archive, trash, restore, backup and rekey; excludes hidden credentials and atomically revokes grants', async () => {
    const owner = await account(),
      member = await account();
    const vaultId = owner.client.vaults[0]!.id,
      bytes = new TextEncoder().encode('PRIVATE-LIFECYCLE-FILE'),
      fileId = uuid();
    const item = {
      ...login(),
      attachments: [
        { id: fileId, name: 'private-record.txt', mime: 'text/plain', size: bytes.length },
      ],
    };
    const recipient = await owner.client.lookup(member.client.profile.email);
    await owner.client.share(vaultId, recipient, fingerprint(recipient), 'editor');
    await owner.client.saveItem(vaultId, item, [{ id: fileId, bytes }]);
    const agent = await owner.client.createAgent('Lifecycle testing'),
      broker = new AgentBroker(agent);
    await owner.client.grant(vaultId, item.id, agent, 15, ['environment'], []);
    expect(await broker.grants()).toHaveLength(1);
    const visible = owner.client.exportNativeCredentials(vaultId, true);
    expect(visible.passwords).toHaveLength(1);
    expect(visible.passkeys).toHaveLength(1);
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
    await owner.client.archiveItem(vaultId, item.id);
    const archived = owner.client.vaults[0]!.items[0]!;
    expect(archived.archivedAt).toBeTruthy();
    expect(archived.tags).toEqual(item.tags);
    expect(owner.client.exportNativeCredentials(vaultId, true).passwords).toHaveLength(0);
    expect(owner.client.exportNativeCredentials(vaultId, true).passkeys).toHaveLength(0);
    expect(await broker.grants()).toHaveLength(0);
    await expect(
      owner.client.grant(vaultId, item.id, agent, 15, ['environment'], []),
    ).rejects.toThrow('Restore');
    await owner.client.trashItem(vaultId, item.id);
    await member.client.sync();
    const trashed = member.client.vaults.find((v) => v.id === vaultId)!.items[0]!;
    expect(trashed.trashedAt).toBeTruthy();
    expect(trashed.archivedAt).toBe(archived.archivedAt);
    await expect(owner.client.archiveItem(vaultId, item.id, false)).rejects.toThrow('trash first');
    expect(await member.client.attachment(vaultId, item.id, fileId)).toEqual(bytes);
    const exported = await owner.client.exportEncrypted(),
      plan = await prepareImport('dovo-backup', exported, { password, secretKey: owner.secretKey });
    expect(plan.entries[0]!.item.tags).toEqual(item.tags);
    expect(plan.entries[0]!.item.trashedAt).toBe(trashed.trashedAt);
    disposeImport(plan);
    await owner.client.removeMember(vaultId, recipient.id);
    expect(owner.client.vaults[0]!.items[0]!.trashedAt).toBe(trashed.trashedAt);
    expect(await owner.client.attachment(vaultId, item.id, fileId)).toEqual(bytes);
    await owner.client.restoreItem(vaultId, item.id);
    expect(owner.client.vaults[0]!.items[0]!.archivedAt).toBeTruthy();
    expect(isActiveItem(owner.client.vaults[0]!.items[0]!)).toBe(false);
    await owner.client.archiveItem(vaultId, item.id, false);
    expect(owner.client.exportNativeCredentials(vaultId, true).passwords).toHaveLength(1);
    expect(await broker.grants()).toHaveLength(0);
    expect(await owner.client.grants()).toHaveLength(0);
    const db = new Pool({
      connectionString:
        process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
    });
    try {
      const stored = (await db.query('SELECT value FROM records WHERE id=$1', [item.id])).rows;
      for (const data of [
        JSON.stringify(stored),
        wire.join(''),
        [...owner.local.values.values()].join(''),
      ])
        for (const value of [
          item.title,
          ...item.tags!,
          item.fields[1]!.value,
          'PRIVATE-LIFECYCLE-FILE',
          'archivedAt',
          'trashedAt',
        ])
          expect(data).not.toContain(value);
    } finally {
      await db.end();
      owner.client.lock();
      member.client.lock();
    }
  });
  it('queues archive/restore locally, retains pending revocation after undo and refuses offline viewer writes', async () => {
    const owner = await account(),
      viewer = await account(),
      vaultId = owner.client.vaults[0]!.id,
      item = login();
    await owner.client.saveItem(vaultId, item);
    const recipient = await owner.client.lookup(viewer.client.profile.email);
    await owner.client.share(vaultId, recipient, fingerprint(recipient), 'viewer');
    await viewer.client.sync();
    const agent = await owner.client.createAgent('Offline lifecycle'),
      broker = new AgentBroker(agent);
    await owner.client.grant(vaultId, item.id, agent, 15, ['environment'], []);
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new TypeError('offline'))),
    );
    await owner.client.archiveItem(vaultId, item.id);
    expect(owner.client.pendingCount).toBe(1);
    expect(matchesItemSearch(owner.client.vaults[0]!.items[0]!, 'private-lifecycle-tag')).toBe(
      true,
    );
    await owner.client.trashItem(vaultId, item.id);
    await owner.client.restoreItem(vaultId, item.id);
    await owner.client.archiveItem(vaultId, item.id, false);
    expect(isActiveItem(owner.client.vaults[0]!.items[0]!)).toBe(true);
    expect(owner.client.pendingCount).toBe(1);
    await expect(
      owner.client.grant(vaultId, item.id, agent, 15, ['environment'], []),
    ).rejects.toThrow('Sync');
    await expect(viewer.client.trashItem(vaultId, item.id)).rejects.toThrow('read-only');
    await expect(
      viewer.client.saveItem(vaultId, { ...item, tags: ['viewer-change'] }),
    ).rejects.toThrow('read-only');
    expect(viewer.client.pendingCount).toBe(0);
    expect([...owner.local.values.values()].join('')).not.toContain(item.tags![0]);
    vi.stubGlobal('fetch', originalFetch);
    expect(await broker.grants()).toHaveLength(1);
    await owner.client.sync();
    expect(owner.client.pendingCount).toBe(0);
    expect(await broker.grants()).toHaveLength(0);
    expect(isActiveItem(owner.client.vaults[0]!.items[0]!)).toBe(true);
    await owner.client.grant(vaultId, item.id, agent, 15, ['environment'], []);
    expect(await broker.grants()).toHaveLength(1);
    owner.client.lock();
    viewer.client.lock();
  });
  it('rejects stale grant issuance and edits and requires trash plus a current revision for permanent deletion', async () => {
    const owner = await account(),
      second = new VaultClient(api!, cache()),
      vaultId = owner.client.vaults[0]!.id,
      item = login();
    await owner.client.saveItem(vaultId, item);
    await second.login(owner.client.profile.email, password, owner.secretKey);
    const agent = await owner.client.createAgent('Stale lifecycle');
    await owner.client.trashItem(vaultId, item.id);
    await expect(second.grant(vaultId, item.id, agent, 15, ['environment'], [])).rejects.toThrow(
      'changed',
    );
    await second.sync();
    await expect(
      second.saveItem(vaultId, { ...item, notes: 'old editor draft' }, [], item),
    ).rejects.toThrow('while editing');
    const trashed = second.vaults[0]!.items[0]!;
    await owner.client.restoreItem(vaultId, item.id);
    await expect(second.permanentlyDeleteItem(vaultId, item.id)).rejects.toThrow('changed');
    await owner.client.sync();
    expect(isActiveItem(owner.client.vaults[0]!.items[0]!)).toBe(true);
    await expect(owner.client.permanentlyDeleteItem(vaultId, item.id)).rejects.toThrow('Move');
    await second.sync();
    expect(second.vaults[0]!.items[0]!.trashedAt).toBeUndefined();
    await owner.client.trashItem(vaultId, item.id);
    await owner.client.permanentlyDeleteItem(vaultId, item.id);
    await second.sync();
    expect(second.vaults[0]!.items).toHaveLength(0);
    expect(trashed.trashedAt).toBeTruthy();
    owner.client.lock();
    second.lock();
  });
  it('preserves drafts and server versions when offline lifecycle changes conflict with another client', async () => {
    const owner = await account(),
      second = new VaultClient(api!, cache()),
      vaultId = owner.client.vaults[0]!.id,
      item = login();
    await owner.client.saveItem(vaultId, item);
    await second.login(owner.client.profile.email, password, owner.secretKey);
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new TypeError('offline'))),
    );
    await second.trashItem(vaultId, item.id);
    vi.stubGlobal('fetch', originalFetch);
    await owner.client.saveItem(vaultId, { ...item, notes: 'Server edit survives' });
    await expect(second.sync()).rejects.toThrow('changed');
    expect(second.pendingCount).toBe(1);
    expect(second.vaults[0]!.items[0]!.trashedAt).toBeTruthy();
    await owner.client.sync();
    expect(owner.client.vaults[0]!.items[0]!.notes).toBe('Server edit survives');
    expect(isActiveItem(owner.client.vaults[0]!.items[0]!)).toBe(true);
    owner.client.lock();
    second.lock();
  });
  it('rejects invalid attachment mutations atomically and safely retries a lost archive acknowledgement', async () => {
    const { client } = await account(),
      vaultId = client.vaults[0]!.id,
      item = login();
    await client.saveItem(vaultId, item);
    const agent = await client.createAgent('Atomic lifecycle'),
      broker = new AgentBroker(agent);
    await client.grant(vaultId, item.id, agent, 15, ['environment'], []);
    await expect(
      client.saveItem(vaultId, {
        ...item,
        archivedAt: new Date().toISOString(),
        attachments: [{ id: uuid(), name: 'missing.txt', mime: 'text/plain', size: 1 }],
      }),
    ).rejects.toThrow('missing');
    expect(await broker.grants()).toHaveLength(1);
    await client.sync();
    expect(isActiveItem(client.vaults[0]!.items[0]!)).toBe(true);
    const originalFetch = globalThis.fetch;
    let dropped = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (...args: Parameters<typeof fetch>) => {
        const result = await originalFetch(...args);
        if (
          !dropped &&
          String(args[0]).endsWith(`/items/${item.id}`) &&
          args[1]?.method === 'PUT' &&
          result.ok
        ) {
          dropped = true;
          throw new TypeError('Lost acknowledgement');
        }
        return result;
      }),
    );
    await client.archiveItem(vaultId, item.id);
    expect(client.pendingCount).toBe(1);
    vi.stubGlobal('fetch', originalFetch);
    expect(await broker.grants()).toHaveLength(0);
    await client.sync();
    expect(client.pendingCount).toBe(0);
    expect(client.vaults[0]!.items[0]!.archivedAt).toBeTruthy();
    expect(client.vaults[0]!.items).toHaveLength(1);
    client.lock();
  });
  it('permanently deletes attachment storage only after explicit trash and current-revision confirmation', async () => {
    const { client } = await account(),
      vaultId = client.vaults[0]!.id,
      item = login(),
      fileId = uuid(),
      bytes = new Uint8Array([1, 2, 3]);
    await client.saveItem(
      vaultId,
      {
        ...item,
        attachments: [
          { id: fileId, name: 'scan.bin', mime: 'application/octet-stream', size: bytes.length },
        ],
      },
      [{ id: fileId, bytes }],
    );
    await expect(client.permanentlyDeleteItem(vaultId, item.id)).rejects.toThrow('trash');
    await client.trashItem(vaultId, item.id);
    expect(await client.attachment(vaultId, item.id, fileId)).toEqual(bytes);
    await client.permanentlyDeleteItem(vaultId, item.id);
    await expect(client.attachment(vaultId, item.id, fileId)).rejects.toThrow();
    const db = new Pool({
      connectionString:
        process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
    });
    try {
      expect((await db.query('SELECT id FROM blobs WHERE id=$1', [fileId])).rowCount).toBe(0);
    } finally {
      await db.end();
      client.lock();
    }
  });
});
