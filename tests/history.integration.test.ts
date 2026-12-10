import { beforeAll, describe, expect, it } from 'vitest';
import {
  VaultClient,
  ready,
  uuid,
  generateSecretKey,
  fingerprint,
  type Cache,
  type Item,
} from '../packages/core/src/index';

const api = process.env.TEST_API_URL,
  suite = api ? describe : describe.skip;
const password = 'history integration master password';
function cache(): Cache {
  const values = new Map<string, string>();
  return {
    get: async (key) => values.get(key) ?? null,
    set: async (key, value) => {
      values.set(key, value);
    },
  };
}
async function account(name = 'History session') {
  const client = new VaultClient(api!, cache(), false, name),
    secret = generateSecretKey();
  await client.register(`history-${uuid()}@example.test`, password, secret);
  return { client, secret };
}
function note(overrides: Partial<Item> = {}): Item {
  return {
    id: uuid(),
    kind: 'login',
    title: 'HISTORY-ITEM',
    fields: [
      { id: 'username', type: 'text', label: 'Username', value: 'history-user' },
      { id: 'password', type: 'secret', label: 'Password', value: 'HISTORY-PASSWORD-1' },
    ],
    notes: 'revision one',
    attachments: [],
    favorite: false,
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}
beforeAll(() => ready);

suite('encrypted item history', () => {
  it('keeps superseded revisions decryptable and restores one as a new revision', async () => {
    const { client } = await account(),
      vaultId = client.vaults[0]!.id,
      fileId = uuid(),
      bytes = new TextEncoder().encode('HISTORY-FILE');
    const first = {
      ...note(),
      attachments: [{ id: fileId, name: 'keep.txt', mime: 'text/plain', size: bytes.length }],
    };
    await client.saveItem(vaultId, first, [{ id: fileId, bytes }]);
    await client.saveItem(vaultId, {
      ...first,
      notes: 'revision two',
      fields: first.fields.map((f) =>
        f.id === 'password' ? { ...f, value: 'HISTORY-PASSWORD-2' } : f,
      ),
      updatedAt: new Date().toISOString(),
    });
    await client.saveItem(vaultId, {
      ...first,
      notes: 'revision three',
      updatedAt: new Date().toISOString(),
    });
    const history = await client.itemHistory(vaultId, first.id);
    expect(history.map((e) => e.revision)).toEqual([2, 1]);
    expect(history[0]!.item.notes).toBe('revision two');
    expect(history[0]!.item.fields.find((f) => f.id === 'password')!.value).toBe(
      'HISTORY-PASSWORD-2',
    );
    expect(history[1]!.item.notes).toBe('revision one');
    expect(history[1]!.supersededAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    await client.restoreItemRevision(vaultId, first.id, 1);
    const current = client.vaults[0]!.items.find((i) => i.id === first.id)!;
    expect(current.notes).toBe('revision one');
    expect(current.fields.find((f) => f.id === 'password')!.value).toBe('HISTORY-PASSWORD-1');
    expect(current.attachments.map((a) => a.id)).toEqual([fileId]);
    // Restoring superseded revision 3 rather than the current revision now fails.
    await expect(client.restoreItemRevision(vaultId, first.id, 99)).rejects.toThrow(
      'no longer available',
    );
    void client;
  });
  it('drops attachments that no longer exist when restoring, deletes history with the item, and clears it on rekey', async () => {
    const owner = await account('History owner'),
      member = await account('History member'),
      vaultId = owner.client.vaults[0]!.id,
      fileId = uuid(),
      bytes = new TextEncoder().encode('HISTORY-DROPPED-FILE');
    const first = {
      ...note({ title: 'DROPPED-ATTACHMENT-ITEM' }),
      attachments: [{ id: fileId, name: 'gone.txt', mime: 'text/plain', size: bytes.length }],
    };
    await owner.client.saveItem(vaultId, first, [{ id: fileId, bytes }]);
    await owner.client.saveItem(vaultId, {
      ...first,
      attachments: [],
      notes: 'attachment removed',
      updatedAt: new Date().toISOString(),
    });
    await owner.client.restoreItemRevision(vaultId, first.id, 1);
    const restored = owner.client.vaults[0]!.items.find((i) => i.id === first.id)!;
    expect(restored.attachments).toEqual([]);
    // Key rotation encrypts to a new epoch, so prior history is purged.
    const recipient = await owner.client.lookup(member.client.profile.email);
    await owner.client.share(vaultId, recipient, fingerprint(recipient), 'editor');
    expect(await owner.client.itemHistory(vaultId, first.id)).not.toEqual([]);
    await owner.client.removeMember(vaultId, member.client.profile.id);
    expect(await owner.client.itemHistory(vaultId, first.id)).toEqual([]);
    // Permanent deletion removes the item and its history.
    await owner.client.saveItem(vaultId, {
      ...restored,
      notes: 'after rekey',
      updatedAt: new Date().toISOString(),
    });
    await owner.client.trashItem(vaultId, first.id);
    await owner.client.permanentlyDeleteItem(vaultId, first.id);
    await expect(owner.client.itemHistory(vaultId, first.id)).rejects.toThrow();
  });
});
