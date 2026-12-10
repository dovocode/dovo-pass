import { beforeAll, describe, expect, it } from 'vitest';
import {
  VaultClient,
  ready,
  uuid,
  generateSecretKey,
  openShareLink,
  fingerprint,
  sealShareLink,
  type Cache,
  type Item,
} from '../packages/core/src/index';

const api = process.env.TEST_API_URL,
  suite = api ? describe : describe.skip;
const password = 'share link integration password';
function cache(): Cache {
  const values = new Map<string, string>();
  return {
    get: async (key) => values.get(key) ?? null,
    set: async (key, value) => {
      values.set(key, value);
    },
  };
}
async function account(name = 'Share link session') {
  const client = new VaultClient(api!, cache(), false, name),
    secret = generateSecretKey();
  await client.register(`share-${uuid()}@example.test`, password, secret);
  return { client, secret };
}
function note(): Item {
  return {
    id: uuid(),
    kind: 'login',
    title: 'SHARE-LINK-ITEM',
    fields: [{ id: 'password', type: 'secret', label: 'Password', value: 'SHARED-LINK-PASSWORD' }],
    notes: 'snapshot note',
    attachments: [],
    favorite: false,
    updatedAt: new Date().toISOString(),
  };
}
beforeAll(() => ready);

suite('secure item share links', () => {
  it('shares an encrypted snapshot that anyone with the link can open, once per view budget', async () => {
    const { client } = await account(),
      vaultId = client.vaults[0]!.id,
      item = note();
    await client.saveItem(vaultId, item);
    const wire: string[] = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (...args: Parameters<typeof fetch>) => {
      if (String(args[0]).includes('/share-links') && args[1]?.body)
        wire.push(String(args[1].body));
      return originalFetch(...args);
    }) as typeof fetch;
    let link: Awaited<ReturnType<VaultClient['createShareLink']>>;
    try {
      link = await client.createShareLink(vaultId, item.id, { maxViews: 2 });
    } finally {
      globalThis.fetch = originalFetch;
    }
    expect(wire.join('\n')).not.toContain('SHARED-LINK-PASSWORD');
    expect(wire.join('\n')).not.toContain(link.key);
    // No account/session is needed to fetch the ciphertext.
    const anonymous = new VaultClient(api!, cache());
    const fetched = await anonymous.fetchShareLink(link.id);
    expect(fetched.views).toBe(1);
    expect(openShareLink(link.id, link.key, fetched.ciphertext).title).toBe('SHARE-LINK-ITEM');
    const second = await anonymous.fetchShareLink(link.id);
    expect(second.views).toBe(2);
    await expect(anonymous.fetchShareLink(link.id)).rejects.toThrow('no longer available');
    const listed = await client.listShareLinks();
    expect(listed).toHaveLength(1);
    expect(listed[0]).toMatchObject({ id: link.id, views: 2, maxViews: 2 });
    expect(JSON.stringify(listed)).not.toContain('ciphertext');
    expect(JSON.stringify(listed)).not.toContain(link.key);
  });
  it('revokes links, rejects past expiry and viewer creation, and deletes links with the item', async () => {
    const owner = await account('Share owner'),
      member = await account('Share viewer'),
      vaultId = owner.client.vaults[0]!.id,
      item = note();
    await owner.client.saveItem(vaultId, item);
    const recipient = await owner.client.lookup(member.client.profile.email);
    await owner.client.share(vaultId, recipient, fingerprint(recipient), 'viewer');
    await member.client.sync();
    await expect(member.client.createShareLink(vaultId, item.id)).rejects.toThrow();
    const link = await owner.client.createShareLink(vaultId, item.id);
    await owner.client.revokeShareLink(link.id);
    await expect(new VaultClient(api!, cache()).fetchShareLink(link.id)).rejects.toThrow(
      'no longer available',
    );
    await expect(owner.client.revokeShareLink(link.id)).resolves.toBeUndefined();
    await expect(owner.client.revokeShareLink(uuid())).rejects.toThrow();
    // Creating a link without a session is rejected.
    const pastId = uuid(),
      sealed = sealShareLink(pastId, item);
    const session = await owner.client.listShareLinks();
    expect(session).toHaveLength(1);
    const raw = await fetch(`${api}/share-links`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: pastId,
        vaultId,
        itemId: item.id,
        ciphertext: sealed.ciphertext,
        expiresAt: new Date(Date.now() - 60_000).toISOString(),
      }),
    });
    expect(raw.status).toBe(401);
    // Permanent deletion removes the link with the item.
    const ephemeral = await owner.client.createShareLink(vaultId, item.id);
    await owner.client.trashItem(vaultId, item.id);
    await owner.client.permanentlyDeleteItem(vaultId, item.id);
    await expect(new VaultClient(api!, cache()).fetchShareLink(ephemeral.id)).rejects.toThrow(
      'no longer available',
    );
  });
});
