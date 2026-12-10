import { beforeAll, describe, it, expect, vi, afterEach } from 'vitest';
import {
  VaultClient,
  ready,
  uuid,
  generateSecretKey,
  fingerprint,
  type Item,
  type Cache,
} from '../packages/core/src/index';
import { AgentBroker } from '../apps/agent/src/broker';
import { Pool } from 'pg';
import { createHash } from 'node:crypto';
import { generateAgentKeys, parseTotpSetup } from '../packages/core/src/index';
const api = process.env.TEST_API_URL;
const suite = api ? describe : describe.skip;
const cache = (): Cache & { values: Map<string, string> } => {
  const values = new Map<string, string>();
  return {
    values,
    get: async (key) => values.get(key) ?? null,
    set: async (key, value) => {
      values.set(key, value);
    },
  };
};
const password = 'test master password with many words';
beforeAll(() => ready);
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
suite('central service end-to-end', () => {
  it('rejects cached revision rollback, substitution and known member key changes without replacing the local copy', async () => {
    const local = cache(),
      owner = new VaultClient(api!, local);
    await owner.register(`rollback-${uuid()}@example.com`, password, generateSecretKey());
    const vaultId = owner.vaults[0]!.id;
    const item: Item = {
      id: uuid(),
      kind: 'note',
      title: 'Pinned note',
      notes: 'first',
      fields: [],
      attachments: [],
      favorite: false,
      updatedAt: new Date().toISOString(),
    };
    await owner.saveItem(vaultId, item);
    const original = JSON.parse([...local.values.values()][0]!).bundle.vaults;
    await owner.saveItem(vaultId, { ...item, notes: 'second' });
    const persisted = [...local.values.values()][0]!,
      current = JSON.parse(persisted).bundle.vaults;
    const originalFetch = globalThis.fetch;
    let incoming: unknown = original;
    vi.stubGlobal(
      'fetch',
      vi.fn((...args: Parameters<typeof fetch>) =>
        String(args[0]) === `${api}/vaults`
          ? Promise.resolve(Response.json(incoming))
          : originalFetch(...args),
      ),
    );
    await expect(owner.sync()).rejects.toThrow('older item revision');
    expect(owner.vaults[0]!.items[0]!.notes).toBe('second');
    expect([...local.values.values()][0]).toBe(persisted);
    const substituted = structuredClone(current);
    substituted[0].records[0].payload.data = 'A' + substituted[0].records[0].payload.data.slice(1);
    if (substituted[0].records[0].payload.data === current[0].records[0].payload.data)
      substituted[0].records[0].payload.data =
        'B' + substituted[0].records[0].payload.data.slice(1);
    incoming = substituted;
    await expect(owner.sync()).rejects.toThrow('substituted');
    substituted[0].records[0].revision++;
    await expect(owner.sync()).rejects.toThrow();
    expect(owner.vaults[0]!.items[0]!.notes).toBe('second');
    const changed = structuredClone(current);
    changed[0].members[0].user.signKey = generateAgentKeys().publicKey;
    incoming = changed;
    await expect(owner.sync()).rejects.toThrow('identity changed');
    expect(owner.vaults[0]!.items[0]!.notes).toBe('second');
    incoming = current;
    await owner.sync();
    owner.lock();
  });
  it('keeps descriptive data and factor secrets encrypted on the wire and in PostgreSQL, and migrates legacy agent names', async () => {
    const db = new Pool({
      connectionString:
        process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
    });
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
    const local = cache(),
      secretKey = generateSecretKey(),
      owner = new VaultClient(api!, local);
    const email = `encrypted-${uuid()}@example.com`,
      label = `Private agent ${uuid()}`;
    try {
      await owner.register(email, password, secretKey);
      const vault = owner.vaults[0]!;
      const item: Item = {
        id: uuid(),
        kind: 'login',
        title: 'Private service title',
        notes: 'Private service notes',
        fields: [
          { id: 'password', label: 'Token', type: 'secret', value: 'PRIVATE-CREDENTIAL-VALUE' },
        ],
        attachments: [],
        favorite: false,
        updatedAt: new Date().toISOString(),
        totp: parseTotpSetup('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'),
        passkeys: [
          {
            credentialId: 'a'.repeat(22),
            rpId: 'private.example.com',
            userName: 'private-user-name',
            userDisplayName: 'Private display name',
            state: 'PRIVATE-SIGNING-KEY',
          },
        ],
      };
      await owner.saveItem(vault.id, item);
      const agent = await owner.createAgent(label);
      expect((await owner.agents()).map((a) => a.name)).toContain(label);
      await owner.grant(vault.id, item.id, agent, 15, ['environment'], []);
      const delegated = (await new AgentBroker(agent).grants())[0]!.contents.item;
      expect(delegated.totp).toBeUndefined();
      expect(delegated.passkeys).toBeUndefined();
      expect(delegated.fields[0]!.value).toBe('PRIVATE-CREDENTIAL-VALUE');
      const records = (await db.query('SELECT value FROM records WHERE vault_id=$1', [vault.id]))
        .rows;
      const agents = (await db.query('SELECT name,metadata FROM agents WHERE id=$1', [agent.id]))
        .rows;
      expect(agents[0].name).toBeNull();
      const stored = [
        JSON.stringify(records),
        JSON.stringify(agents),
        wire.join(''),
        [...local.values.values()].join(''),
      ];
      for (const data of stored)
        for (const text of [
          label,
          item.title,
          item.notes,
          item.totp!.secret,
          'PRIVATE-SIGNING-KEY',
          'private-user-name',
          'private.example.com',
          'PRIVATE-CREDENTIAL-VALUE',
          secretKey,
          password,
        ])
          expect(data).not.toContain(text);
      // Exercise the old database representation; only the owner can encrypt its label.
      const legacyId = uuid(),
        legacyName = `Legacy private agent ${uuid()}`,
        keys = generateAgentKeys();
      await db.query(
        'INSERT INTO agents(id,owner_id,name,box_key,token_hash) VALUES($1,$2,$3,$4,$5)',
        [
          legacyId,
          owner.profile.id,
          legacyName,
          keys.publicKey,
          createHash('sha256').update(uuid()).digest('hex'),
        ],
      );
      owner.lock();
      const migrated = new VaultClient(api!, local);
      await migrated.login(email, password, secretKey);
      expect((await migrated.agents()).map((a) => a.name)).toContain(legacyName);
      const row = (await db.query('SELECT name,metadata FROM agents WHERE id=$1', [legacyId]))
        .rows[0];
      expect(row.name).toBeNull();
      expect(JSON.stringify(row.metadata)).not.toContain(legacyName);
      expect(migrated.vaults[0]!.items[0]).toEqual(item);
      migrated.lock();
    } finally {
      owner.lock();
      await db.end();
    }
  });
  it('encrypts documents and attachments, shares with roles, rotates keys and revokes agents', async () => {
    const ownerCache = cache(),
      owner = new VaultClient(api!, ownerCache),
      member = new VaultClient(api!, cache()),
      stranger = new VaultClient(api!, cache());
    await owner.register(`owner-${uuid()}@example.com`, password, generateSecretKey());
    await member.register(`member-${uuid()}@example.com`, password, generateSecretKey());
    await stranger.register(`stranger-${uuid()}@example.com`, password, generateSecretKey());
    const vaultId = owner.vaults[0]!.id,
      fileId = uuid(),
      bytes = new TextEncoder().encode('private passport scan bytes');
    const item: Item = {
      id: uuid(),
      kind: 'passport',
      title: 'My private passport',
      fields: [
        { id: 'number', label: 'Passport number', type: 'secret', value: 'P-12345-PRIVATE' },
      ],
      notes: 'private travel notes',
      favorite: false,
      updatedAt: new Date().toISOString(),
      attachments: [
        { id: fileId, name: 'passport.pdf', mime: 'application/pdf', size: bytes.length },
      ],
    };
    await owner.saveItem(vaultId, item, [{ id: fileId, bytes }]);
    expect(await owner.attachment(vaultId, item.id, fileId)).toEqual(bytes);
    const persisted = [...ownerCache.values.values()].join('');
    for (const secret of [
      item.title,
      item.notes,
      'P-12345-PRIVATE',
      'passport.pdf',
      'private passport scan bytes',
    ])
      expect(persisted).not.toContain(secret);
    expect(stranger.vaults.some((v) => v.id === vaultId)).toBe(false);
    await expect(stranger.attachment(vaultId, item.id, fileId)).rejects.toThrow();
    const recipient = await owner.lookup(member.profile.email);
    await expect(owner.share(vaultId, recipient, 'wrong fingerprint', 'viewer')).rejects.toThrow(
      'fingerprint',
    );
    await owner.share(vaultId, recipient, fingerprint(member.profile), 'viewer');
    await member.sync();
    expect(member.vaults.find((v) => v.id === vaultId)!.items[0]).toEqual(item);
    expect(await member.attachment(vaultId, item.id, fileId)).toEqual(bytes);
    await expect(member.saveItem(vaultId, { ...item, notes: 'unauthorized edit' })).rejects.toThrow(
      'read-only',
    );
    await owner.share(vaultId, recipient, fingerprint(member.profile), 'editor');
    await member.sync();
    await member.saveItem(vaultId, item);
    await owner.sync();
    await owner.share(vaultId, recipient, fingerprint(member.profile), 'viewer');
    expect(owner.vaults.find((v) => v.id === vaultId)!.items[0]).toEqual(item);
    const backup = JSON.parse(await owner.exportEncrypted());
    expect(Object.keys(backup.blobs)).toContain(fileId);
    const agent = await owner.createAgent('test agent'),
      grantId = await owner.grant(vaultId, item.id, agent, 15, ['environment'], []),
      broker = new AgentBroker(agent);
    expect((await broker.credential(grantId, 'number', 'environment')).value).toBe(
      'P-12345-PRIVATE',
    );
    await expect(broker.credential(grantId, 'number', 'http')).rejects.toThrow('does not permit');
    await owner.removeMember(vaultId, member.profile.id);
    await member.sync();
    expect(member.vaults.some((v) => v.id === vaultId)).toBe(false);
    expect(await owner.attachment(vaultId, item.id, fileId)).toEqual(bytes);
    expect(owner.vaults[0]!.items[0]!.notes).toBe(item.notes);
    await expect(broker.credential(grantId, 'number', 'environment')).rejects.toThrow('revoked');
    await expect(member.attachment(vaultId, item.id, fileId)).rejects.toThrow();
  });
  it('preserves offline changes, synchronizes them, and rejects stale revisions', async () => {
    const local = cache(),
      secret = generateSecretKey(),
      email = `offline-${uuid()}@example.com`,
      owner = new VaultClient(api!, local);
    await owner.register(email, password, secret);
    const vaultId = owner.vaults[0]!.id;
    const item: Item = {
      id: uuid(),
      kind: 'note',
      title: 'My note',
      notes: 'first version',
      fields: [],
      attachments: [],
      favorite: false,
      updatedAt: new Date().toISOString(),
    };
    await owner.saveItem(vaultId, item);
    const second = new VaultClient(api!, cache());
    await second.login(email, password, secret);
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new TypeError('offline'))),
    );
    const offline = new VaultClient(api!, local);
    await offline.login(email, password, secret);
    expect(offline.online).toBe(false);
    await offline.saveItem(vaultId, { ...item, notes: 'offline draft' });
    expect(offline.pendingCount).toBe(1);
    expect(offline.vaults[0]!.items[0]!.notes).toBe('offline draft');
    vi.stubGlobal('fetch', originalFetch);
    await offline.sync();
    expect(offline.pendingCount).toBe(0);
    await expect(second.saveItem(vaultId, { ...item, notes: 'stale draft' })).rejects.toThrow(
      'changed elsewhere',
    );
    await second.sync();
    expect(second.vaults[0]!.items[0]!.notes).toBe('offline draft');
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new TypeError('offline'))),
    );
    await offline.saveItem(vaultId, { ...item, notes: 'conflicting offline draft' });
    vi.stubGlobal('fetch', originalFetch);
    await second.saveItem(vaultId, { ...item, notes: 'newer server copy' });
    await expect(offline.sync()).rejects.toThrow('changed elsewhere');
    expect(offline.pendingCount).toBe(1);
    await offline.discardPendingChanges();
    expect(offline.pendingCount).toBe(0);
    expect(offline.vaults[0]!.items[0]!.notes).toBe('newer server copy');
    offline.lock();
    expect(() => offline.vaults).toThrow('locked');
    expect([...local.values.values()].join('')).not.toContain('offline draft');
  });
  it.each(['password', 'device'] as const)(
    'keeps a locked client locked when %s authentication completes late',
    async (mode) => {
      const local = cache(),
        secret = generateSecretKey(),
        email = `lock-${uuid()}@example.com`;
      const owner = new VaultClient(api!, local);
      await owner.register(email, password, secret);
      const client = new VaultClient(api!, local),
        originalFetch = globalThis.fetch;
      let release: (() => void) | undefined;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      let reached: (() => void) | undefined;
      const started = new Promise<void>((resolve) => {
        reached = resolve;
      });
      vi.stubGlobal(
        'fetch',
        vi.fn(async (...args: Parameters<typeof fetch>) => {
          const response = await originalFetch(...args);
          if (String(args[0]).endsWith('/auth/verify')) {
            reached!();
            await gate;
          }
          return response;
        }),
      );
      const login =
        mode === 'device'
          ? client.resumeDevice(owner.exportDeviceIdentity())
          : client.login(email, password, secret);
      const rejection = expect(login).rejects.toThrow('locked');
      await started;
      client.lock();
      release!();
      await rejection;
      expect(client.unlocked).toBe(false);
      expect(() => client.vaults).toThrow('locked');
    },
  );
  it('recovers a lost save acknowledgement and preserves offline access after a partial connection', async () => {
    const local = cache(),
      secret = generateSecretKey(),
      email = `retry-${uuid()}@example.com`;
    const owner = new VaultClient(api!, local);
    await owner.register(email, password, secret);
    const vaultId = owner.vaults[0]!.id;
    const item: Item = {
      id: uuid(),
      kind: 'note',
      title: 'Retry me',
      notes: 'preserved',
      fields: [],
      attachments: [],
      favorite: false,
      updatedAt: new Date().toISOString(),
    };
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (...args: Parameters<typeof fetch>) => {
        const response = await originalFetch(...args);
        if (args[1]?.method === 'PUT') throw new TypeError('connection lost after commit');
        return response;
      }),
    );
    await owner.saveItem(vaultId, item);
    expect(owner.pendingCount).toBe(1);
    expect(owner.online).toBe(false);
    vi.stubGlobal('fetch', originalFetch);
    await owner.sync();
    expect(owner.pendingCount).toBe(0);
    expect(owner.vaults[0]!.items).toEqual([item]);
    vi.stubGlobal(
      'fetch',
      vi.fn((...args: Parameters<typeof fetch>) => {
        if (String(args[0]).includes('/auth/')) return Promise.reject(new TypeError('offline'));
        return originalFetch(...args);
      }),
    );
    const offline = new VaultClient(api!, local);
    await offline.login(email, password, secret);
    expect(offline.online).toBe(false);
    expect(offline.vaults[0]!.items).toEqual([item]);
    // An existing bearer can sync while the sign-in endpoint is unreachable.
    await owner.sync();
    expect(owner.online).toBe(true);
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new TypeError('offline'))),
    );
    await expect(owner.sync()).rejects.toThrow('unreachable');
    expect(owner.online).toBe(false);
  });
});
