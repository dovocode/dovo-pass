import { beforeAll, afterEach, describe, expect, it, vi } from 'vitest';
import { Pool } from 'pg';
import {
  VaultClient,
  ready,
  uuid,
  generateSecretKey,
  generateRecoveryKey,
  rewrapAccount,
  unlockAccountWithRecoveryKey,
  fingerprint,
  prepareImport,
  disposeImport,
  canonical,
  bundleSchema,
  parseTotpSetup,
  restoreIdentity,
  signValue,
  encode,
  random,
  wipe,
  type Cache,
  type Item,
} from '../packages/core/src/index';
const api = process.env.TEST_API_URL,
  suite = api ? describe : describe.skip;
const password = 'current master password for account integration';
const nextPassword = 'new master password for account integration';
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
async function account(name = 'PRIVATE-SESSION-NAME') {
  const local = cache(),
    client = new VaultClient(api!, local, false, name),
    secret = generateSecretKey();
  await client.register(`account-${uuid()}@example.test`, password, secret);
  return { client, local, secret };
}
function item(): Item {
  return {
    id: uuid(),
    kind: 'passport',
    title: 'PRIVATE-ACCOUNT-PASSPORT',
    fields: [
      { id: 'number', type: 'secret', label: 'Passport number', value: 'PRIVATE-PASSPORT-123' },
    ],
    notes: 'Private account note',
    attachments: [],
    favorite: false,
    updatedAt: new Date().toISOString(),
    totp: parseTotpSetup('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'),
  };
}
const db = () =>
  new Pool({
    connectionString:
      process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
  });
beforeAll(() => ready);
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

suite('account credential changes and server sessions', () => {
  it('changes both factors while preserving sharing, files, factors and encrypted pending drafts', async () => {
    const owner = await account(),
      member = await account('Teammate session'),
      second = new VaultClient(api!, cache());
    const vaultId = owner.client.vaults[0]!.id,
      fileId = uuid(),
      bytes = new TextEncoder().encode('PRIVATE-ACCOUNT-FILE');
    const saved = {
      ...item(),
      attachments: [{ id: fileId, name: 'scan.txt', mime: 'text/plain', size: bytes.length }],
    };
    await owner.client.saveItem(vaultId, saved, [{ id: fileId, bytes }]);
    const recipient = await owner.client.lookup(member.client.profile.email);
    await owner.client.share(vaultId, recipient, fingerprint(recipient), 'editor');
    await second.login(owner.client.profile.email, password, owner.secret);
    const oldProfile = owner.client.profile,
      oldFingerprint = owner.client.accountFingerprint;
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new TypeError('offline'))),
    );
    await owner.client.saveItem(vaultId, {
      ...saved,
      notes: 'Offline pending note survives rotation',
    });
    expect(owner.client.pendingCount).toBe(1);
    vi.stubGlobal('fetch', originalFetch);
    const nextSecret = generateSecretKey(),
      wire: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (...args: Parameters<typeof fetch>) => {
        if (args[1]?.body) wire.push(String(args[1].body));
        return originalFetch(...args);
      }),
    );
    const change = await owner.client.prepareCredentialChange(
      password,
      owner.secret,
      nextPassword,
      nextSecret,
    );
    const before = bundleSchema.parse(
      JSON.parse(await owner.client.exportEncrypted()).bundle,
    ).vaults;
    await owner.client.commitCredentialChange(change);
    expect(owner.client.profile.credentialRevision).toBe(2);
    expect(owner.client.accountFingerprint).toBe(oldFingerprint);
    expect(owner.client.pendingCount).toBe(1);
    expect(
      bundleSchema.parse(JSON.parse(await owner.client.exportEncrypted()).bundle).vaults,
    ).toEqual(before);
    await expect(second.sync()).rejects.toThrow('session');
    expect(second.unlocked).toBe(true); // A bearer revocation cannot erase unlocked local secrets.
    await owner.client.sync();
    await member.client.sync();
    const shared = member.client.vaults.find((v) => v.id === vaultId)!.items[0]!;
    expect(shared.notes).toBe('Offline pending note survives rotation');
    expect(shared.totp).toEqual(saved.totp);
    expect(await member.client.attachment(vaultId, saved.id, fileId)).toEqual(bytes);
    const plan = await prepareImport('dovo-backup', await owner.client.exportEncrypted(), {
      password: nextPassword,
      secretKey: nextSecret,
    });
    expect(plan.entries[0]!.attachments[0]!.bytes).toEqual(bytes);
    disposeImport(plan);
    await expect(second.login(owner.client.profile.email, password, owner.secret)).rejects.toThrow(
      'incorrect',
    );
    await second.login(owner.client.profile.email, nextPassword, nextSecret);
    expect(second.profile).toEqual(change.profile);
    expect(oldProfile.identity).not.toEqual(change.profile.identity);
    const store = db();
    try {
      const rows = (
        await store.query('SELECT profile FROM accounts WHERE id=$1', [owner.client.profile.id])
      ).rows;
      for (const data of [
        wire.join(''),
        JSON.stringify(rows),
        [...owner.local.values.values()].join(''),
      ])
        for (const value of [
          password,
          nextPassword,
          owner.secret,
          nextSecret,
          saved.title,
          'PRIVATE-ACCOUNT-FILE',
        ])
          expect(data).not.toContain(value);
    } finally {
      await store.end();
      owner.client.lock();
      member.client.lock();
      second.lock();
    }
  });

  it('changes only the password and refreshes a cached profile for new-factor offline unlock', async () => {
    const owner = await account(),
      resumed = new VaultClient(api!, owner.local);
    await owner.client.saveItem(owner.client.vaults[0]!.id, item());
    await expect(
      owner.client.prepareCredentialChange('wrong current password', owner.secret, nextPassword),
    ).rejects.toThrow('incorrect');
    await expect(
      owner.client.prepareCredentialChange(password, owner.secret, password),
    ).rejects.toThrow('different');
    const change = await owner.client.prepareCredentialChange(password, owner.secret, nextPassword);
    await owner.client.commitCredentialChange(change);
    await resumed.login(owner.client.profile.email, nextPassword, owner.secret);
    resumed.lock();
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.reject(new TypeError('offline'))),
    );
    await expect(resumed.login(owner.client.profile.email, password, owner.secret)).rejects.toThrow(
      'incorrect',
    );
    await resumed.login(owner.client.profile.email, nextPassword, owner.secret);
    expect(resumed.online).toBe(false);
    expect(resumed.vaults[0]!.items[0]!.title).toBe('PRIVATE-ACCOUNT-PASSPORT');
    resumed.lock();
    owner.client.lock();
  });
  it('regenerates only the Secret Key and keeps an explicitly unlocked trusted device usable with the latest profile', async () => {
    const owner = await account(),
      device = owner.client.exportDeviceIdentity(),
      email = owner.client.profile.email;
    const nextSecret = generateSecretKey(),
      change = await owner.client.prepareCredentialChange(
        password,
        owner.secret,
        password,
        nextSecret,
      );
    await owner.client.commitCredentialChange(change);
    const protectedClient = new VaultClient(api!, owner.local);
    await protectedClient.resumeDevice(device);
    expect(protectedClient.profile).toEqual(change.profile);
    protectedClient.lock();
    await expect(protectedClient.login(email, password, owner.secret)).rejects.toThrow('incorrect');
    await protectedClient.login(email, password, nextSecret);
    protectedClient.lock();
    owner.client.lock();
  });

  it('lists and renames encrypted sessions, reuses sync sessions and enforces account scope and revocation without silent sign-in', async () => {
    const owner = await account(),
      other = new VaultClient(api!, owner.local, false, 'PRIVATE-SECOND-DEVICE'),
      stranger = await account();
    await other.login(owner.client.profile.email, password, owner.secret);
    const device = other.exportDeviceIdentity();
    await owner.client.sync();
    await owner.client.sync();
    const sessions = await owner.client.sessions();
    expect(sessions.total).toBe(2);
    const current = sessions.sessions.find((s) => s.current)!,
      remote = sessions.sessions.find((s) => !s.current)!;
    expect(remote.name).toBe('PRIVATE-SECOND-DEVICE');
    await owner.client.renameSession(current.id, 'PRIVATE-RENAMED-LAPTOP');
    expect((await owner.client.sessions()).sessions.find((s) => s.current)!.name).toBe(
      'PRIVATE-RENAMED-LAPTOP',
    );
    await expect(owner.client.revokeSession(current.id)).rejects.toThrow('Sign out');
    await expect(stranger.client.revokeSession(remote.id)).rejects.toThrow('not found');
    await expect(stranger.client.renameSession(remote.id, 'foreign rename')).rejects.toThrow(
      'not found',
    );
    const store = db();
    try {
      const stored = (
        await store.query('SELECT * FROM sessions WHERE account_id=$1', [owner.client.profile.id])
      ).rows;
      expect(JSON.stringify(stored)).not.toContain('PRIVATE-RENAMED-LAPTOP');
      expect(JSON.stringify(stored)).not.toContain('PRIVATE-SECOND-DEVICE');
      expect(JSON.stringify(sessions)).not.toContain('token_hash');
      const originalFetch = globalThis.fetch,
        urls: string[] = [];
      vi.stubGlobal(
        'fetch',
        vi.fn((...args: Parameters<typeof fetch>) => {
          urls.push(String(args[0]));
          return originalFetch(...args);
        }),
      );
      await owner.client.revokeSession(remote.id);
      await expect(other.sync()).rejects.toThrow('session');
      await expect(other.sync()).rejects.toThrow('session');
      expect(urls.some((url) => url.endsWith('/auth/verify'))).toBe(false);
      // Explicit protected-device unlock is a new authentication, not a remote-device ban.
      await other.resumeDevice(device);
      expect((await owner.client.sessions()).total).toBe(2);
      expect(await owner.client.revokeOtherSessions()).toBe(1);
      expect((await owner.client.sessions()).total).toBe(1);
      await expect(other.sessions()).rejects.toThrow('session');
      await store.query(
        "UPDATE sessions SET expires_at=now()-interval '1 second' WHERE account_id=$1",
        [owner.client.profile.id],
      );
      await expect(owner.client.sync()).rejects.toThrow('session');
    } finally {
      await store.end();
      owner.client.lock();
      other.lock();
      stranger.client.lock();
    }
  });

  it('rejects a modified signed credential update and conflicting prepared changes without replacing the committed factors', async () => {
    const owner = await account(),
      original = owner.client.profile;
    const first = await owner.client.prepareCredentialChange(password, owner.secret, nextPassword);
    const second = await owner.client.prepareCredentialChange(
      password,
      owner.secret,
      'another future master password',
    );
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn((...args: Parameters<typeof fetch>) => {
        if (String(args[0]).endsWith('/account/credentials') && typeof args[1]?.body === 'string') {
          const altered = JSON.parse(args[1].body);
          altered.profile.salt = original.salt;
          return originalFetch(args[0], { ...args[1], body: JSON.stringify(altered) });
        }
        return originalFetch(...args);
      }),
    );
    await expect(owner.client.commitCredentialChange(first)).rejects.toThrow('signature');
    expect(owner.client.profile).toEqual(original);
    vi.stubGlobal('fetch', originalFetch);
    await owner.client.commitCredentialChange(first);
    await expect(owner.client.commitCredentialChange(second)).rejects.toThrow('changed elsewhere');
    expect(owner.client.profile).toEqual(first.profile);
    owner.client.lock();
  });

  it('retries a lost acknowledgement and a local-cache failure idempotently, without duplicate changes or revocation events', async () => {
    const owner = await account(),
      change = await owner.client.prepareCredentialChange(password, owner.secret, nextPassword);
    const originalFetch = globalThis.fetch;
    let dropped = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (...args: Parameters<typeof fetch>) => {
        const response = await originalFetch(...args);
        if (!dropped && String(args[0]).endsWith('/account/credentials') && response.ok) {
          dropped = true;
          throw new TypeError('Lost acknowledgement');
        }
        return response;
      }),
    );
    await expect(owner.client.commitCredentialChange(change)).rejects.toThrow('may have reached');
    vi.stubGlobal('fetch', originalFetch);
    vi.spyOn(owner.local, 'set').mockRejectedValueOnce(new Error('Device storage full'));
    await expect(owner.client.commitCredentialChange(change)).rejects.toThrow(
      'Credentials changed on the server',
    );
    await owner.client.commitCredentialChange(change);
    expect(owner.client.profile).toEqual(change.profile);
    const store = db();
    try {
      const audit = await store.query('SELECT action FROM audit WHERE actor_id=$1 AND action=$2', [
        owner.client.profile.id,
        'account.credentials_changed',
      ]);
      expect(audit.rowCount).toBe(1);
    } finally {
      await store.end();
      owner.client.lock();
    }
  });

  it('does not resurrect a locked client when an applied credential-change response arrives late', async () => {
    const owner = await account(),
      email = owner.client.profile.email;
    const change = await owner.client.prepareCredentialChange(password, owner.secret, nextPassword);
    let release!: () => void, reached!: () => void;
    const gate = new Promise<void>((resolve) => {
        release = resolve;
      }),
      started = new Promise<void>((resolve) => {
        reached = resolve;
      });
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (...args: Parameters<typeof fetch>) => {
        const response = await originalFetch(...args);
        if (String(args[0]).endsWith('/account/credentials') && response.ok) {
          reached();
          await gate;
        }
        return response;
      }),
    );
    const pending = owner.client.commitCredentialChange(change),
      rejected = expect(pending).rejects.toThrow('locked');
    await started;
    owner.client.lock();
    release();
    await rejected;
    expect(owner.client.unlocked).toBe(false);
    vi.stubGlobal('fetch', originalFetch);
    await owner.client.login(email, nextPassword, owner.secret);
    expect(owner.client.profile).toEqual(change.profile);
    owner.client.lock();
  });

  it('rejects cached profile rollback and altered session labels without exposing unverified metadata', async () => {
    const owner = await account(),
      old = owner.client.profile,
      email = old.email;
    const change = await owner.client.prepareCredentialChange(password, owner.secret, nextPassword);
    await owner.client.commitCredentialChange(change);
    const originalFetch = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (...args: Parameters<typeof fetch>) => {
        const response = await originalFetch(...args);
        if (String(args[0]).endsWith('/account/sessions')) {
          const data = await response.json();
          data.sessions[0].metadata.signature = encode(random(64));
          return Response.json(data);
        }
        if (String(args[0]).endsWith(`/accounts/${encodeURIComponent(email)}`))
          return Response.json(old);
        return response;
      }),
    );
    await expect(owner.client.sessions()).rejects.toThrow('signature');
    await expect(
      new VaultClient(api!, owner.local).login(email, nextPassword, owner.secret),
    ).rejects.toThrow('older account');
    expect(canonical(owner.client.profile)).toBe(canonical(change.profile));
    owner.client.lock();
  });

  it('consumes a failed authentication challenge and accepts native-style sign-in without session labels', async () => {
    const owner = await account(),
      raw = JSON.parse(owner.client.exportDeviceIdentity());
    const identity = restoreIdentity(owner.client.profile, raw.boxPrivate, raw.signPrivate);
    try {
      const challenge = await (
        await fetch(`${api}/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ accountId: owner.client.profile.id }),
        })
      ).json();
      const post = (signature: string) =>
        fetch(`${api}/auth/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ challengeId: challenge.id, signature }),
        });
      expect((await post(encode(random(64)))).status).toBe(401);
      expect((await post(signValue('authentication', challenge, identity))).status).toBe(401);
      const fresh = await (
        await fetch(`${api}/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ accountId: owner.client.profile.id }),
        })
      ).json();
      const response = await fetch(`${api}/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: fresh.id,
          signature: signValue('authentication', fresh, identity),
        }),
      });
      expect(response.ok).toBe(true);
      expect(
        (await owner.client.sessions()).sessions.some((s) => s.name.startsWith('Unlabeled')),
      ).toBe(true);
    } finally {
      wipe(identity.boxPrivate);
      wipe(identity.signPrivate);
      owner.client.lock();
    }
  });
  it.each(['sign-in', 'credential change'] as const)(
    'prevents an in-flight challenge escaping revocation when %s reaches the account lock first',
    async (first) => {
      const owner = await account(),
        raw = JSON.parse(owner.client.exportDeviceIdentity());
      const identity = restoreIdentity(owner.client.profile, raw.boxPrivate, raw.signPrivate);
      const change = await owner.client.prepareCredentialChange(
        password,
        owner.secret,
        nextPassword,
      );
      const challenge = await (
        await fetch(`${api}/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ accountId: owner.client.profile.id }),
        })
      ).json();
      const store = db(),
        connection = await store.connect();
      let transaction = false;
      const requests: Promise<unknown>[] = [];
      try {
        await connection.query('BEGIN');
        transaction = true;
        const { pid } = (await connection.query<{ pid: number }>('SELECT pg_backend_pid() AS pid'))
          .rows[0]!;
        await connection.query('SELECT id FROM accounts WHERE id=$1 FOR UPDATE', [
          owner.client.profile.id,
        ]);
        const verify = () =>
          fetch(`${api}/auth/verify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              challengeId: challenge.id,
              signature: signValue('authentication', challenge, identity),
            }),
          });
        const update = () => owner.client.commitCredentialChange(change);
        async function waitForBlocked(count: number) {
          await expect
            .poll(
              async () => {
                const result = await store.query<{ count: number }>(
                  `WITH RECURSIVE blocked(pid) AS (
                    SELECT pid FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))
                    UNION
                    SELECT activity.pid FROM pg_stat_activity activity
                    JOIN blocked ON blocked.pid=ANY(pg_blocking_pids(activity.pid))
                  ) SELECT count(*)::int AS count FROM blocked`,
                  [pid],
                );
                return result.rows[0]!.count;
              },
              { timeout: 5000, interval: 20 },
            )
            .toBe(count);
        }
        // Observe each database waiter before starting the next request or releasing
        // the lock; merely starting two fetches does not guarantee either ordering.
        const initial = first === 'sign-in' ? verify() : update();
        requests.push(initial);
        await waitForBlocked(1);
        const following = first === 'sign-in' ? update() : verify();
        requests.push(following);
        await waitForBlocked(2);
        await connection.query('COMMIT');
        transaction = false;
        await Promise.all(requests);
        const response = first === 'sign-in' ? await initial : await following;
        if (!(response instanceof Response))
          throw new Error('Expected the authentication response.');
        if (response.ok) {
          expect(first).toBe('sign-in');
          const session = await response.json();
          expect(
            (
              await fetch(`${api}/vaults`, {
                headers: { Authorization: `Bearer ${session.token}` },
              })
            ).status,
          ).toBe(401);
        } else expect(response.status).toBe(401);
        expect((await owner.client.sessions()).total).toBe(1);
        expect(owner.client.profile).toEqual(change.profile);
      } finally {
        if (transaction) await connection.query('ROLLBACK');
        await Promise.allSettled(requests);
        connection.release();
        await store.end();
        wipe(identity.boxPrivate);
        wipe(identity.signPrivate);
        owner.client.lock();
      }
    },
  );
  it('recovers the account with the Recovery Key, revokes sessions and rejects tampered or stale resets', async () => {
    const secret = generateSecretKey(),
      recoveryKey = generateRecoveryKey(),
      email = `recover-${uuid()}@example.test`,
      owner = new VaultClient(api!, cache(), false, 'Recovery owner session');
    const usedRecoveryKey = await owner.register(email, password, secret, recoveryKey);
    expect(usedRecoveryKey).toBe(recoveryKey);
    const vaultId = owner.vaults[0]!.id,
      fingerprintBefore = owner.accountFingerprint;
    await owner.saveItem(vaultId, item());
    // A wrong Recovery Key never reaches the server.
    const wrong = new VaultClient(api!, cache());
    await expect(
      wrong.recoverAccount(email, generateRecoveryKey(), nextPassword, generateSecretKey()),
    ).rejects.toThrow('Recovery Key is incorrect');
    // A tampered signed profile is rejected by the unauthenticated endpoint.
    const fetched = await (await fetch(`${api}/accounts/${encodeURIComponent(email)}`)).json();
    const identity = unlockAccountWithRecoveryKey(fetched, recoveryKey),
      tampered = rewrapAccount(fetched, identity, nextPassword, generateSecretKey());
    wipe(identity.boxPrivate);
    wipe(identity.signPrivate);
    const badResponse = await fetch(`${api}/account/recovery`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        expectedRevision: 1,
        profile: { ...tampered, salt: 'AAAAAAAAAAAAAAAAAAAAAA' },
      }),
    });
    expect(badResponse.status).toBe(400);
    // The real recovery resets both factors, preserves vault access and revokes old sessions.
    const nextSecret = generateSecretKey(),
      recovered = new VaultClient(api!, cache());
    await recovered.recoverAccount(email, recoveryKey, nextPassword, nextSecret);
    expect(recovered.profile.credentialRevision).toBe(2);
    expect(recovered.accountFingerprint).toBe(fingerprintBefore);
    expect(JSON.stringify(recovered.vaults)).toContain('PRIVATE-ACCOUNT-PASSPORT');
    await expect(owner.sessions()).rejects.toThrow();
    // Old factors no longer sign in; the new factors and the same Recovery Key do.
    const stale = new VaultClient(api!, cache());
    await expect(stale.login(email, password, secret)).rejects.toThrow();
    const again = new VaultClient(api!, cache());
    await again.login(email, nextPassword, nextSecret);
    expect(again.profile.credentialRevision).toBe(2);
    const secondNextSecret = generateSecretKey(),
      retry = new VaultClient(api!, cache());
    await retry.recoverAccount(
      email,
      recoveryKey,
      'third master password for recovery',
      secondNextSecret,
    );
    expect(retry.profile.credentialRevision).toBe(3);
  });
});
