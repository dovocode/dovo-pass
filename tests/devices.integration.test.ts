import { beforeAll, afterAll, describe, expect, it } from 'vitest';
import { Pool } from 'pg';
import {
  VaultClient,
  ready,
  uuid,
  generateSecretKey,
  generateDeviceKey,
  encode,
  type Cache,
} from '../packages/core/src/index';

const api = process.env.TEST_API_URL,
  suite = api ? describe : describe.skip;
const password = 'device integration master password';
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
async function account(name = 'Device session') {
  const local = cache(),
    client = new VaultClient(api!, local, false, name),
    secret = generateSecretKey(),
    email = `device-${uuid()}@example.test`;
  await client.register(email, password, secret);
  return { client, local, secret, email };
}
const db = () =>
  new Pool({
    connectionString:
      process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
  });
beforeAll(() => ready);
afterAll(async () => {
  await db().end();
});

suite('device key registration and revocation', () => {
  it('enrols a device, binds sessions to it, and revocation blocks resume and sync', async () => {
    const owner = await account('Device owner session');
    const deviceId = await owner.client.enrolCurrentDevice('Test device');
    expect(owner.client.currentDeviceId).toBe(deviceId);
    expect(await owner.client.enrolCurrentDevice('Test device')).toBe(deviceId);
    const listed = await owner.client.devices();
    expect(listed).toHaveLength(1);
    expect(listed[0]).toMatchObject({ id: deviceId, label: 'Test device', revokedAt: null });
    const exportedKey = owner.client.exportDeviceKey()!;
    const payload = owner.client.exportDeviceIdentity();
    expect(payload).toContain(deviceId);
    // A second client presenting the device key signs in with it bound to the session.
    const secondCache = cache(),
      second = new VaultClient(api!, secondCache, false, 'Second device session');
    second.importDeviceKey(exportedKey);
    await second.login(owner.email, password, owner.secret);
    const pool = db();
    try {
      const sessions = await pool.query<{ device_id: string | null }>(
        'SELECT device_id FROM sessions WHERE account_id=$1 AND expires_at>now()',
        [second.profile.id],
      );
      expect(sessions.rows.some((row) => row.device_id === deviceId)).toBe(true);
    } finally {
      await pool.end();
    }
    // Revocation from the owner session kills the device-bound session and blocks resume.
    await owner.client.revokeDevice(deviceId);
    expect(owner.client.currentDeviceId).toBeNull();
    expect((await owner.client.devices())[0]!.revokedAt).not.toBeNull();
    await expect(second.sync()).rejects.toThrow();
    const resumed = new VaultClient(api!, secondCache, false, 'Resumed device session');
    await expect(resumed.resumeDevice(payload)).rejects.toThrow('revoked');
    expect(resumed.unlocked).toBe(false);
    // Password sign-in without the revoked key still works.
    const fresh = new VaultClient(api!, cache());
    await fresh.login(owner.email, password, owner.secret);
    expect(fresh.unlocked).toBe(true);
    // Presenting a different key under the enrolled device ID is rejected.
    const impostor = generateDeviceKey(deviceId),
      wrong = new VaultClient(api!, cache());
    wrong.importDeviceKey(
      JSON.stringify({
        id: impostor.id,
        publicKey: impostor.publicKey,
        signPrivate: encode(impostor.signPrivate),
      }),
    );
    await expect(wrong.login(owner.email, password, owner.secret)).rejects.toThrow();
  });
  it('isolates devices per account', async () => {
    const first = await account('First device owner'),
      second = await account('Second device owner');
    const deviceId = await first.client.enrolCurrentDevice('First device');
    expect(await second.client.devices()).toEqual([]);
    await expect(second.client.revokeDevice(deviceId)).rejects.toThrow();
    expect((await first.client.devices())[0]!.revokedAt).toBeNull();
  });
});
