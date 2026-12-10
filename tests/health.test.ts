import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { analyzeVaultHealth } from '../packages/core/src/health';
import type { Item } from '../packages/core/src/schemas';

const now = new Date('2026-10-19T23:59:59.000Z');
function login(password: string, changes: Partial<Item> = {}): Item {
  return {
    id: randomUUID(),
    kind: 'login',
    title: 'Example account',
    notes: 'PRIVATE-NOTE',
    fields: [{ id: 'password', label: 'Password', type: 'secret', value: password }],
    attachments: [],
    favorite: false,
    updatedAt: now.toISOString(),
    totp: {
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      issuer: '',
      account: '',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
    ...changes,
  };
}
const vault = (items: Item[]) => ({ id: randomUUID(), items });
afterEach(() => vi.restoreAllMocks());

describe('local vault health', () => {
  it('estimates weak and strong passwords locally without returning secrets or personal data', async () => {
    const network = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Network forbidden'));
    const weak = login('password123');
    const strong = login('9mQ!c4Bz^2Kx&8Ha@7Tn5vR$');
    const source = vault([weak, strong]);
    const report = await analyzeVaultHealth([source], { now });
    expect(report).toMatchObject({ activeItems: 2, passwordsChecked: 2, passwordsSkipped: 0 });
    expect(report.items).toEqual([
      {
        vaultId: source.id,
        itemId: weak.id,
        findings: [{ kind: 'weak-password', score: expect.any(Number) }],
      },
    ]);
    const output = JSON.stringify(report);
    for (const value of ['password123', '9mQ!', 'PRIVATE-NOTE', weak.title, weak.totp!.secret])
      expect(output).not.toContain(value);
    expect(network).not.toHaveBeenCalled();
  });

  it('compares exact passwords across vaults, excluding hidden items, notes and empty passwords', async () => {
    const password = 'Reused_Exact-PRIVATE-Password-39817!';
    const first = login(password),
      second = login(password);
    const report = await analyzeVaultHealth(
      [
        vault([
          first,
          login(password.toLowerCase()),
          login(password, { archivedAt: now.toISOString() }),
          login(''),
        ]),
        vault([
          second,
          login(password, { trashedAt: now.toISOString() }),
          login(password, { kind: 'note' }),
        ]),
      ],
      { now },
    );
    expect(report.activeItems).toBe(5);
    expect(report.passwordsChecked).toBe(3);
    const reused = report.items.filter((i) => i.findings.some((f) => f.kind === 'reused-password'));
    expect(reused.map((i) => i.itemId).sort()).toEqual([first.id, second.id].sort());
    for (const result of reused)
      expect(result.findings).toContainEqual({ kind: 'reused-password', itemCount: 2 });
  });

  it('marks over-limit passwords unassessed while still finding their exact reuse', async () => {
    const report = await analyzeVaultHealth(
      [vault([login('x'.repeat(257)), login('x'.repeat(257))])],
      { now },
    );
    expect(report).toMatchObject({ passwordsChecked: 0, passwordsSkipped: 2 });
    for (const result of report.items) {
      expect(result.findings).toEqual([
        { kind: 'password-not-assessed' },
        { kind: 'reused-password', itemCount: 2 },
      ]);
    }
  });

  it('flags HTTP links without treating loopback development, HTTPS or malformed URLs as HTTP sites', async () => {
    const flagged = login('', {
      fields: [
        {
          id: 'website',
          label: 'Website',
          type: 'url',
          value: 'http://accounts.example.test:8080/login',
        },
      ],
    });
    const numericDomain = login('', {
      fields: [{ id: 'website', label: 'Website', type: 'url', value: 'http://127.example.test' }],
    });
    const safe = [
      'https://example.test',
      'http://localhost:5173',
      'http://dev.localhost.',
      'http://127.42.0.1',
      'http://[::1]',
      'invalid URL',
    ].map((value) =>
      login('', { fields: [{ id: 'website', label: 'Website', type: 'url', value }] }),
    );
    const report = await analyzeVaultHealth([vault([flagged, numericDomain, ...safe])], { now });
    expect(report.items).toHaveLength(2);
    expect(report.items[0]).toMatchObject({
      itemId: flagged.id,
      findings: [{ kind: 'insecure-website' }],
    });
    expect(JSON.stringify(report)).not.toContain('accounts.example');
  });

  it('checks document expiry dates strictly, including leap dates and the UTC day boundary', async () => {
    const document = (value: string, label = 'Expiry date') =>
      login('', {
        kind: 'document',
        fields: [{ id: randomUUID(), label, type: 'date', value }],
      });
    const expired = [document('2026-10-18'), document('2024-02-29', 'Valid until')];
    const others = [
      document('2026-10-19'),
      document('2026-10-20'),
      document('2026-02-29'),
      document('2026-13-01'),
      document('yesterday'),
      document('2000-01-01', 'Date of birth'),
    ];
    const report = await analyzeVaultHealth([vault([...expired, ...others])], { now });
    expect(report.items.map((i) => i.itemId)).toEqual(expired.map((i) => i.id));
    expect(report.items.every((i) => i.findings[0]?.kind === 'expired-document')).toBe(true);
    expect(JSON.stringify(report)).not.toContain('2026-10-18');
  });

  it('cancels before and during analysis, allowing the UI to close or lock safely', async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(analyzeVaultHealth([], { signal: controller.signal })).rejects.toMatchObject({
      name: 'AbortError',
    });
    const pending = new AbortController();
    const timer = setTimeout(() => pending.abort(), 0);
    try {
      await expect(
        analyzeVaultHealth([vault([login('password123')])], { signal: pending.signal }),
      ).rejects.toMatchObject({ name: 'AbortError' });
    } finally {
      clearTimeout(timer);
    }
    // Cancellation leaves no shared password groups or cached results for the next run.
    expect(
      (await analyzeVaultHealth([vault([login('Unique-after-abort-82314!')])])).items.some((i) =>
        i.findings.some((f) => f.kind === 'reused-password'),
      ),
    ).toBe(false);
  });
});
