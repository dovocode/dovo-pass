import { ZxcvbnFactory } from '@zxcvbn-ts/core';
import * as common from '@zxcvbn-ts/language-common';
import * as english from '@zxcvbn-ts/language-en';
import { isActiveItem } from './collections';
import type { Item } from './schemas';
import type { HealthItem, HealthReport } from './health-report';

const maxPasswordLength = 256;
const estimator = new ZxcvbnFactory({
  dictionary: { ...common.dictionary, ...english.dictionary },
  graphs: common.adjacencyGraphs,
  translations: english.translations,
  maxLength: maxPasswordLength,
});

function checkAbort(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const error = new Error('Vault health check cancelled.');
    error.name = 'AbortError';
    throw error;
  }
}
function insecureWebsite(value: string): boolean {
  try {
    const url = new URL(value);
    const host = url.hostname.replace(/\.$/, '');
    return (
      url.protocol === 'http:' &&
      host !== 'localhost' &&
      !host.endsWith('.localhost') &&
      host !== '[::1]' &&
      !/^127(?:\.\d{1,3}){3}$/.test(host)
    );
  } catch {
    return false;
  }
}
function expiredDate(value: string, today: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return (
    !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value && value < today
  );
}

/** Only examines supplied decrypted records. No network, storage, logs or retained results. */
export async function analyzeVaultHealth(
  vaults: readonly { id: string; items: readonly Item[] }[],
  options: { signal?: AbortSignal; now?: Date } = {},
): Promise<HealthReport> {
  checkAbort(options.signal);
  const checkedAt = (options.now ?? new Date()).toISOString();
  const report: HealthReport = {
    checkedAt,
    activeItems: 0,
    passwordsChecked: 0,
    passwordsSkipped: 0,
    items: [],
  };
  const results: HealthItem[] = [];
  // Exact, case-sensitive comparison. References are discarded even after failure/cancellation.
  const passwords = new Map<string, HealthItem[]>();
  let nextYield = 0;
  try {
    for (const vault of vaults) {
      for (const item of vault.items) {
        checkAbort(options.signal);
        if (Date.now() >= nextYield) {
          await new Promise<void>((resolve) => setTimeout(resolve, 0));
          checkAbort(options.signal);
          nextYield = Date.now() + 12;
        }
        if (!isActiveItem(item)) continue;
        report.activeItems++;
        const result: HealthItem = { vaultId: vault.id, itemId: item.id, findings: [] };
        const password =
          item.kind === 'login'
            ? item.fields.find((f) => f.id === 'password' && f.type === 'secret')?.value
            : undefined;
        if (password) {
          const group = passwords.get(password);
          if (group) group.push(result);
          else passwords.set(password, [result]);
          if (password.length > maxPasswordLength) {
            report.passwordsSkipped++;
            result.findings.push({ kind: 'password-not-assessed' });
          } else {
            const userInputs = [
              item.title.slice(0, 100),
              ...item.fields
                .filter((f) => f.id === 'username' && f.type !== 'secret')
                .slice(0, 1)
                .map((f) => f.value.slice(0, 100)),
            ];
            const score = estimator.check(password, userInputs).score;
            report.passwordsChecked++;
            if (score <= 2) result.findings.push({ kind: 'weak-password', score });
          }
        }
        if (item.fields.some((f) => f.type === 'url' && insecureWebsite(f.value)))
          result.findings.push({ kind: 'insecure-website' });
        if (
          (item.kind === 'passport' || item.kind === 'document') &&
          item.fields.some(
            (f) =>
              f.type === 'date' &&
              /\b(expir(?:es|y|ation)|valid until)\b/i.test(`${f.id} ${f.label}`) &&
              expiredDate(f.value, checkedAt.slice(0, 10)),
          )
        )
          result.findings.push({ kind: 'expired-document' });
        results.push(result);
      }
    }
    checkAbort(options.signal);
    for (const group of passwords.values()) {
      if (group.length > 1)
        for (const result of group)
          result.findings.push({ kind: 'reused-password', itemCount: group.length });
    }
    report.items = results.filter((result) => result.findings.length > 0);
    return report;
  } finally {
    passwords.clear();
  }
}
