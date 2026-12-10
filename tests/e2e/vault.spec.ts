import { test, expect, chromium, type Page } from '@playwright/test';
import { totpCode, type Totp } from '../../packages/core/src/index';
import { strToU8, zipSync } from 'fflate';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm, readFile, cp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
async function create(page: Page) {
  const email = `browser-${randomUUID()}@example.com`,
    password = 'browser test master password';
  await page.getByLabel('Email address', { exact: true }).fill(email);
  await page.getByLabel('Master password', { exact: true }).fill(password);
  const secret = await page.getByLabel('Your personal Secret Key', { exact: true }).inputValue();
  await expect(page.getByLabel('Your personal Secret Key', { exact: true })).toHaveValue(/^DP1-/);
  const recoveryKey = await page.getByLabel('Your Recovery Key', { exact: true }).inputValue();
  await expect(page.getByLabel('Your Recovery Key', { exact: true })).toHaveValue(/^DR1-/);
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Create my account', exact: true }).click();
  await expect(page.getByRole('heading', { name: /^All items/ })).toBeVisible();
  return { email, password, secret, recoveryKey };
}
test('keeps search, navigation and item details usable on desktop, tablet and phone', async ({
  page,
}) => {
  await page.goto('/');
  const credentials = await create(page);
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await page.getByLabel('Item type').selectOption('note');
  await page.getByLabel('Title', { exact: true }).fill('Responsive note');
  await page.getByLabel('Tags (comma separated)', { exact: true }).fill('Design');
  await page.getByRole('textbox', { name: 'Secure note', exact: true }).fill('A private note.');
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  const row = page.getByRole('button', { name: /Responsive note Secure note/ });
  await expect(row).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Responsive note', exact: true })).toBeVisible();
  await page.keyboard.press('Control+k');
  await expect(page.getByRole('textbox', { name: 'Search your vault', exact: true })).toBeFocused();
  await page.getByRole('textbox', { name: 'Search your vault', exact: true }).fill('Responsive');
  await expect(row).toBeVisible();
  await page.setViewportSize({ width: 800, height: 900 });
  await expect(row).toBeHidden();
  await expect(page.getByRole('heading', { name: 'Responsive note', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Back to items', exact: true }).click();
  await expect(row).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  const toggle = page.getByRole('button', { name: 'Open navigation', exact: true });
  await toggle.click();
  const navigation = page.getByRole('dialog', { name: 'Vault navigation', exact: true });
  await expect(navigation).toBeVisible();
  const account = navigation.getByRole('button', { name: 'Open account menu', exact: true });
  await expect(account).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(navigation.getByRole('button', { name: 'Lock vault', exact: true })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(account).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(navigation).toBeHidden();
  await expect(toggle).toBeFocused();
  await toggle.click();
  await navigation
    .getByRole('navigation', { name: 'Tags', exact: true })
    .getByRole('button', { name: 'Design', exact: true })
    .click();
  await expect(navigation).toBeHidden();
  await expect(page.getByRole('combobox', { name: 'Filter by tag', exact: true })).toHaveValue(
    'Design',
  );
  await row.click();
  await expect(page.getByRole('heading', { name: 'Responsive note', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Sync vaults', exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.getByRole('button', { name: 'Back to items', exact: true }).click();
  await expect(row).toBeVisible();
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await expect(page.getByRole('dialog', { name: 'New item', exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.getByRole('button', { name: 'Close dialog', exact: true }).click();
  await toggle.click();
  await navigation.getByRole('button', { name: 'Lock vault', exact: true }).click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByLabel('Email address', { exact: true }).fill(credentials.email);
  await page.getByLabel('Master password', { exact: true }).fill(credentials.password);
  await page.getByLabel('Your personal Secret Key', { exact: true }).fill(credentials.secret);
  await page.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
  await expect(toggle).toBeVisible();
  await expect(navigation).toBeHidden();
  await expect(row).toBeVisible();
});
test('reviews a new Emergency Kit, changes both account factors and unlocks the existing vault online and offline', async ({
  page,
  context,
}) => {
  await page.goto('/');
  const account = await create(page),
    nextPassword = 'updated browser master password';
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await page.getByLabel('Item type').selectOption('note');
  await page.getByLabel('Title', { exact: true }).fill('Survives account change');
  await page
    .getByRole('textbox', { name: 'Secure note', exact: true })
    .fill('PRIVATE-ROTATION-NOTE');
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(
    page.getByRole('heading', { name: 'Survives account change', exact: true }),
  ).toBeVisible();
  const writes: string[] = [];
  page.on('request', (request) => {
    if (request.postData()) writes.push(request.postData()!);
  });
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Change password or Secret Key', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Change account credentials', exact: true });
  await dialog.getByLabel('Current master password', { exact: true }).fill('incorrect password');
  await dialog.getByLabel('Current Secret Key', { exact: true }).fill(account.secret);
  await dialog.getByLabel('New master password', { exact: true }).fill(nextPassword);
  await dialog.getByLabel('Confirm new master password', { exact: true }).fill(nextPassword);
  await dialog.getByLabel('Regenerate my personal Secret Key too', { exact: true }).check();
  await dialog.getByRole('button', { name: 'Review credential change', exact: true }).click();
  await expect(dialog.getByRole('alert')).toContainText('incorrect');
  expect(writes.some((body) => body.includes('expectedRevision'))).toBe(false);
  await dialog.getByLabel('Current master password', { exact: true }).fill(account.password);
  await dialog.getByRole('button', { name: 'Review credential change', exact: true }).click();
  await expect(dialog.getByRole('status')).toContainText('Ready to apply credential revision 2');
  await expect(dialog.getByLabel('Current master password', { exact: true })).toHaveCount(0);
  await expect(
    dialog.getByRole('button', { name: 'Apply credential change', exact: true }),
  ).toBeDisabled();
  const download = page.waitForEvent('download');
  await dialog.getByRole('button', { name: 'Download updated Emergency Kit', exact: true }).click();
  const kit = await readFile((await (await download).path())!, 'utf8');
  const secret = kit.match(/Secret Key: (DP1-[A-Za-z0-9_-]{43})/)?.[1];
  expect(secret).toBeTruthy();
  expect(secret).not.toBe(account.secret);
  expect(kit).not.toContain(nextPassword);
  await dialog.getByRole('checkbox').check();
  await dialog.getByRole('button', { name: 'Apply credential change', exact: true }).click();
  await expect(dialog.getByRole('status')).toContainText('Account credentials updated');
  await dialog.getByRole('button', { name: 'Done', exact: true }).click();
  await page.getByRole('button', { name: 'Lock vault', exact: true }).first().click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByLabel('Email address', { exact: true }).fill(account.email);
  await page.getByLabel('Master password', { exact: true }).fill(account.password);
  await page.getByLabel('Your personal Secret Key', { exact: true }).fill(account.secret);
  await page.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('incorrect');
  await page.getByLabel('Master password', { exact: true }).fill(nextPassword);
  await page.getByLabel('Your personal Secret Key', { exact: true }).fill(secret!);
  await page.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
  await page.getByRole('button', { name: /Survives account change/ }).click();
  await expect(page.getByText('PRIVATE-ROTATION-NOTE', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Lock vault', exact: true }).first().click();
  await context.setOffline(true);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByLabel('Email address', { exact: true }).fill(account.email);
  await page.getByLabel('Master password', { exact: true }).fill(nextPassword);
  await page.getByLabel('Your personal Secret Key', { exact: true }).fill(secret!);
  await page.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
  await expect(page.getByText('Offline copy', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: /Survives account change/ }).click();
  await expect(page.getByText('PRIVATE-ROTATION-NOTE', { exact: true })).toBeVisible();
  for (const body of writes)
    for (const value of [
      account.password,
      account.secret,
      nextPassword,
      secret!,
      'PRIVATE-ROTATION-NOTE',
    ])
      expect(body).not.toContain(value);
  await context.setOffline(false);
});
test('recovers a locked-out account with the Recovery Key and rejects a wrong key', async ({
  page,
}) => {
  await page.goto('/');
  const account = await create(page),
    recoveredPassword = 'recovered browser master password';
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await page.getByLabel('Item type').selectOption('note');
  await page.getByLabel('Title', { exact: true }).fill('Survives account recovery');
  await page.getByRole('textbox', { name: 'Secure note', exact: true }).fill('RECOVERY-NOTE');
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(
    page.getByRole('heading', { name: 'Survives account recovery', exact: true }),
  ).toBeVisible();
  await page.getByRole('button', { name: 'Lock vault', exact: true }).first().click();
  await page.getByRole('button', { name: 'Recover', exact: true }).click();
  await page.getByLabel('Email address', { exact: true }).fill(account.email);
  await page.getByLabel('New master password', { exact: true }).fill(recoveredPassword);
  await expect(page.getByLabel('Your new personal Secret Key', { exact: true })).toHaveValue(
    /^DP1-/,
  );
  await page.getByRole('checkbox').check();
  await page.getByLabel('Recovery Key', { exact: true }).fill(`DR1-${'A'.repeat(43)}`);
  await page.getByRole('button', { name: 'Recover my account', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Recovery Key is incorrect');
  await page.getByLabel('Recovery Key', { exact: true }).fill(account.recoveryKey);
  await page.getByRole('button', { name: 'Recover my account', exact: true }).click();
  await expect(page.getByRole('heading', { name: /^All items/ })).toBeVisible();
  await page.getByRole('button', { name: /Survives account recovery/ }).click();
  await expect(page.getByText('RECOVERY-NOTE', { exact: true })).toBeVisible();
});

test('restores an earlier item revision from encrypted history', async ({ page }) => {
  await page.goto('/');
  await create(page);
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await page.getByLabel('Item type').selectOption('note');
  await page.getByLabel('Title', { exact: true }).fill('History e2e note');
  await page.getByRole('textbox', { name: 'Secure note', exact: true }).fill('VERSION-ONE');
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'History e2e note', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Edit item', exact: true }).click();
  await page.getByRole('textbox', { name: 'Secure note', exact: true }).fill('VERSION-TWO');
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(page.getByText('VERSION-TWO', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Item history', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Item history', exact: true });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText('VERSION-ONE', { exact: true })).toBeVisible();
  page.once('dialog', (confirmation) => void confirmation.accept());
  await dialog.getByRole('button', { name: 'Restore this revision', exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText('VERSION-ONE', { exact: true })).toBeVisible();
});

test('enrols in TOTP two-factor authentication and requires a code at sign-in', async ({
  page,
}) => {
  await page.goto('/');
  const account = await create(page);
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Two-factor authentication', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Two-factor authentication', exact: true });
  await dialog.getByRole('button', { name: 'Set up authenticator app', exact: true }).click();
  const secret = await dialog.getByLabel('Authenticator secret key', { exact: true }).inputValue();
  expect(secret).toMatch(/^[A-Z2-7]{32}$/);
  const codeNow = (): string =>
    totpCode({
      secret,
      issuer: 'Dovo Pass',
      account: account.email,
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    } satisfies Totp).code;
  const wrongNow = (): string => String((Number(codeNow()) + 1) % 1_000_000).padStart(6, '0');
  await dialog.getByLabel('Setup confirmation code', { exact: true }).fill(codeNow());
  await dialog.getByRole('button', { name: 'Confirm authenticator setup', exact: true }).click();
  await expect(dialog.getByText(/Recovery codes — save them now/)).toBeVisible();
  const codes = (await dialog.locator('textarea').inputValue()).split('\n');
  expect(codes).toHaveLength(8);
  await dialog.getByRole('checkbox').check();
  await dialog.getByRole('button', { name: 'Done', exact: true }).click();
  await expect(dialog).toBeHidden();
  await page.getByRole('button', { name: 'Lock vault', exact: true }).first().click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByLabel('Email address', { exact: true }).fill(account.email);
  await page.getByLabel('Master password', { exact: true }).fill(account.password);
  await page.getByLabel('Your personal Secret Key', { exact: true }).fill(account.secret);
  await page.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
  const prompt = page.getByRole('dialog', { name: 'Authenticator code', exact: true });
  await expect(prompt).toBeVisible();
  await prompt.getByLabel('Authenticator or recovery code', { exact: true }).fill(wrongNow());
  await prompt.getByRole('button', { name: 'Verify and sign in', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('authenticator code');
  await page.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
  await expect(prompt).toBeVisible();
  await prompt.getByLabel('Authenticator or recovery code', { exact: true }).fill(codeNow());
  await prompt.getByRole('button', { name: 'Verify and sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: /^All items/ })).toBeVisible();
});

test('creates a secure share link, opens it anonymously and revokes it', async ({ page }) => {
  await page.goto('/');
  await create(page);
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await page.getByLabel('Item type').selectOption('note');
  await page.getByLabel('Title', { exact: true }).fill('Shared e2e note');
  await page.getByRole('textbox', { name: 'Secure note', exact: true }).fill('SHARED-E2E-NOTE');
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Shared e2e note', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Secure link', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Secure share link', exact: true });
  await dialog.getByRole('button', { name: 'Create secure link', exact: true }).click();
  const url = await dialog.getByLabel('Secure link URL', { exact: true }).inputValue();
  expect(url).toMatch(/#\/share\/[0-9a-f-]{36}#[A-Za-z0-9_-]{43}$/);
  await dialog.getByRole('button', { name: 'Done', exact: true }).click();
  const recipient = await page.context().newPage();
  await recipient.goto(url);
  await expect(
    recipient.getByRole('heading', { name: 'Shared e2e note', exact: true }),
  ).toBeVisible();
  await expect(recipient.getByText('SHARED-E2E-NOTE', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Manage secure links', exact: true }).click();
  const manage = page.getByRole('dialog', { name: 'Secure share links', exact: true });
  await expect(manage.getByText('Shared e2e note', { exact: true })).toBeVisible();
  page.once('dialog', (confirmation) => void confirmation.accept());
  await manage.getByRole('button', { name: 'Revoke link', exact: true }).click();
  await expect(manage.getByText(/revoked/)).toBeVisible();
  await recipient.reload();
  await expect(recipient.getByRole('alert')).toContainText('no longer available');
});

test('manages encrypted session names, ends individual and other sessions and permits explicit sign-in again', async ({
  page,
  browser,
}) => {
  await page.goto('/');
  const account = await create(page);
  const otherContext = await browser.newContext(),
    other = await otherContext.newPage();
  try {
    await other.goto(page.url());
    await other.getByRole('button', { name: 'Sign in', exact: true }).click();
    await other.getByLabel('Email address', { exact: true }).fill(account.email);
    await other.getByLabel('Master password', { exact: true }).fill(account.password);
    await other.getByLabel('Your personal Secret Key', { exact: true }).fill(account.secret);
    await other.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
    await expect(other.getByRole('heading', { name: /^All items/ })).toBeVisible();
    const writes: string[] = [];
    other.on('request', (request) => {
      if (request.postData()) writes.push(request.postData()!);
    });
    await other.getByRole('button', { name: 'Account & security', exact: true }).click();
    await other.getByRole('button', { name: 'Manage server sessions', exact: true }).click();
    const secondSessions = other.getByRole('dialog', {
      name: 'Active server sessions',
      exact: true,
    });
    await expect(
      secondSessions.getByText('2 active server sessions', { exact: true }),
    ).toBeVisible();
    await secondSessions
      .getByLabel('Name this session', { exact: true })
      .fill('PRIVATE-OTHER-BROWSER');
    await secondSessions.getByRole('button', { name: 'Save session name', exact: true }).click();
    await expect(
      secondSessions.getByText('Session name saved encrypted.', { exact: true }),
    ).toBeVisible();
    expect(writes.join('')).not.toContain('PRIVATE-OTHER-BROWSER');
    await secondSessions.getByRole('button', { name: 'Close dialog', exact: true }).click();
    await page.getByRole('button', { name: 'Account & security', exact: true }).click();
    await page.getByRole('button', { name: 'Manage server sessions', exact: true }).click();
    const sessions = page.getByRole('dialog', { name: 'Active server sessions', exact: true });
    await expect(sessions.getByText('2 active server sessions', { exact: true })).toBeVisible();
    let auths = 0;
    other.on('request', (request) => {
      if (request.url().endsWith('/auth/verify')) auths++;
    });
    page.once('dialog', (dialog) => dialog.accept());
    await sessions
      .locator('.health-result')
      .filter({ hasText: 'PRIVATE-OTHER-BROWSER' })
      .getByRole('button', { name: 'End session', exact: true })
      .click();
    await expect(sessions.getByText('1 active server sessions', { exact: true })).toBeVisible();
    await other.getByRole('button', { name: 'Sync vaults', exact: true }).click();
    await expect(
      other.getByText('Your session has expired. Sign in again.', { exact: true }),
    ).toBeVisible();
    expect(auths).toBe(0);
    await other.getByRole('button', { name: 'Account & security', exact: true }).click();
    await other.getByRole('button', { name: 'Sign out', exact: true }).click();
    await other.getByRole('button', { name: 'Sign in', exact: true }).click();
    await other.getByLabel('Email address', { exact: true }).fill(account.email);
    await other.getByLabel('Master password', { exact: true }).fill(account.password);
    await other.getByLabel('Your personal Secret Key', { exact: true }).fill(account.secret);
    await other.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
    await expect(other.getByRole('heading', { name: /^All items/ })).toBeVisible();
    expect(auths).toBe(1);
    await sessions.getByRole('button', { name: 'Refresh sessions', exact: true }).click();
    await expect(sessions.getByText('2 active server sessions', { exact: true })).toBeVisible();
    page.once('dialog', (dialog) => dialog.accept());
    await sessions
      .getByRole('button', { name: 'End all other server sessions', exact: true })
      .click();
    await expect(sessions.getByText('1 active server sessions', { exact: true })).toBeVisible();
    await other.getByRole('button', { name: 'Sync vaults', exact: true }).click();
    await expect(
      other.getByText('Your session has expired. Sign in again.', { exact: true }),
    ).toBeVisible();
  } finally {
    await otherContext.close();
  }
});
test('reviews vault health locally, opens affected items and excludes archived credentials offline', async ({
  page,
  context,
}) => {
  await page.goto('/');
  await create(page);
  for (const title of ['Weak HTTP account', 'Reused account', 'Archived account']) {
    await page.getByRole('button', { name: 'New item', exact: true }).click();
    await page.getByLabel('Title', { exact: true }).fill(title);
    await page.getByLabel('Password', { exact: true }).fill('password123');
    await page.getByLabel('Website', { exact: true }).fill('http://example.test');
    await page.getByRole('button', { name: 'Save securely', exact: true }).click();
    await expect(page.getByRole('heading', { name: title, exact: true })).toBeVisible();
  }
  await page.getByRole('button', { name: 'Archive item', exact: true }).click();
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await page.getByLabel('Item type').selectOption('passport');
  await page.getByLabel('Title', { exact: true }).fill('Expired passport');
  await page.getByLabel('Expiry date', { exact: true }).fill('2000-01-01');
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Expired passport', exact: true })).toBeVisible();
  const requests: string[] = [];
  page.on('request', (request) => {
    if (new URL(request.url()).port === '3001') requests.push(request.url());
  });
  await page.getByRole('button', { name: 'Vault health', exact: true }).click();
  const report = page.getByRole('dialog', { name: 'Vault health', exact: true });
  await expect(report.getByRole('status')).toContainText('3 active items · 2 passwords assessed');
  await expect(report.getByRole('status')).toContainText('3 items to review');
  await expect(report.getByText(/Same password in 2 items/)).toHaveCount(2);
  await expect(report.getByText(/Weak password/)).toHaveCount(2);
  await expect(report.getByText(/HTTP website/)).toHaveCount(2);
  await expect(report.getByText(/Expired document/)).toHaveCount(1);
  await expect(report.getByText('Archived account', { exact: true })).toHaveCount(0);
  await expect(report.getByText('password123', { exact: true })).toHaveCount(0);
  expect(requests).toEqual([]);
  await report.getByRole('button', { name: /^Weak HTTP account/ }).click();
  await expect(page.getByRole('heading', { name: 'Weak HTTP account', exact: true })).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await context.setOffline(true);
  requests.length = 0;
  await page.getByRole('button', { name: 'Vault health', exact: true }).click();
  await expect(report.getByRole('status')).toContainText('3 items to review');
  expect(requests).toEqual([]);
  await report.getByRole('button', { name: 'Close dialog', exact: true }).click();
  await page.getByRole('button', { name: 'Lock vault', exact: true }).first().click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByText('Weak HTTP account', { exact: true })).toHaveCount(0);
  await context.setOffline(false);
});
test('creates a passport with encrypted attachment, custom fields and a secure note, then unlocks offline', async ({
  page,
  context,
}) => {
  await page.goto('/');
  const account = await create(page);
  await page.locator('.quick-add').getByRole('button', { name: 'Passport', exact: true }).click();
  await page.getByLabel('Title', { exact: true }).fill('Travel passport draft');
  await page
    .getByRole('textbox', { name: 'Passport number', exact: true })
    .fill('PRIVATE-PASSPORT-123');
  await page.getByLabel('Full name', { exact: true }).fill('Alex Example');
  await page.getByRole('button', { name: 'Add custom field' }).click();
  await page.getByLabel('Field 8 label').fill('Visa reference');
  await page.getByLabel('Visa reference', { exact: true }).fill('VISA-987');
  // Hold a real file read open while editing, so stale editor state cannot replace new text.
  await page.evaluate(() => {
    const read = File.prototype.arrayBuffer;
    File.prototype.arrayBuffer = function () {
      return new Promise<ArrayBuffer>((resolve, reject) => {
        window.addEventListener(
          'release-test-attachment',
          () => {
            File.prototype.arrayBuffer = read;
            void read.call(this).then(resolve, reject);
          },
          { once: true },
        );
      });
    };
  });
  await page.getByLabel('Attach files').setInputFiles({
    name: 'passport-scan.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('test private passport scan'),
  });
  await expect(page.getByRole('button', { name: 'Save securely', exact: true })).toBeDisabled();
  await expect(page.getByLabel('Attach files')).toBeDisabled();
  await page.getByLabel('Title', { exact: true }).fill('Travel passport');
  await page.evaluate(() => window.dispatchEvent(new Event('release-test-attachment')));
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Travel passport', exact: true })).toBeVisible();
  await expect(page.getByText('PRIVATE-PASSPORT-123', { exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Reveal Passport number', exact: true }).click();
  await expect(page.getByText('PRIVATE-PASSPORT-123', { exact: true })).toBeVisible();
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: /passport-scan.txt/ }).click();
  const download = await downloadPromise;
  expect(await readFile((await download.path())!, 'utf8')).toBe('test private passport scan');
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await page.getByLabel('Item type').selectOption('note');
  await page.getByLabel('Title', { exact: true }).fill('Private recovery instructions');
  await page
    .getByRole('textbox', { name: 'Secure note', exact: true })
    .fill('Only trusted people should read this.');
  await page
    .getByLabel('One-time password setup key or otpauth URI')
    .fill('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(page.getByLabel('One-time password code')).toHaveText(/^\d{6}$/);
  await expect(
    page.getByText('Only trusted people should read this.', { exact: true }),
  ).toBeVisible();
  await page.getByRole('button', { name: 'Lock vault', exact: true }).first().click();
  await expect(
    page.getByText('Only trusted people should read this.', { exact: true }),
  ).toHaveCount(0);
  await context.setOffline(true);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByLabel('Email address', { exact: true }).fill(account.email);
  await page.getByLabel('Master password', { exact: true }).fill(account.password);
  await page.getByLabel('Your personal Secret Key', { exact: true }).fill(account.secret);
  await page.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
  await expect(page.getByText('Offline copy', { exact: true })).toBeVisible();
  const requests: string[] = [];
  page.on('request', (request) => requests.push(request.url()));
  await page.getByLabel('Search your vault', { exact: true }).fill('PASSPORT-SCAN');
  await expect(page.getByRole('button', { name: /Travel passport/ })).toBeVisible();
  await expect(page.getByRole('button', { name: /Private recovery instructions/ })).toHaveCount(0);
  await page.getByLabel('Search your vault', { exact: true }).fill('PRIVATE-PASSPORT-123');
  await expect(page.getByRole('button', { name: /Travel passport/ })).toHaveCount(0);
  await page.getByLabel('Search your vault', { exact: true }).fill('trusted people');
  expect(requests).toEqual([]);
  await page.getByRole('button', { name: /Private recovery instructions/ }).click();
  await expect(
    page.getByText('Only trusted people should read this.', { exact: true }),
  ).toBeVisible();
  await context.setOffline(false);
});
test('standalone Chrome extension creates an account and saves a login under its production CSP', async () => {
  const profile = await mkdtemp(join(tmpdir(), 'dovo-pass-extension-')),
    extension = resolve('apps/extension/dist');
  const browser = await chromium.launchPersistentContext(profile, {
    channel: 'chromium',
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  try {
    let worker = browser.serviceWorkers()[0];
    if (!worker) worker = await browser.waitForEvent('serviceworker');
    const extensionId = new URL(worker.url()).host,
      page = await browser.newPage();
    await page.goto(`chrome-extension://${extensionId}/index.html`);
    await create(page);
    await page.getByRole('button', { name: 'New item', exact: true }).click();
    await page.getByLabel('Title', { exact: true }).fill('My browser login');
    await page.getByRole('textbox', { name: 'Username', exact: true }).fill('test@example.com');
    await page
      .getByRole('textbox', { name: 'Password', exact: true })
      .fill('browser-private-password');
    await page.getByRole('textbox', { name: 'Website', exact: true }).fill('https://example.com');
    await page.getByRole('button', { name: 'Save securely', exact: true }).click();
    await expect(
      page.getByRole('heading', { name: 'My browser login', exact: true }),
    ).toBeVisible();
    await expect(page.getByText('browser-private-password', { exact: true })).toHaveCount(0);
  } finally {
    await browser.close();
    await rm(profile, { recursive: true, force: true });
  }
});

// A copy receives an explicit test host permission because Playwright cannot click
// Chrome's browser toolbar to grant activeTab. Production permissions stay unchanged.
test('Chrome capture and fill preserve exact-origin checks', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'dovo-pass-autofill-'));
  const extension = join(temp, 'extension');
  await cp(resolve('apps/extension/dist'), extension, { recursive: true });
  const manifest = JSON.parse(await readFile(join(extension, 'manifest.json'), 'utf8'));
  manifest.host_permissions.push('https://login.dovo.test/*', 'https://elsewhere.dovo.test/*');
  await writeFile(join(extension, 'manifest.json'), JSON.stringify(manifest));
  const context = await chromium.launchPersistentContext(join(temp, 'profile'), {
    channel: 'chromium',
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  try {
    await context.route('https://login.dovo.test/**', (route) =>
      route.fulfill({
        contentType: 'text/html',
        body: '<!doctype html><title>Test account</title><form><input autocomplete="username" value="capture@example.com"><input type="password" autocomplete="current-password" value="captured-secret"><button type="submit">Sign in</button></form>',
      }),
    );
    const target = await context.newPage();
    await target.goto('https://login.dovo.test/login');
    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
    const tabId = await worker.evaluate(async () => {
      const extensionGlobal = globalThis as typeof globalThis & {
        chrome: { tabs: { query(query: object): Promise<{ id?: number; url?: string }[]> } };
      };
      return (await extensionGlobal.chrome.tabs.query({})).find((t) =>
        t.url?.startsWith('https://login.dovo.test/'),
      )!.id!;
    });
    const page = await context.newPage();
    await page.goto(`chrome-extension://${new URL(worker.url()).host}/index.html?target=${tabId}`);
    await create(page);
    await page.getByRole('button', { name: 'New item', exact: true }).click();
    await page.getByRole('button', { name: 'Capture login from current tab', exact: true }).click();
    await expect(page.getByRole('textbox', { name: 'Username', exact: true })).toHaveValue(
      'capture@example.com',
    );
    await expect(page.getByRole('textbox', { name: 'Password', exact: true })).toHaveValue(
      'captured-secret',
    );
    await expect(page.getByRole('textbox', { name: 'Website', exact: true })).toHaveValue(
      'https://login.dovo.test',
    );
    await page.getByRole('button', { name: 'Save securely', exact: true }).click();
    await target.locator('input').first().fill('');
    await target.locator('input[type=password]').fill('');
    await page.getByRole('button', { name: 'Fill in current tab', exact: true }).click();
    await expect(target.locator('input').first()).toHaveValue('capture@example.com');
    await expect(target.locator('input[type=password]')).toHaveValue('captured-secret');
    await context.route('https://elsewhere.dovo.test/**', (route) =>
      route.fulfill({ contentType: 'text/html', body: '<input type=password>' }),
    );
    await target.goto('https://elsewhere.dovo.test/');
    await page.bringToFront();
    await page.getByRole('button', { name: 'Fill in current tab', exact: true }).click();
    await expect(page.getByRole('alert')).toContainText('different origin');
  } finally {
    await context.close();
    await rm(temp, { recursive: true, force: true });
  }
});

test('reviews migration locally, cancels without writes, queues encrypted imports and restores a downloaded backup into another account', async ({
  page,
  context,
}) => {
  await page.goto('/');
  const source = await create(page),
    writes: string[] = [];
  page.on('request', (r) => {
    if (r.method() === 'PUT' && r.url().includes('/items/')) writes.push(r.postData() ?? '');
  });
  const csv = {
    name: 'credentials.csv',
    mimeType: 'text/csv',
    buffer: Buffer.from(
      'Title,Url,Username,Password,Notes,OTPAuth\nImported bank,https://bank.example.com,private-user,PRIVATE-MIGRATED-PASSWORD,Private import notes,GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    ),
  };
  async function reviewCsv() {
    await page.getByRole('button', { name: 'Import or restore', exact: true }).click();
    await page.getByLabel('Source format', { exact: true }).selectOption('1password-csv');
    await page.getByLabel('Import file', { exact: true }).setInputFiles(csv);
    await page.getByRole('button', { name: 'Review import', exact: true }).click();
    await expect(page.getByRole('status')).toContainText('1 items ready');
  }
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await reviewCsv();
  expect(writes).toHaveLength(0);
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(page.getByRole('button', { name: /Imported bank/ })).toHaveCount(0);
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await reviewCsv();
  await context.setOffline(true);
  await page.getByRole('button', { name: 'Import items', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('encrypted local drafts await sync');
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  await expect(page.getByRole('button', { name: /Imported bank/ })).toHaveCount(1);
  await context.setOffline(false);
  await page.getByRole('button', { name: 'Sync vaults', exact: true }).click();
  await page.getByRole('button', { name: /Imported bank/ }).click();
  await expect(page.getByLabel('One-time password code')).toHaveText(/^\d{6}$/);
  await expect(page.getByText('PRIVATE-MIGRATED-PASSWORD', { exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  const downloaded = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export encrypted backup', exact: true }).click();
  const backup = await readFile((await (await downloaded).path())!);
  expect(backup.toString()).not.toContain('PRIVATE-MIGRATED-PASSWORD');
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await create(page);
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Import or restore', exact: true }).click();
  await page
    .getByLabel('Import file', { exact: true })
    .setInputFiles({ name: 'backup.json', mimeType: 'application/json', buffer: backup });
  await page.getByLabel('Original master password', { exact: true }).fill(source.password);
  await page.getByLabel('Original Secret Key', { exact: true }).fill(source.secret);
  await page.getByRole('button', { name: 'Review import', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('1 items ready');
  await expect(page.getByLabel('Original master password')).toHaveCount(0);
  await page.getByRole('button', { name: 'Import items', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('1 items saved');
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  await page.getByRole('button', { name: /Imported bank/ }).click();
  await expect(page.getByLabel('One-time password code')).toHaveText(/^\d{6}$/);
  await page.getByRole('button', { name: 'Reveal Password', exact: true }).click();
  await expect(page.getByText('PRIVATE-MIGRATED-PASSWORD', { exact: true })).toBeVisible();
  for (const body of writes) expect(body).not.toContain('PRIVATE-MIGRATED-PASSWORD');
});

test('imports a 1PUX export through local review', async ({ page }) => {
  await page.goto('/');
  await create(page);
  const zip = zipSync({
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
                    overview: { title: 'PUX-E2E-ITEM', url: 'https://example.com/' },
                    details: {
                      loginFields: [
                        { value: 'pux-e2e-user', designation: 'username' },
                        { value: 'PUX-E2E-PASSWORD', designation: 'password' },
                      ],
                      sections: [
                        {
                          title: 'Security',
                          fields: [
                            { title: 'PIN', id: 'pin', value: { concealed: 'PUX-E2E-PIN' } },
                          ],
                        },
                      ],
                    },
                  },
                ],
              },
            ],
          },
        ],
      }),
    ),
  });
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Import or restore', exact: true }).click();
  await page.getByLabel('Source format', { exact: true }).selectOption('1password-1pux');
  await page.getByLabel('Import file', { exact: true }).setInputFiles({
    name: 'export.1pux',
    mimeType: 'application/zip',
    buffer: Buffer.from(zip),
  });
  await page.getByRole('button', { name: 'Review import', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('1 items ready');
  await page.getByRole('button', { name: 'Import items', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('1 items saved');
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  await page.getByRole('button', { name: /PUX-E2E-ITEM/ }).click();
  await expect(page.getByRole('heading', { name: 'PUX-E2E-ITEM', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Reveal Password', exact: true }).click();
  await expect(page.getByText('PUX-E2E-PASSWORD', { exact: true })).toBeVisible();
});

test('imports an unencrypted Proton Pass ZIP export through local review', async ({ page }) => {
  await page.goto('/');
  await create(page);
  const zip = zipSync({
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
                folderId: null,
                state: 1,
                pinned: false,
                modifyTime: 1700000100,
                files: [],
                data: {
                  type: 'login',
                  metadata: { name: 'PROTON-E2E-ITEM', note: '' },
                  content: {
                    itemUsername: 'proton-e2e-user',
                    itemEmail: '',
                    password: 'PROTON-E2E-PASSWORD',
                    urls: ['https://example.com'],
                    totpUri: '',
                    passkeys: [],
                    autofillUrls: [],
                  },
                  extraFields: [],
                },
              },
            ],
          },
        },
      }),
    ),
  });
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Import or restore', exact: true }).click();
  await page.getByLabel('Source format', { exact: true }).selectOption('proton-zip');
  await page.getByLabel('Import file', { exact: true }).setInputFiles({
    name: 'Proton Pass_export.zip',
    mimeType: 'application/zip',
    buffer: Buffer.from(zip),
  });
  await page.getByRole('button', { name: 'Review import', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('1 items ready');
  await page.getByRole('button', { name: 'Import items', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('1 items saved');
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  await page.getByRole('button', { name: /PROTON-E2E-ITEM/ }).click();
  await expect(page.getByRole('heading', { name: 'PROTON-E2E-ITEM', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Reveal Password', exact: true }).click();
  await expect(page.getByText('PROTON-E2E-PASSWORD', { exact: true })).toBeVisible();
});

test('retries an interrupted migration review without duplicate items', async ({ page }) => {
  await page.goto('/');
  await create(page);
  let saves = 0,
    interrupted = false;
  await page.route('**/vaults/*/items/*', async (route) => {
    if (route.request().method() === 'PUT') {
      saves++;
      if (saves === 2) {
        interrupted = true;
        await route.fulfill({
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Test interruption' }),
        });
        return;
      }
    }
    await route.continue();
  });
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Import or restore', exact: true }).click();
  await page.getByLabel('Source format').selectOption('browser-csv');
  await page.getByLabel('Import file').setInputFiles({
    name: 'browser.csv',
    mimeType: 'text/csv',
    buffer: Buffer.from(
      'name,url,username,password\nFirst retry,https://first.example.com,u,p\nSecond retry,https://second.example.com,u,p',
    ),
  });
  await page.getByRole('button', { name: 'Review import', exact: true }).click();
  await page.getByRole('button', { name: 'Import items', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Test interruption');
  expect(interrupted).toBe(true);
  await expect(page.getByLabel('Destination vault')).toBeDisabled();
  await page.getByRole('button', { name: 'Retry import', exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: '2 items saved' })).toBeVisible();
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  expect(saves).toBe(3);
  await expect(page.getByRole('button', { name: /First retry/ })).toHaveCount(1);
  await expect(page.getByRole('button', { name: /Second retry/ })).toHaveCount(1);
});

test('tags, archives, trashes, restores and permanently deletes encrypted records and files', async ({
  page,
  context,
}) => {
  await page.goto('/');
  await create(page);
  await page.getByRole('button', { name: 'New item', exact: true }).click();
  await page.getByLabel('Title', { exact: true }).fill('Lifecycle login');
  await page.getByRole('textbox', { name: 'Username', exact: true }).fill('lifecycle-user');
  await page
    .getByRole('textbox', { name: 'Password', exact: true })
    .fill('LIFECYCLE-PRIVATE-PASSWORD');
  await page.getByRole('textbox', { name: 'Website', exact: true }).fill('https://example.com');
  await page.getByLabel('Tags (comma separated)', { exact: true }).fill('Travel, Identity, travel');
  await page.getByLabel('Attach files', { exact: true }).setInputFiles({
    name: 'lifecycle.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('private lifecycle file'),
  });
  await page.getByRole('button', { name: 'Save securely', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Lifecycle login', exact: true })).toBeVisible();
  const requests: string[] = [];
  page.on('request', (r) => requests.push(r.url()));
  await page.getByLabel('Search your vault', { exact: true }).fill('TRAVEL');
  await expect(page.getByRole('button', { name: /Lifecycle login/ })).toHaveCount(1);
  await page.getByLabel('Filter by tag', { exact: true }).selectOption('Identity');
  await expect(page.getByRole('button', { name: /Lifecycle login/ })).toHaveCount(1);
  expect(requests).toHaveLength(0);
  await page.getByLabel('Search your vault', { exact: true }).fill('');
  await page.getByRole('button', { name: /Lifecycle login/ }).click();
  await context.setOffline(true);
  await page.getByRole('button', { name: 'Archive item', exact: true }).click();
  await expect(page.getByRole('button', { name: /Lifecycle login/ })).toHaveCount(0);
  await page
    .locator('.sidebar')
    .getByRole('button', { name: /^Archive/ })
    .click();
  await page.getByRole('button', { name: /Lifecycle login/ }).click();
  await expect(page.getByText('Restore this item before', { exact: false })).toBeVisible();
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: /lifecycle.txt/ }).click();
  expect(await readFile((await (await downloadPromise).path())!, 'utf8')).toBe(
    'private lifecycle file',
  );
  await context.setOffline(false);
  await page.getByRole('button', { name: 'Sync vaults', exact: true }).click();
  await page.getByRole('button', { name: 'Move to trash', exact: true }).click();
  await expect(page.getByRole('button', { name: /Lifecycle login/ })).toHaveCount(0);
  await page
    .locator('.sidebar')
    .getByRole('button', { name: /^Trash/ })
    .click();
  await page.getByRole('button', { name: /Lifecycle login/ }).click();
  await expect(page.getByRole('button', { name: 'Edit item', exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Restore to archive', exact: true }).click();
  await page
    .locator('.sidebar')
    .getByRole('button', { name: /^Archive/ })
    .click();
  await page.getByRole('button', { name: /Lifecycle login/ }).click();
  await page.getByRole('button', { name: 'Restore to active', exact: true }).click();
  await page
    .locator('.sidebar')
    .getByRole('button', { name: /^All items/ })
    .click();
  await page.getByRole('button', { name: /Lifecycle login/ }).click();
  await expect(page.getByRole('heading', { name: 'Lifecycle login', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Move to trash', exact: true }).click();
  await page
    .locator('.sidebar')
    .getByRole('button', { name: /^Trash/ })
    .click();
  await page.getByRole('button', { name: /Lifecycle login/ }).click();
  page.once('dialog', (dialog) => dialog.accept());
  await page.getByRole('button', { name: 'Permanently delete', exact: true }).click();
  await expect(page.getByRole('button', { name: /Lifecycle login/ })).toHaveCount(0);
});
