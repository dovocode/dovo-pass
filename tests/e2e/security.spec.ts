import { test, expect, chromium, type Page } from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { mkdtemp, cp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  generateRegistrationOptions,
  generateAuthenticationOptions,
  verifyRegistrationResponse,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import {
  registrationCredentialSchema,
  authenticationCredentialSchema,
  createOptionsSchema,
  getOptionsSchema,
} from '../../packages/passkeys/src/protocol';

async function create(page: Page) {
  const email = `security-${randomUUID()}@example.com`,
    password = 'browser test master password';
  await page.getByLabel('Email address', { exact: true }).fill(email);
  await page.getByLabel('Master password', { exact: true }).fill(password);
  const secret = await page.getByLabel('Your personal Secret Key', { exact: true }).inputValue();
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Create my account', exact: true }).click();
  await expect(page.getByRole('heading', { name: /^All items/ })).toBeVisible();
  return { email, password, secret };
}
async function unlock(page: Page, account: Awaited<ReturnType<typeof create>>) {
  await page.getByLabel('Email address', { exact: true }).fill(account.email);
  await page.getByLabel('Master password', { exact: true }).fill(account.password);
  await page.getByLabel('Your personal Secret Key', { exact: true }).fill(account.secret);
  await page.getByRole('button', { name: 'Unlock Dovo Pass', exact: true }).click();
}
test('PRF device unlock stores ciphertext, works offline, rejects tampering and can be disabled', async ({
  page,
  context,
}) => {
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      hasPrf: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  await page.goto('/');
  const account = await create(page);
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Enable device authentication', exact: true }).click();
  await expect(
    page.getByRole('button', { name: 'Disable device authentication', exact: true }),
  ).toBeVisible();
  const stored = await page.evaluate(() => localStorage.getItem('dovo-pass:device-unlock:v1'));
  expect(stored).toBeTruthy();
  for (const secret of [account.password, account.secret, 'boxPrivate', 'signPrivate'])
    expect(stored).not.toContain(secret);
  await page.getByRole('button', { name: 'Close dialog', exact: true }).click();
  await page.getByRole('button', { name: 'Lock vault', exact: true }).first().click();
  await context.setOffline(true);
  await page
    .getByRole('button', { name: 'Unlock with device authentication', exact: true })
    .click();
  await expect(page.getByText('Offline copy', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Lock vault', exact: true }).first().click();
  await page.evaluate(() => {
    const key = 'dovo-pass:device-unlock:v1',
      value = JSON.parse(localStorage.getItem(key)!);
    value.payload.data = (value.payload.data[0] === 'A' ? 'B' : 'A') + value.payload.data.slice(1);
    localStorage.setItem(key, JSON.stringify(value));
  });
  await page
    .getByRole('button', { name: 'Unlock with device authentication', exact: true })
    .click();
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.getByRole('heading', { name: /^All items/ })).toHaveCount(0);
  await page.evaluate(
    (value) => localStorage.setItem('dovo-pass:device-unlock:v1', value!),
    stored,
  );
  await page
    .getByRole('button', { name: 'Unlock with device authentication', exact: true })
    .click();
  await expect(page.getByText('Offline copy', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Disable device authentication', exact: true }).click();
  await expect(
    page.getByRole('button', { name: 'Enable device authentication', exact: true }),
  ).toBeVisible();
  expect(await page.evaluate(() => localStorage.getItem('dovo-pass:device-unlock:v1'))).toBeNull();
});

test('device unlock refuses a platform authenticator without PRF key protection', async ({
  page,
  context,
}) => {
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      hasPrf: false,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  await page.goto('/');
  await create(page);
  await page.getByRole('button', { name: 'Account & security', exact: true }).click();
  await page.getByRole('button', { name: 'Enable device authentication', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('does not support protected PRF unlock');
  expect(await page.evaluate(() => localStorage.getItem('dovo-pass:device-unlock:v1'))).toBeNull();
});

test('Chrome passkeys require fresh unlock and consent, verify independently, and cancel on abort/navigation', async () => {
  test.setTimeout(120000);
  const temp = await mkdtemp(join(tmpdir(), 'dovo-pass-passkey-e2e-')),
    extension = join(temp, 'extension');
  await cp(resolve('apps/extension/dist'), extension, { recursive: true });
  const manifest = JSON.parse(await readFile(join(extension, 'manifest.json'), 'utf8'));
  manifest.host_permissions.push('https://login.example.com/*');
  await writeFile(join(extension, 'manifest.json'), JSON.stringify(manifest));
  const context = await chromium.launchPersistentContext(join(temp, 'profile'), {
    channel: 'chromium',
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  try {
    await context.route('https://login.example.com/**', (route) =>
      route.fulfill({
        contentType: 'text/html',
        headers: { 'Content-Security-Policy': "default-src 'none'; script-src 'self'" },
        body: '<!doctype html><title>Website passkey test</title><h1>Example</h1>',
      }),
    );
    const target = await context.newPage();
    await target.goto('https://login.example.com/');
    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
    const tabId = await worker.evaluate(async () => {
      const api = Reflect.get(globalThis, 'chrome') as {
        tabs: { query(value: object): Promise<{ id: number; url?: string }[]> };
      };
      return (await api.tabs.query({})).find((t) => t.url === 'https://login.example.com/')!.id;
    });
    const extensionId = new URL(worker.url()).host;
    const vault = await context.newPage();
    await vault.goto(`chrome-extension://${extensionId}/index.html?target=${tabId}`);
    const account = await create(vault);
    await vault.getByRole('button', { name: 'Account & security', exact: true }).click();
    await vault.getByRole('button', { name: 'Enable passkeys on this site', exact: true }).click();
    await expect(vault.getByRole('alert')).toHaveCount(0);
    await expect(
      vault.getByText('Dovo Pass passkeys enabled for this site.', { exact: true }),
    ).toBeVisible();
    const creation = createOptionsSchema.parse(
      await generateRegistrationOptions({
        rpName: 'Example',
        rpID: 'example.com',
        userName: 'alice@example.com',
        userDisplayName: 'Alice',
        supportedAlgorithmIDs: [-7],
        attestationType: 'none',
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      }),
    );
    const approvalPromise = context.waitForEvent('page', {
      predicate: (p) => p !== target && p !== vault,
    });
    await target.evaluate((options) => {
      const request = navigator.credentials.create({
        publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
      });
      Reflect.set(
        window,
        'passkeyResult',
        request
          .then((credential) =>
            credential instanceof PublicKeyCredential ? credential.toJSON() : null,
          )
          .catch((error: Error) => {
            Reflect.set(window, 'passkeyError', error.message);
            return { error: error.message };
          }),
      );
    }, creation);
    const approval = await Promise.race([
      approvalPromise,
      target
        .waitForFunction(() => typeof Reflect.get(window, 'passkeyError') === 'string')
        .then(async () => {
          throw new Error(String(await target.evaluate(() => Reflect.get(window, 'passkeyError'))));
        }),
    ]);
    await approval.waitForURL(/passkey=/);
    await expect(approval.getByRole('button', { name: 'Approve and save passkey' })).toHaveCount(0);
    await unlock(approval, account);
    await expect(approval.getByText('https://login.example.com', { exact: true })).toBeVisible();
    await approval.getByRole('button', { name: 'Approve and save passkey', exact: true }).click();
    const registration = registrationCredentialSchema.parse(
      await target.evaluate(() => Reflect.get(window, 'passkeyResult')),
    );
    const verified = await verifyRegistrationResponse({
      response: {
        ...registration,
        authenticatorAttachment: registration.authenticatorAttachment ?? undefined,
      },
      expectedChallenge: creation.challenge,
      expectedOrigin: 'https://login.example.com',
      expectedRPID: 'example.com',
      requireUserVerification: true,
    });
    expect(verified.verified).toBe(true);
    if (!verified.registrationInfo) throw new Error('No verified registration.');
    const get = getOptionsSchema.parse(
      await generateAuthenticationOptions({
        rpID: 'example.com',
        userVerification: 'required',
        allowCredentials: [{ id: registration.id }],
      }),
    );
    const nextApproval = context.waitForEvent('page');
    await target.evaluate((options) => {
      const controller = new AbortController();
      Reflect.set(window, 'passkeyAbort', controller);
      Reflect.deleteProperty(window, 'passkeyError');
      Reflect.set(
        window,
        'passkeyResult',
        navigator.credentials
          .get({
            publicKey: PublicKeyCredential.parseRequestOptionsFromJSON({
              ...options,
              extensions: {},
            }),
            signal: controller.signal,
          })
          .then((credential) =>
            credential instanceof PublicKeyCredential ? credential.toJSON() : null,
          )
          .catch((error: Error) => {
            Reflect.set(window, 'passkeyError', error.message);
            return { error: error.message };
          }),
      );
    }, get);
    const signin = await Promise.race([
      nextApproval,
      target
        .waitForFunction(() => typeof Reflect.get(window, 'passkeyError') === 'string')
        .then(async () => {
          throw new Error(String(await target.evaluate(() => Reflect.get(window, 'passkeyError'))));
        }),
    ]);
    await signin.waitForURL(/passkey=/);
    await expect(signin.getByRole('button', { name: 'Approve sign-in', exact: true })).toHaveCount(
      0,
    );
    await unlock(signin, account);
    await signin.getByRole('button', { name: 'Approve sign-in', exact: true }).click();
    const assertion = authenticationCredentialSchema.parse(
      await target.evaluate(() => Reflect.get(window, 'passkeyResult')),
    );
    expect(
      (
        await verifyAuthenticationResponse({
          response: {
            ...assertion,
            authenticatorAttachment: assertion.authenticatorAttachment ?? undefined,
            response: {
              ...assertion.response,
              userHandle: assertion.response.userHandle ?? undefined,
            },
          },
          expectedChallenge: get.challenge,
          expectedOrigin: 'https://login.example.com',
          expectedRPID: 'example.com',
          credential: verified.registrationInfo.credential,
          requireUserVerification: true,
        })
      ).verified,
    ).toBe(true);
    for (const cancel of ['abort', 'navigation']) {
      const next = context.waitForEvent('page');
      await target.evaluate((options) => {
        const controller = new AbortController();
        Reflect.set(window, 'passkeyAbort', controller);
        Reflect.set(
          window,
          'passkeyResult',
          navigator.credentials
            .get({
              publicKey: PublicKeyCredential.parseRequestOptionsFromJSON({
                ...options,
                extensions: {},
              }),
              signal: controller.signal,
            })
            .catch((e: Error) => ({ error: e.name })),
        );
      }, get);
      const pending = await next;
      await pending.waitForURL(/passkey=/);
      const closed = pending.waitForEvent('close');
      if (cancel === 'abort') {
        await target.evaluate(() => Reflect.get(window, 'passkeyAbort').abort());
        expect(await target.evaluate(() => Reflect.get(window, 'passkeyResult'))).toEqual({
          error: 'AbortError',
        });
      } else await target.goto('https://login.example.com/other');
      await closed;
    }
  } finally {
    await context.close();
    await rm(temp, { recursive: true, force: true });
  }
});
