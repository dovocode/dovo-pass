import React from 'react';
import { createRoot } from 'react-dom/client';
import { App, type BrowserIntegration } from '@dovo/ui';
import { configureBrowserDeviceUnlock } from '@dovo/ui/browser-device-unlock';
import { isActiveItem, type Item } from '@dovo/core';
import { PasskeyApproval } from './passkey-approval';
import '@dovo/ui/style.css';
configureBrowserDeviceUnlock();
const targetId = Number(new URL(location.href).searchParams.get('target'));
async function target() {
  if (!targetId)
    throw new Error('Open Dovo Pass using its toolbar button on the page you want to fill.');
  const tab = await chrome.tabs.get(targetId);
  if (!tab.url)
    throw new Error('This page is unavailable. Open Dovo Pass again from the target tab.');
  const url = new URL(tab.url);
  if (
    url.protocol !== 'https:' &&
    !(url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname))
  )
    throw new Error('Autofill requires an HTTPS page.');
  return { tab, url };
}
const integration: BrowserIntegration = {
  async enablePasskeys() {
    const { tab, url } = await target();
    if (!(await chrome.permissions.request({ origins: [`${url.origin}/*`] })))
      throw new Error('Allow this site to use Dovo Pass passkeys.');
    const siteId = `dovo-pass-${await crypto.subtle.digest('SHA-256', new TextEncoder().encode(url.origin)).then((hash) => [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, '0')).join(''))}`;
    const registered = await chrome.scripting.getRegisteredContentScripts({
      ids: [siteId, `${siteId}-bridge`],
    });
    if (registered.length)
      await chrome.scripting.unregisterContentScripts({
        ids: registered.map((script) => script.id),
      });
    await chrome.scripting.registerContentScripts([
      {
        id: `${siteId}-bridge`,
        matches: [`${url.origin}/*`],
        js: ['passkey-bridge.js'],
        runAt: 'document_start',
        world: 'ISOLATED',
        allFrames: false,
      },
      {
        id: siteId,
        matches: [`${url.origin}/*`],
        js: ['passkey-hook.js'],
        runAt: 'document_start',
        world: 'MAIN',
        allFrames: false,
      },
    ]);
    await chrome.scripting.executeScript({
      target: { tabId: tab.id!, frameIds: [0] },
      files: ['passkey-bridge.js'],
      world: 'ISOLATED',
    });
    await chrome.scripting.executeScript({
      target: { tabId: tab.id!, frameIds: [0] },
      files: ['passkey-hook.js'],
      world: 'MAIN',
    });
  },
  async authorizeServer(value: string) {
    const origin = `${new URL(value).origin}/*`;
    if (
      !(await chrome.permissions.contains({ origins: [origin] })) &&
      !(await chrome.permissions.request({ origins: [origin] }))
    )
      throw new Error('Allow access to this server to sign in.');
  },
  async fill(item: Item) {
    if (!isActiveItem(item)) throw new Error('Restore this item before filling it.');
    const { tab, url } = await target(),
      website = item.fields.find((f) => f.id === 'website')?.value;
    if (!website || new URL(website).origin !== url.origin)
      throw new Error(
        'This login belongs to a different origin. Update its saved website only after verifying the destination.',
      );
    const username = item.fields.find((f) => f.id === 'username')?.value ?? '',
      password = item.fields.find((f) => f.id === 'password')?.value;
    if (!password) throw new Error('This login has no password field.');
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id!, frameIds: [0] },
      args: [url.origin, username, password],
      func: (expectedOrigin: string, username: string, password: string) => {
        if (location.origin !== expectedOrigin) return false;
        const passwords = [
          ...document.querySelectorAll<HTMLInputElement>('input[type="password"]'),
        ].filter((e) => !e.disabled && e.getClientRects().length > 0);
        const passwordField = passwords.find((e) => e.autocomplete !== 'new-password');
        if (!passwordField) return false;
        const form = passwordField.form ?? document;
        const usernameField =
          [...form.querySelectorAll<HTMLInputElement>('input')].find(
            (e) =>
              !e.disabled &&
              e.getClientRects().length > 0 &&
              (e.autocomplete === 'username' || e.type === 'email'),
          ) ??
          [...form.querySelectorAll<HTMLInputElement>('input[type="text"]')].find(
            (e) => !e.disabled && e.getClientRects().length > 0,
          );
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
        if (!setter) return false;
        if (usernameField) {
          setter.call(usernameField, username);
          usernameField.dispatchEvent(new Event('input', { bubbles: true }));
          usernameField.dispatchEvent(new Event('change', { bubbles: true }));
        }
        setter.call(passwordField, password);
        passwordField.dispatchEvent(new Event('input', { bubbles: true }));
        passwordField.dispatchEvent(new Event('change', { bubbles: true }));
        return true;
      },
    });
    if (!results[0]?.result)
      throw new Error('No supported login form was found. The page may have changed.');
    await chrome.tabs.update(tab.id!, { active: true });
  },
  async capture() {
    const { tab, url } = await target();
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id!, frameIds: [0] },
      args: [url.origin],
      func: (expectedOrigin: string) => {
        if (location.origin !== expectedOrigin) return null;
        const password = [
          ...document.querySelectorAll<HTMLInputElement>('input[type="password"]'),
        ].find((e) => !e.disabled && e.getClientRects().length > 0);
        if (!password) return null;
        const form = password.form ?? document,
          username = form.querySelector<HTMLInputElement>(
            'input[autocomplete="username"],input[type="email"],input[type="text"]',
          );
        return {
          username: username?.value ?? '',
          password: password.value,
          url: location.origin,
          title: document.title,
        };
      },
    });
    const value = results[0]?.result;
    if (!value) throw new Error('No login form was found.');
    return value;
  },
  openFullPage() {
    void chrome.tabs.create({ url: chrome.runtime.getURL('index.html') });
  },
};
createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App
      defaultApiUrl={import.meta.env.VITE_API_URL ?? 'http://localhost:3001'}
      browser={integration}
      renderUnlocked={
        new URL(location.href).searchParams.has('passkey')
          ? (client, lock) => (
              <PasskeyApproval
                id={new URL(location.href).searchParams.get('passkey')!}
                client={client}
                lock={lock}
              />
            )
          : undefined
      }
    />
  </React.StrictMode>,
);
