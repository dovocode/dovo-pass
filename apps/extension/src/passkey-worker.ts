import { credentialSchema, validateOperation, type PasskeyOperation } from '@dovo/passkeys';
import { z } from 'zod';

type Request = {
  id: string;
  requestId: string;
  tabId: number;
  documentId: string;
  url: string;
  origin: string;
  operation?: PasskeyOperation & { rpId: string };
  approvalTab?: number;
  expires: number;
  timer: ReturnType<typeof setTimeout>;
  reply: (value: unknown) => void;
};
const requests = new Map<string, Request>();
const requestIdSchema = z.string().uuid();
function end(value: Request, response: unknown): void {
  if (!requests.delete(value.id)) return;
  clearTimeout(value.timer);
  value.reply(response);
  if (value.approvalTab !== undefined)
    void chrome.tabs.remove(value.approvalTab).catch(() => undefined);
}
async function current(value: Request): Promise<void> {
  if (!requests.has(value.id) || Date.now() >= value.expires)
    throw new Error('This request expired or was cancelled.');
  const result = await chrome.scripting.executeScript({
    target: { tabId: value.tabId, documentIds: [value.documentId] },
    func: () => location.href,
  });
  if (
    result[0]?.documentId !== value.documentId ||
    result[0].result !== value.url ||
    !requests.has(value.id)
  )
    throw new Error('The requesting page changed. Try again.');
}
function approval(id: unknown, sender: chrome.runtime.MessageSender): Request {
  const value = requests.get(requestIdSchema.parse(id));
  if (
    !value ||
    value.approvalTab !== sender.tab?.id ||
    sender.url !== chrome.runtime.getURL(`index.html?passkey=${value.id}`)
  )
    throw new Error('This passkey approval is unavailable. Try again from the website.');
  return value;
}
chrome.runtime.onMessage.addListener((raw: unknown, sender, reply) => {
  if (sender.id !== chrome.runtime.id || !raw || typeof raw !== 'object' || !('type' in raw))
    return;
  if (raw.type === 'passkey-start') {
    let request: Request | undefined;
    void (async () => {
      const message = z
        .object({
          type: z.literal('passkey-start'),
          requestId: requestIdSchema,
          operation: z.enum(['create', 'get']),
          options: z.unknown(),
        })
        .strict()
        .parse(raw);
      if (sender.frameId !== 0 || !sender.documentId || sender.tab?.id === undefined || !sender.url)
        throw new Error('Use passkeys in the top-level website.');
      const url = new URL(sender.url);
      if (url.protocol !== 'https:' && !(url.protocol === 'http:' && url.hostname === 'localhost'))
        throw new Error('Passkeys require HTTPS.');
      if ([...requests.values()].some((r) => r.tabId === sender.tab!.id))
        throw new Error('Finish the existing Dovo Pass request first.');
      const id = crypto.randomUUID();
      request = {
        id,
        requestId: message.requestId,
        tabId: sender.tab.id,
        documentId: sender.documentId,
        url: sender.url,
        origin: url.origin,
        expires: Date.now() + 120000,
        reply,
        timer: setTimeout(() => {
          if (request) end(request, { error: 'The passkey request expired.' });
        }, 120000),
      };
      requests.set(id, request);
      if (!(await chrome.permissions.contains({ origins: [`${url.origin}/*`] })))
        throw new Error('Enable Dovo Pass passkeys on this site first.');
      request.operation = await validateOperation(url.origin, {
        operation: message.operation,
        options: message.options,
      });
      await current(request);
      const tab = await chrome.tabs.create({
        url: chrome.runtime.getURL(`index.html?passkey=${id}`),
      });
      request.approvalTab = tab.id;
      if (!requests.has(id) && tab.id !== undefined) await chrome.tabs.remove(tab.id);
    })().catch((error: unknown) => {
      const response = { error: error instanceof Error ? error.message : String(error) };
      if (request) end(request, response);
      else reply(response);
    });
    return true;
  }
  if (raw.type === 'passkey-cancel') {
    if ('requestId' in raw) {
      const request = [...requests.values()].find(
        (r) =>
          r.requestId === raw.requestId &&
          r.tabId === sender.tab?.id &&
          r.documentId === sender.documentId,
      );
      if (request) end(request, { error: 'The website cancelled this request.' });
    }
    reply({ ok: true });
    return;
  }
  if (
    ['passkey-get', 'passkey-check', 'passkey-complete', 'passkey-deny'].includes(String(raw.type))
  ) {
    void (async () => {
      if (!('id' in raw)) throw new Error('Missing approval ID.');
      const request = approval(raw.id, sender);
      await current(request);
      if (raw.type === 'passkey-deny') {
        reply({ ok: true });
        end(request, { error: 'You declined this passkey request.' });
      } else if (raw.type === 'passkey-complete') {
        if (!('credential' in raw)) throw new Error('Missing credential.');
        const credential = credentialSchema.parse(raw.credential);
        reply({ ok: true });
        end(request, { credential });
      } else if (raw.type === 'passkey-get')
        reply({ origin: request.origin, ...request.operation });
      else reply({ ok: true });
    })().catch((e: unknown) => reply({ error: e instanceof Error ? e.message : String(e) }));
    return true;
  }
});
chrome.tabs.onRemoved.addListener((tabId) => {
  for (const request of requests.values())
    if (request.tabId === tabId || request.approvalTab === tabId)
      end(request, { error: 'The passkey window was closed.' });
});
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (change.status === 'loading' || change.url)
    for (const request of requests.values())
      if (request.tabId === tabId) end(request, { error: 'The requesting page navigated away.' });
});
