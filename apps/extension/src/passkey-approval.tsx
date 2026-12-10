import { useEffect, useRef, useState } from 'react';
import { type VaultClient, type Item, uuid, isActiveItem } from '@dovo/core';
import { createPasskey, usePasskey, operationSchema } from '@dovo/passkeys';
import { z } from 'zod';

const pendingSchema = z.object({ origin: z.url(), rpId: z.string() }).and(operationSchema);
type Pending = z.infer<typeof pendingSchema>;
async function message(value: object): Promise<unknown> {
  const response: unknown = await chrome.runtime.sendMessage(value);
  const error = z.object({ error: z.string() }).safeParse(response);
  if (error.success) throw new Error(error.data.error);
  return response;
}
export function PasskeyApproval({
  id,
  client,
  lock,
}: {
  id: string;
  client: VaultClient;
  lock: () => void;
}) {
  const [request, setRequest] = useState<Pending>(),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false),
    [choice, setChoice] = useState('');
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    void message({ type: 'passkey-get', id })
      .then((value) => {
        if (mounted.current) setRequest(pendingSchema.parse(value));
      })
      .catch((e: unknown) => {
        if (mounted.current) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      mounted.current = false;
    };
  }, [id]);
  const vaults = client.vaults;
  const passkeys = vaults.flatMap((vault) =>
    vault.items
      .filter(isActiveItem)
      .flatMap((item) =>
        (item.passkeys ?? [])
          .filter(
            (passkey) =>
              request?.operation === 'get' &&
              passkey.rpId === request.rpId &&
              (!request.options.allowCredentials?.length ||
                request.options.allowCredentials.some((c) => c.id === passkey.credentialId)),
          )
          .map((passkey) => ({ vault, item, passkey })),
      ),
  );
  const writable = vaults.filter((vault) => vault.role !== 'viewer');
  async function approve(): Promise<void> {
    if (!request || busy) return;
    setBusy(true);
    setError('');
    try {
      await message({ type: 'passkey-check', id });
      if (!mounted.current || !client.unlocked) throw new Error('Unlock this request again.');
      let credential;
      if (request.operation === 'create') {
        const vault = writable.find((v) => v.id === choice) ?? writable[0];
        if (!vault) throw new Error('Create a writable vault before saving a passkey.');
        const existing = vaults.flatMap((v) =>
          v.items
            .filter(isActiveItem)
            .flatMap((i) => (i.passkeys ?? []).filter((p) => p.rpId === request.rpId)),
        );
        const result = await createPasskey(request.origin, request.options, existing);
        await message({ type: 'passkey-check', id });
        if (!mounted.current || !client.unlocked) throw new Error('Unlock this request again.');
        const item: Item = {
          id: uuid(),
          kind: 'login',
          title: request.rpId,
          fields: [
            { id: 'username', label: 'Username', type: 'text', value: result.saved.userName },
            { id: 'website', label: 'Website', type: 'url', value: request.origin },
          ],
          notes: '',
          attachments: [],
          favorite: false,
          updatedAt: new Date().toISOString(),
          passkeys: [result.saved],
        };
        // saveItem persists an encrypted local record even when offline; never return before that.
        await client.saveItem(vault.id, item);
        credential = result.credential;
      } else {
        const selected = passkeys.find((p) => p.passkey.credentialId === choice) ?? passkeys[0];
        if (!selected) throw new Error('No matching passkey is available in this vault.');
        credential = await usePasskey(request.origin, request.options, selected.passkey);
      }
      if (!mounted.current || !client.unlocked) throw new Error('Unlock this request again.');
      await message({ type: 'passkey-complete', id, credential });
      lock();
    } catch (e) {
      if (mounted.current) {
        setError(e instanceof Error ? e.message : String(e));
        setBusy(false);
      }
    }
  }
  return (
    <main className="auth-page">
      <section className="auth-form-panel">
        <div className="auth-form">
          <h1>{request?.operation === 'create' ? 'Save a passkey' : 'Use a passkey'}</h1>
          {request && (
            <>
              <p>Website requesting access</p>
              <strong className="mono">{request.origin}</strong>
              <p>
                Passkey domain: <strong>{request.rpId}</strong>
              </p>
              {request.operation === 'create' ? (
                <>
                  <p>
                    Account: {request.options.user.displayName} ({request.options.user.name})
                  </p>
                  <label>
                    Save in
                    <select
                      value={choice || writable[0]?.id || ''}
                      onChange={(e) => setChoice(e.target.value)}
                      disabled={busy}
                    >
                      {writable.map((v) => (
                        <option key={v.id} value={v.id}>
                          {v.name}
                        </option>
                      ))}
                    </select>
                  </label>
                </>
              ) : (
                <label>
                  Account
                  <select
                    value={choice || passkeys[0]?.passkey.credentialId || ''}
                    onChange={(e) => setChoice(e.target.value)}
                    disabled={busy}
                  >
                    {passkeys.map((p) => (
                      <option key={p.passkey.credentialId} value={p.passkey.credentialId}>
                        {p.passkey.userDisplayName || p.passkey.userName} · {p.vault.name}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              {request.operation === 'get' && !passkeys.length && (
                <p>
                  No matching passkey is available on this device. Sync your vault and try again.
                </p>
              )}
            </>
          )}
          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          <button
            className="button primary full"
            disabled={
              busy ||
              !request ||
              (request.operation === 'get' ? !passkeys.length : !writable.length)
            }
            onClick={() => void approve()}
          >
            {busy
              ? 'Working…'
              : request?.operation === 'create'
                ? 'Approve and save passkey'
                : 'Approve sign-in'}
          </button>
          <button
            className="button secondary full"
            disabled={busy}
            onClick={() => {
              void message({ type: 'passkey-deny', id }).catch((e: unknown) =>
                setError(e instanceof Error ? e.message : String(e)),
              );
              lock();
            }}
          >
            Cancel
          </button>
        </div>
      </section>
    </main>
  );
}
