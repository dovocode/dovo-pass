import { useState, useEffect, useRef, type FormEvent, type ReactNode } from 'react';
import {
  Shield,
  Plus,
  Search,
  KeyRound,
  StickyNote,
  ContactRound,
  FileText,
  LockKeyhole,
  ChevronDown,
  ArrowUpRight,
  ArrowLeft,
  Copy,
  Eye,
  EyeOff,
  Paperclip,
  X,
  Trash2,
  RefreshCw,
  Users,
  FolderLock,
  Download,
  Archive,
  RotateCcw,
  History,
  Share2,
  Tags,
  Settings2,
  Terminal,
  Globe,
  Star,
  LogOut,
  Menu,
  LayoutGrid,
} from 'lucide-react';
import {
  VaultClient,
  ready,
  generateSecretKey,
  generateRecoveryKey,
  generatePassword,
  uuid,
  templates,
  fingerprint,
  wipe,
  matchesItemSearch,
  isActiveItem,
  inCollection,
  matchesTag,
  parseTags,
  describeHealthFinding,
  type HealthReport,
  type ItemCollection,
  parseTotpSetup,
  totpSetupUri,
  totpCode,
  openShareLink,
  type ShareLinkView,
  deviceUnlockPayloadSchema,
  prepareImport,
  decodeImportFile,
  disposeImport,
  importFormats,
  importFormatLabels,
  MAX_IMPORT_BYTES,
  type ImportFormat,
  type ImportPlan,
  type Item,
  type ItemHistoryEntry,
  type ViewVault,
  type AttachmentInput,
  type PublicIdentity,
  type AgentConfiguration,
  type Grant,
  type Totp,
} from '@dovo/core';
import { browserCache } from './cache';
import { getDeviceUnlock, type DeviceUnlockStatus } from './device-unlock';
import { Modal } from './modal';
import {
  CredentialSettings,
  DeviceSettings,
  MfaSettings,
  SessionSettings,
} from './account-security';

export interface BrowserIntegration {
  authorizeServer?(url: string): Promise<void>;
  fill(item: Item): Promise<void>;
  capture(): Promise<{ username: string; password: string; url: string; title: string }>;
  openFullPage(): void;
  enablePasskeys?(): Promise<void>;
}
export interface AppProps {
  defaultApiUrl: string;
  browser?: BrowserIntegration;
  renderUnlocked?: (client: VaultClient, lock: () => void) => ReactNode;
  clientName?: string;
}
const icons = { login: KeyRound, note: StickyNote, passport: ContactRound, document: FileText };
const errorMessage = (error: unknown) =>
  error instanceof Error ? error.message : 'Something went wrong.';
let platformActions:
  | { save(name: string, bytes: Uint8Array): Promise<boolean>; copy(value: string): Promise<void> }
  | undefined;
export function configurePlatform(actions: NonNullable<typeof platformActions>): void {
  platformActions = actions;
}
export async function download(name: string, content: string | Uint8Array): Promise<boolean> {
  if (platformActions) {
    const bytes =
      typeof content === 'string' ? new TextEncoder().encode(content) : new Uint8Array(content);
    try {
      return await platformActions.save(name, bytes);
    } finally {
      wipe(bytes);
    }
  }
  const blob = new Blob([typeof content === 'string' ? content : new Uint8Array(content).buffer], {
    type: 'application/octet-stream',
  });
  const url = URL.createObjectURL(blob),
    anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name.replace(/[\\/]/g, '_');
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return true;
}
function Brand() {
  return (
    <div className="brand">
      <span className="brand-mark">
        <Shield size={21} strokeWidth={2.1} />
      </span>
      <span>
        dovo<span className="brand-light">pass</span>
      </span>
    </div>
  );
}
function OtpDisplay({ value, onCopy }: { value: Totp; onCopy: (value: string) => void }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const { code, remaining } = totpCode(value, now);
  return (
    <div className="detail-field">
      <label>One-time password</label>
      <div>
        <span className="mono" aria-label="One-time password code">
          {code}
        </span>
        <span>{remaining}s</span>
        <button
          className="icon-button"
          aria-label="Copy one-time password"
          onClick={() => onCopy(totpCode(value).code)}
        >
          <Copy size={15} />
        </button>
      </div>
    </div>
  );
}
function DeviceUnlockSettings({ client, label }: { client: VaultClient; label: string }) {
  const adapter = getDeviceUnlock();
  const [status, setStatus] = useState<DeviceUnlockStatus>(),
    [busy, setBusy] = useState(false),
    [error, setError] = useState('');
  useEffect(() => {
    void adapter
      ?.status()
      .then(setStatus)
      .catch((e) => setError(errorMessage(e)));
  }, [adapter]);
  if (!adapter || (!status?.available && !status?.enabled && !error)) return null;
  return (
    <div className="settings-block">
      <label>DEVICE UNLOCK</label>
      {(status?.available || status?.enabled) && (
        <>
          <p className="muted">
            {status.label} protects an unlock key on this device. Keep your master password and
            Emergency Kit for recovery.
          </p>
          <button
            className="button secondary full"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              setError('');
              void (async () => {
                if (status.enabled) await adapter.remove();
                else {
                  await client.enrolCurrentDevice(label);
                  await adapter.save(
                    JSON.stringify({
                      apiUrl: client.apiUrl,
                      identity: client.exportDeviceIdentity(),
                    }),
                  );
                }
                if (!client.unlocked) {
                  await adapter.remove();
                  return;
                }
                setStatus(await adapter.status());
              })()
                .catch((e) => setError(errorMessage(e)))
                .finally(() => setBusy(false));
            }}
          >
            {status.enabled ? 'Disable' : 'Enable'} {status.label}
          </button>
        </>
      )}
      {!!error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
    </div>
  );
}
function parseShareRouteLink(): { id: string; key: string } | null {
  const match =
    /^#\/share\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})#([A-Za-z0-9_-]{43})$/.exec(
      window.location.hash,
    );
  return match ? { id: match[1]!, key: match[2]! } : null;
}
function ShareLinkPage({ apiUrl, id, linkKey }: { apiUrl: string; id: string; linkKey: string }) {
  const [item, setItem] = useState<Item>(),
    [error, setError] = useState('');
  useEffect(() => {
    let live = true;
    const client = new VaultClient(apiUrl, browserCache);
    client
      .fetchShareLink(id)
      .then((fetched) => {
        if (live) setItem(openShareLink(id, linkKey, fetched.ciphertext));
      })
      .catch((e) => {
        if (live) setError(errorMessage(e));
      });
    return () => {
      live = false;
    };
  }, [apiUrl, id, linkKey]);
  return (
    <main className="auth-main">
      <div className="auth-form">
        <div className="eyebrow">SHARED WITH DOVO PASS</div>
        {!item && !error && <p role="status">Loading secure link…</p>}
        {error && (
          <div role="alert" className="error">
            {error}
          </div>
        )}
        {item && (
          <>
            <h2>{item.title}</h2>
            <p className="muted">{templates[item.kind].label} · read-only snapshot</p>
            {item.fields
              .filter((f) => f.value)
              .map((f) => (
                <label key={f.id}>
                  {f.label}
                  <input readOnly value={f.value} className="mono" />
                </label>
              ))}
            {item.totp && (
              <OtpDisplay
                value={item.totp}
                onCopy={(code) => {
                  void navigator.clipboard?.writeText(code).catch(() => {});
                }}
              />
            )}
            {!!item.notes && (
              <>
                <label>Notes</label>
                <p>{item.notes}</p>
              </>
            )}
            {!!item.attachments.length && (
              <p className="muted">Attachments are not included in secure links.</p>
            )}
            <p className="muted">This snapshot does not change when the original item changes.</p>
          </>
        )}
      </div>
    </main>
  );
}
function ShareLinkModal({
  client,
  vaultId,
  itemId,
  itemTitle,
  onClose,
}: {
  client: VaultClient;
  vaultId: string;
  itemId: string;
  itemTitle: string;
  onClose: () => void;
}) {
  const [expiry, setExpiry] = useState('none'),
    [maxViews, setMaxViews] = useState(''),
    [url, setUrl] = useState(''),
    [busy, setBusy] = useState(false),
    [error, setError] = useState('');
  async function create() {
    setBusy(true);
    setError('');
    try {
      const views = maxViews.trim() ? Number(maxViews) : undefined;
      if (views !== undefined && (!Number.isInteger(views) || views < 1 || views > 1000))
        throw new Error('View limit must be between 1 and 1000.');
      const link = await client.createShareLink(vaultId, itemId, {
        ...(expiry !== 'none' ? { expiresInHours: Number(expiry) } : {}),
        ...(views ? { maxViews: views } : {}),
      });
      setUrl(`${window.location.origin}/#/share/${link.id}#${link.key}`);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="Secure share link" onClose={onClose} canClose={!busy}>
      <div className="modal-body">
        <p className="muted">
          Create a read-only link to a snapshot of “{itemTitle}”. Anyone who opens the link can view
          it until it expires, reaches its view limit, or you revoke it. The decryption key stays in
          the link itself and is never sent to the server. Attachments are not included.
        </p>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {url ? (
          <>
            <label>
              Secure link URL
              <input
                readOnly
                value={url}
                className="mono"
                onFocus={(e) => e.currentTarget.select()}
              />
            </label>
            <button
              className="button secondary full"
              onClick={() => {
                void navigator.clipboard?.writeText(url).catch(() => {});
              }}
            >
              Copy link
            </button>
            <button className="button full" onClick={onClose}>
              Done
            </button>
          </>
        ) : (
          <>
            <label>
              Expires
              <select value={expiry} onChange={(e) => setExpiry(e.target.value)} disabled={busy}>
                <option value="none">No expiry</option>
                <option value="1">After 1 hour</option>
                <option value="24">After 24 hours</option>
                <option value="168">After 7 days</option>
              </select>
            </label>
            <label>
              Maximum views (optional)
              <input
                inputMode="numeric"
                value={maxViews}
                onChange={(e) => setMaxViews(e.target.value)}
                placeholder="No limit"
                disabled={busy}
              />
            </label>
            <button className="button full" disabled={busy} onClick={() => void create()}>
              {busy ? 'Creating…' : 'Create secure link'}
            </button>
          </>
        )}
      </div>
    </Modal>
  );
}
function ShareLinksModal({ client, onClose }: { client: VaultClient; onClose: () => void }) {
  const [links, setLinks] = useState<ShareLinkView[]>(),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  async function load() {
    setLinks(await client.listShareLinks());
  }
  useEffect(() => {
    let live = true;
    load().catch((e) => {
      if (live) setError(errorMessage(e));
    });
    return () => {
      live = false;
    };
  }, [client]);
  async function revoke(link: ShareLinkView) {
    if (!window.confirm('Revoke this secure link? Anyone using it will lose access immediately.'))
      return;
    setBusy(true);
    setError('');
    try {
      await client.revokeShareLink(link.id);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  const titleFor = (link: ShareLinkView) =>
    client.vaults.find((v) => v.id === link.vaultId)?.items.find((i) => i.id === link.itemId)
      ?.title ?? 'Deleted item';
  return (
    <Modal title="Secure share links" onClose={onClose} canClose={!busy}>
      <div className="modal-body">
        <p className="muted">
          Links you created. Revoking a link stops it immediately; deleting an item also deletes its
          links.
        </p>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {!links && !error && <p role="status">Loading…</p>}
        {links && links.length === 0 && <p role="status">No secure links yet.</p>}
        {links?.map((link) => (
          <div className="health-result" key={link.id}>
            <strong>{titleFor(link)}</strong>
            <small>
              {link.views} view{link.views === 1 ? '' : 's'}
              {link.maxViews ? ` of ${link.maxViews}` : ''}
              {link.expiresAt ? ` · expires ${new Date(link.expiresAt).toLocaleString()}` : ''}
              {link.revokedAt ? ' · revoked' : ''}
            </small>
            {!link.revokedAt && (
              <button
                className="button secondary small"
                disabled={busy}
                onClick={() => void revoke(link)}
              >
                Revoke link
              </button>
            )}
          </div>
        ))}
      </div>
    </Modal>
  );
}
function MfaPromptModal({
  onSubmit,
  onCancel,
}: {
  onSubmit: (code: string) => void;
  onCancel: () => void;
}) {
  const [code, setCode] = useState('');
  return (
    <Modal title="Authenticator code" onClose={onCancel}>
      <form
        className="modal-body"
        onSubmit={(e) => {
          e.preventDefault();
          if (code.trim()) onSubmit(code.trim());
        }}
      >
        <p className="muted">
          This account requires a second factor. Enter a current authenticator-app code or a
          one-time recovery code.
        </p>
        <label>
          Authenticator or recovery code
          <input
            required
            autoFocus
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="123456 or XXXX-XXXX-XXXX"
          />
        </label>
        <button className="button full" type="submit" disabled={!code.trim()}>
          Verify and sign in
        </button>
      </form>
    </Modal>
  );
}
function ItemHistoryModal({
  client,
  vaultId,
  itemId,
  canRestore,
  onClose,
  onRestored,
}: {
  client: VaultClient;
  vaultId: string;
  itemId: string;
  canRestore: boolean;
  onClose: () => void;
  onRestored: () => void;
}) {
  const [entries, setEntries] = useState<ItemHistoryEntry[]>(),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    let live = true;
    client
      .itemHistory(vaultId, itemId)
      .then((loaded) => {
        if (live) setEntries(loaded);
      })
      .catch((e) => {
        if (live) setError(errorMessage(e));
      });
    return () => {
      live = false;
    };
  }, [client, vaultId, itemId]);
  async function restore(entry: ItemHistoryEntry) {
    if (
      !window.confirm(
        `Restore revision ${entry.revision} as the current version? The current version stays in history. Attachments deleted since then will not come back.`,
      )
    )
      return;
    setBusy(true);
    setError('');
    try {
      await client.restoreItemRevision(vaultId, itemId, entry.revision);
      onRestored();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="Item history" onClose={onClose} canClose={!busy}>
      <div className="modal-body">
        <p className="muted">
          Earlier encrypted revisions are kept by the server (up to 50 per item). Restoring saves
          that revision as a new current revision. History is cleared when vault keys rotate, and
          permanently deleting the item deletes its history.
        </p>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {!entries && !error && <p role="status">Loading history…</p>}
        {entries && entries.length === 0 && <p role="status">No earlier revisions.</p>}
        {entries?.map((entry) => (
          <div className="health-result" key={entry.revision}>
            <strong>
              Revision {entry.revision} · superseded {new Date(entry.supersededAt).toLocaleString()}
            </strong>
            <small>{entry.item.title}</small>
            {entry.item.fields.map((field) => (
              <label key={field.id}>
                {field.label}
                <input readOnly value={field.value} className="mono" />
              </label>
            ))}
            {entry.item.notes && <p className="muted">{entry.item.notes}</p>}
            {canRestore && (
              <button
                className="button secondary small"
                disabled={busy}
                onClick={() => void restore(entry)}
              >
                <RotateCcw size={14} /> Restore this revision
              </button>
            )}
          </div>
        ))}
      </div>
    </Modal>
  );
}
function Auth({
  defaultApiUrl,
  onUnlock,
  browser,
  initialMode = 'create',
  clientName,
  promptMfa,
}: {
  defaultApiUrl: string;
  onUnlock: (client: VaultClient) => void;
  browser?: BrowserIntegration;
  initialMode?: 'create' | 'login';
  clientName: string;
  promptMfa?: () => Promise<string>;
}) {
  const [mode, setMode] = useState<'create' | 'login' | 'recover'>(initialMode),
    [email, setEmail] = useState(''),
    [password, setPassword] = useState(''),
    [secret, setSecret] = useState(''),
    [recoveryKey, setRecoveryKey] = useState(''),
    [saved, setSaved] = useState(false),
    [api, setApi] = useState(defaultApiUrl),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [prepared, setPrepared] = useState(false);
  const [device, setDevice] = useState<DeviceUnlockStatus>();
  const attempt = useRef(0),
    pendingClient = useRef<VaultClient | undefined>(undefined);
  useEffect(() => {
    void getDeviceUnlock()
      ?.status()
      .then(setDevice)
      .catch((e) => setError(errorMessage(e)));
    void ready
      .then(() => {
        setPrepared(true);
        if (initialMode === 'create') {
          setSecret(generateSecretKey());
          setRecoveryKey(generateRecoveryKey());
        }
      })
      .catch((e) => setError(errorMessage(e)));
    return () => {
      attempt.current++;
      pendingClient.current?.lock();
      pendingClient.current = undefined;
    };
  }, []);
  function changeMode(next: 'create' | 'login' | 'recover') {
    setMode(next);
    setSecret(next !== 'login' && prepared ? generateSecretKey() : '');
    setRecoveryKey(next === 'create' && prepared ? generateRecoveryKey() : '');
    setSaved(false);
    setPassword('');
    setError('');
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    const operation = ++attempt.current;
    let client: VaultClient | undefined;
    setBusy(true);
    setError('');
    try {
      await browser?.authorizeServer?.(api);
      await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
      if (operation !== attempt.current) throw new Error('Unlock was interrupted.');
      client = new VaultClient(api, browserCache, false, clientName);
      client.mfaPrompt = promptMfa;
      pendingClient.current = client;
      if (mode === 'create') {
        if (!saved) throw new Error('Save your Emergency Kit before creating your account.');
        await client.register(email, password, secret, recoveryKey);
      } else if (mode === 'recover') {
        if (!saved) throw new Error('Save your new Emergency Kit before recovering your account.');
        await client.recoverAccount(email, recoveryKey, password, secret);
      } else await client.login(email, password, secret);
      if (operation !== attempt.current) throw new Error('Unlock was interrupted.');
      pendingClient.current = undefined;
      setPassword('');
      setSecret('');
      setRecoveryKey('');
      onUnlock(client);
    } catch (e) {
      client?.lock();
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  async function deviceUnlock() {
    const operation = ++attempt.current;
    setBusy(true);
    setError('');
    let client: VaultClient | undefined;
    try {
      const adapter = getDeviceUnlock();
      if (!adapter) throw new Error('Device unlock is unavailable.');
      const payload = deviceUnlockPayloadSchema.parse(JSON.parse(await adapter.read()));
      if (operation !== attempt.current) throw new Error('Unlock was interrupted.');
      await browser?.authorizeServer?.(payload.apiUrl);
      client = new VaultClient(payload.apiUrl, browserCache, false, clientName);
      client.mfaPrompt = promptMfa;
      pendingClient.current = client;
      await client.resumeDevice(payload.identity);
      if (operation !== attempt.current) throw new Error('Unlock was interrupted.');
      pendingClient.current = undefined;
      onUnlock(client);
    } catch (e) {
      client?.lock();
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="auth-page">
      <div className="auth-story">
        <Brand />
        <div className="auth-story-content">
          <div className="eyebrow">DOVO PASS</div>
          <h1>
            Everything you need.
            <br />
            Only yours to unlock.
          </h1>
          <p>
            Passwords, important documents, and the things you keep to yourself. One private place
            for all of it.
          </p>
          <div className="story-card">
            <div className="story-icon">
              <FolderLock size={30} />
            </div>
            <div>
              <strong>Private by design</strong>
              <p>
                Encrypted on your device.
                <br />
                Only you hold the keys.
              </p>
            </div>
            <LockKeyhole size={18} />
          </div>
        </div>
        <div className="story-footer">
          <span className="status-dot" /> Your passwords. Your documents. Your keys.
        </div>
      </div>
      <main className="auth-main">
        <div className="auth-form">
          <div className="eyebrow">WELCOME TO DOVO PASS</div>
          <h2>
            {mode === 'create'
              ? 'Create your account'
              : mode === 'recover'
                ? 'Recover your account'
                : 'Unlock Dovo Pass'}
          </h2>
          <p className="muted">
            {mode === 'create'
              ? 'Create your encrypted account to get started.'
              : mode === 'recover'
                ? 'Use your Recovery Key to choose a new master password and Secret Key. Your vault stays encrypted to the same account identity.'
                : 'Unlock your private space with your account details.'}
          </p>
          <div className="tabs">
            <button
              onClick={() => changeMode('create')}
              className={mode === 'create' ? 'active' : ''}
            >
              Create account
            </button>
            <button
              onClick={() => changeMode('login')}
              className={mode === 'login' ? 'active' : ''}
            >
              Sign in
            </button>
            <button
              onClick={() => changeMode('recover')}
              className={mode === 'recover' ? 'active' : ''}
            >
              Recover
            </button>
          </div>
          <form onSubmit={(e) => void submit(e)}>
            <label>
              Email address
              <input
                required
                type="email"
                autoComplete="username"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
              />
            </label>
            <label>
              {mode === 'recover' ? 'New master password' : 'Master password'}
              <input
                required
                minLength={mode === 'login' ? 1 : 12}
                type="password"
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === 'login' ? 'Your master password' : 'At least 12 characters'}
              />
            </label>
            <label>
              {mode === 'recover' ? 'Your new personal Secret Key' : 'Your personal Secret Key'}
              <input
                required
                type={mode === 'login' ? 'password' : 'text'}
                className="mono secret-key"
                value={secret}
                readOnly={mode !== 'login'}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="DP1-…"
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            {mode !== 'login' && (
              <label>
                {mode === 'recover' ? 'Recovery Key' : 'Your Recovery Key'}
                <input
                  required
                  type={mode === 'recover' ? 'password' : 'text'}
                  className="mono secret-key"
                  value={recoveryKey}
                  readOnly={mode === 'create'}
                  onChange={(e) => setRecoveryKey(e.target.value)}
                  placeholder="DR1-…"
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>
            )}
            {mode !== 'login' && (
              <div className="kit">
                <div className="kit-title">
                  <KeyRound size={17} />
                  <strong>
                    {mode === 'recover'
                      ? 'Save your new Emergency Kit'
                      : 'Keep your Secret Key and Recovery Key safe'}
                  </strong>
                </div>
                <p>
                  {mode === 'recover'
                    ? 'Save the new Secret Key now. Your Recovery Key stays the same unless you rotate it later in account settings.'
                    : 'You need the Secret Key and your master password on new devices. If you lose both, the Recovery Key can reset them without exposing your vault to the server. Dovo cannot recover any of them for you.'}
                </p>
                <button
                  type="button"
                  className="button secondary small"
                  disabled={!prepared}
                  onClick={() => {
                    void download(
                      'Dovo Pass Emergency Kit.txt',
                      mode === 'recover'
                        ? `DOVO PASS — EMERGENCY KIT (RECOVERED)\n\nServer: ${api}\nEmail: ${email}\nSecret Key: ${secret}\nRecovery Key: ${recoveryKey}\n\nKeep this document somewhere safe. Your new master password is also required to unlock your account. Sign in with the new credentials after recovery completes.\n`
                        : `DOVO PASS — EMERGENCY KIT\n\nServer: ${api}\nEmail: ${email}\nSecret Key: ${secret}\nRecovery Key: ${recoveryKey}\n\nKeep this document somewhere safe. Your master password is also required to unlock your account. If you lose your master password and Secret Key, the Recovery Key can reset them. Dovo cannot recover your vault if you lose every key in this kit.\n`,
                    ).catch((e) => setError(errorMessage(e)));
                  }}
                >
                  <Download size={15} />
                  Download Emergency Kit
                </button>
                <label className="checkbox">
                  <input
                    type="checkbox"
                    checked={saved}
                    onChange={(e) => setSaved(e.target.checked)}
                  />
                  {mode === 'recover'
                    ? 'I saved my new Secret Key somewhere safe.'
                    : 'I saved my Secret Key and Recovery Key somewhere safe.'}
                </label>
              </div>
            )}
            <details className="server-settings">
              <summary>Server settings</summary>
              <label>
                Server address
                <input type="url" value={api} onChange={(e) => setApi(e.target.value)} required />
              </label>
            </details>
            {error && (
              <div role="alert" className="error">
                {error}
              </div>
            )}
            <button className="button primary full" disabled={busy || !prepared}>
              {busy
                ? mode === 'recover'
                  ? 'Recovering your account…'
                  : 'Unlocking your private space…'
                : mode === 'create'
                  ? 'Create my account'
                  : mode === 'recover'
                    ? 'Recover my account'
                    : 'Unlock Dovo Pass'}
              {!busy && <ArrowUpRight size={17} />}
            </button>
            {device?.enabled && (
              <button
                type="button"
                className="button secondary full"
                disabled={busy}
                onClick={() => void deviceUnlock()}
              >
                Unlock with {device.label}
              </button>
            )}
          </form>
          <div className="auth-note">
            <LockKeyhole size={13} /> Your master password and Secret Key stay on your device.
          </div>
        </div>
      </main>
    </div>
  );
}
type Selection = { vaultId: string; itemId: string };
export function App({
  defaultApiUrl,
  browser,
  renderUnlocked,
  clientName = browser ? 'Chrome extension' : 'Web browser',
}: AppProps) {
  const [client, setClient] = useState<VaultClient | null>(null),
    [vaults, setVaults] = useState<ViewVault[]>([]),
    [vaultFilter, setVaultFilter] = useState('all'),
    [kindFilter, setKindFilter] = useState('all'),
    [tagFilter, setTagFilter] = useState(''),
    [search, setSearch] = useState(''),
    [selection, setSelection] = useState<Selection | null>(null),
    [editor, setEditor] = useState<{ vaultId: string; item: Item } | null>(null),
    [historyItem, setHistoryItem] = useState<{ vaultId: string; itemId: string } | null>(null),
    [shareItem, setShareItem] = useState<{ vaultId: string; itemId: string; title: string } | null>(
      null,
    ),
    [shareRoute] = useState(parseShareRouteLink),
    [modal, setModal] = useState<
      | 'create-vault'
      | 'share'
      | 'agents'
      | 'settings'
      | 'import'
      | 'health'
      | 'credentials'
      | 'sessions'
      | 'mfa'
      | 'share-links'
      | 'devices'
      | null
    >(null),
    [error, setError] = useState(''),
    [notice, setNotice] = useState(''),
    [busy, setBusy] = useState(false),
    [revealed, setRevealed] = useState<string[]>([]),
    [sidebar, setSidebar] = useState(false),
    [narrow, setNarrow] = useState(false);
  const searchInput = useRef<HTMLInputElement>(null),
    navigationToggle = useRef<HTMLButtonElement>(null),
    navigationPanel = useRef<HTMLElement>(null);
  const activeClient = useRef<VaultClient | null>(null);
  const [mfaRequest, setMfaRequest] = useState<{
    resolve: (code: string) => void;
    reject: (error: Error) => void;
  } | null>(null);
  function promptMfa(): Promise<string> {
    return new Promise<string>((resolve, reject) => {
      setMfaRequest({
        resolve: (code) => {
          setMfaRequest(null);
          resolve(code);
        },
        reject: (error) => {
          setMfaRequest(null);
          reject(error);
        },
      });
    });
  }
  const mfaPromptModal = mfaRequest && (
    <MfaPromptModal
      onSubmit={(code) => mfaRequest.resolve(code)}
      onCancel={() => mfaRequest.reject(new Error('Authenticator verification cancelled.'))}
    />
  );
  function refresh(c = client) {
    if (c?.unlocked) setVaults(c.vaults);
  }
  function unlock(c: VaultClient) {
    c.mfaPrompt = promptMfa;
    activeClient.current = c;
    setClient(c);
    setVaults(c.vaults);
    setError('');
  }
  function lock() {
    activeClient.current?.lock();
    activeClient.current = null;
    setClient(null);
    setVaults([]);
    setSelection(null);
    setEditor(null);
    setHistoryItem(null);
    setShareItem(null);
    setModal(null);
    setSidebar(false);
    setRevealed([]);
    setSearch('');
    setTagFilter('');
    setKindFilter('all');
    setError('');
    setNotice('');
  }
  useEffect(() => {
    if (!client) return;
    let last = Date.now();
    const activity = () => {
      last = Date.now();
    };
    const interval = setInterval(() => {
      if (Date.now() - last >= 5 * 60_000) lock();
    }, 10_000);
    window.addEventListener('pointerdown', activity);
    window.addEventListener('keydown', activity);
    return () => {
      clearInterval(interval);
      window.removeEventListener('pointerdown', activity);
      window.removeEventListener('keydown', activity);
    };
  }, [client]);
  useEffect(() => {
    setRevealed([]);
  }, [selection?.itemId]);
  useEffect(() => {
    const media = window.matchMedia('(max-width: 680px)');
    const update = () => {
      setNarrow(media.matches);
      if (!media.matches) setSidebar(false);
    };
    update();
    media.addEventListener('change', update);
    return () => media.removeEventListener('change', update);
  }, []);
  useEffect(() => {
    if (!narrow) return;
    if (sidebar) navigationPanel.current?.querySelector('button')?.focus();
    else navigationToggle.current?.focus();
  }, [sidebar, narrow]);
  useEffect(() => {
    if (!client || renderUnlocked) return;
    const shortcut = (event: KeyboardEvent) => {
      if (
        (event.metaKey || event.ctrlKey) &&
        event.key.toLowerCase() === 'k' &&
        !editor &&
        !modal &&
        !sidebar
      ) {
        event.preventDefault();
        searchInput.current?.focus();
        searchInput.current?.select();
      }
      if (event.key === 'Escape' && sidebar && !editor && !modal) {
        setSidebar(false);
        navigationToggle.current?.focus();
      }
    };
    window.addEventListener('keydown', shortcut);
    return () => window.removeEventListener('keydown', shortcut);
  }, [client, renderUnlocked, editor, modal, sidebar]);
  async function perform(action: () => Promise<void>, message?: string | (() => string)) {
    const c = client;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await action();
      if (c !== activeClient.current) return;
      refresh(c);
      if (message) setNotice(typeof message === 'function' ? message() : message);
    } catch (e) {
      if (c === activeClient.current) setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  if (shareRoute)
    return <ShareLinkPage apiUrl={defaultApiUrl} id={shareRoute.id} linkKey={shareRoute.key} />;
  if (!client)
    return (
      <>
        <Auth
          defaultApiUrl={defaultApiUrl}
          onUnlock={unlock}
          browser={browser}
          initialMode={renderUnlocked ? 'login' : 'create'}
          clientName={clientName}
          promptMfa={promptMfa}
        />
        {mfaPromptModal}
      </>
    );
  if (renderUnlocked)
    return (
      <>
        {renderUnlocked(client, lock)}
        {mfaPromptModal}
      </>
    );
  const collection: ItemCollection =
    kindFilter === 'archive' || kindFilter === 'trash' ? kindFilter : 'active';
  const entries = vaults.flatMap((v) => v.items.map((item) => ({ item, vault: v }))),
    filtered = entries.filter(
      ({ item, vault }) =>
        inCollection(item, collection) &&
        matchesTag(item, tagFilter) &&
        (vaultFilter === 'all' || vault.id === vaultFilter) &&
        (kindFilter === 'all' ||
          kindFilter === 'archive' ||
          kindFilter === 'trash' ||
          (kindFilter === 'favorites' ? item.favorite : item.kind === kindFilter)) &&
        matchesItemSearch(item, search),
    );
  const tags = [
    ...new Map(
      entries.flatMap((e) =>
        (e.item.tags ?? []).map((t) => [t.normalize('NFKC').toLowerCase(), t] as const),
      ),
    ).values(),
  ].sort((a, b) => a.localeCompare(b));
  const activeEntries = entries.filter((e) => isActiveItem(e.item));
  const selected = entries.find(
      (e) => e.item.id === selection?.itemId && e.vault.id === selection.vaultId,
    ),
    currentVault = vaults.find((v) => v.id === vaultFilter) ?? selected?.vault ?? vaults[0];
  const heading =
    collection === 'archive'
      ? 'Archive'
      : collection === 'trash'
        ? 'Trash'
        : kindFilter === 'favorites'
          ? 'Favorites'
          : kindFilter === 'all'
            ? vaultFilter === 'all'
              ? 'All items'
              : (currentVault?.name ?? 'Your vault')
            : (templates[kindFilter as Item['kind']]?.label ?? 'All items');
  function newItem(kind: Item['kind'] = 'login') {
    const vault =
      (vaultFilter !== 'all'
        ? vaults.find((v) => v.id === vaultFilter && v.role !== 'viewer')
        : null) ?? vaults.find((v) => v.role !== 'viewer');
    if (!vault) {
      setError('Create a vault with write access first.');
      return;
    }
    setEditor({
      vaultId: vault.id,
      item: {
        id: uuid(),
        kind,
        title: '',
        fields: templates[kind].fields.map((f) => ({ ...f, value: '' })),
        notes: '',
        attachments: [],
        favorite: false,
        updatedAt: new Date().toISOString(),
      },
    });
  }
  function lifecycleNotice(text: string) {
    return client?.online
      ? text
      : `${text} Saved on this device. Agent revocations take effect after sync.`;
  }
  async function copy(text: string) {
    if (platformActions) await platformActions.copy(text);
    else await navigator.clipboard.writeText(text);
    setNotice('Copied to clipboard.');
  }
  const Icon = selected ? icons[selected.item.kind] : FolderLock;
  return (
    <div className={`workspace ${browser ? 'extension' : ''}`}>
      {sidebar && narrow && (
        <button
          className="navigation-backdrop"
          aria-label="Close navigation"
          tabIndex={-1}
          onClick={() => {
            setSidebar(false);
            navigationToggle.current?.focus();
          }}
        />
      )}
      <aside
        id="vault-navigation"
        ref={navigationPanel}
        className={`sidebar ${sidebar ? 'open' : ''}`}
        inert={narrow && !sidebar}
        role={narrow ? 'dialog' : undefined}
        aria-modal={narrow && sidebar ? true : undefined}
        aria-label="Vault navigation"
        onKeyDown={(event) => {
          if (!narrow || !sidebar || event.key !== 'Tab') return;
          const controls =
            event.currentTarget.querySelectorAll<HTMLButtonElement>('button:not([disabled])');
          const first = controls[0],
            last = controls[controls.length - 1];
          if (event.shiftKey && document.activeElement === first) {
            event.preventDefault();
            last?.focus();
          } else if (!event.shiftKey && document.activeElement === last) {
            event.preventDefault();
            first?.focus();
          }
        }}
      >
        <Brand />
        <button
          className="workspace-switch"
          aria-label="Open account menu"
          onClick={() => {
            setModal('settings');
            setSidebar(false);
          }}
        >
          <span className="avatar">{client.profile.email.slice(0, 1).toUpperCase()}</span>
          <span className="account-summary">
            <strong>My account</strong>
            <small>{client.profile.email}</small>
          </span>
          <ChevronDown size={15} />
        </button>
        <div className="sidebar-scroll">
          <nav aria-label="Items">
            <button
              className={
                vaultFilter === 'all' && kindFilter === 'all' ? 'nav-item active' : 'nav-item'
              }
              onClick={() => {
                setVaultFilter('all');
                setKindFilter('all');
                setSidebar(false);
              }}
            >
              <LayoutGrid size={18} />
              All items<span>{activeEntries.length}</span>
            </button>
            <button
              className={kindFilter === 'favorites' ? 'nav-item active' : 'nav-item'}
              onClick={() => {
                setKindFilter('favorites');
                setSidebar(false);
              }}
            >
              <Star size={18} />
              Favorites<span>{activeEntries.filter((e) => e.item.favorite).length}</span>
            </button>
            <button
              className="nav-item"
              onClick={() => {
                setModal('health');
                setSidebar(false);
              }}
            >
              <Shield size={18} />
              Vault health
            </button>
            <button
              className="nav-item"
              onClick={() => {
                setModal('agents');
                setSidebar(false);
              }}
            >
              <Terminal size={18} />
              Agent access
            </button>
          </nav>
          <details className="category-navigation">
            <summary className="nav-section-label">
              <ChevronDown size={13} />
              Categories
            </summary>
            <nav aria-label="Categories">
              {(Object.keys(templates) as Item['kind'][]).map((kind) => {
                const I = icons[kind];
                return (
                  <button
                    key={kind}
                    className={kindFilter === kind ? 'nav-item active' : 'nav-item'}
                    onClick={() => {
                      setKindFilter(kind);
                      setSidebar(false);
                    }}
                  >
                    <I size={18} />
                    {kind === 'login'
                      ? 'Passwords'
                      : kind === 'note'
                        ? 'Secure notes'
                        : kind === 'passport'
                          ? 'Passports'
                          : 'Documents'}
                    <span>{activeEntries.filter((e) => e.item.kind === kind).length}</span>
                  </button>
                );
              })}
            </nav>
          </details>
          <div className="nav-section-label vault-label">
            VAULTS
            <button
              className="icon-button"
              aria-label="Create vault"
              onClick={() => {
                setModal('create-vault');
                setSidebar(false);
              }}
            >
              <Plus size={16} />
            </button>
          </div>
          <nav>
            {vaults.map((v) => (
              <button
                key={v.id}
                className={vaultFilter === v.id ? 'nav-item active' : 'nav-item'}
                onClick={() => {
                  setVaultFilter(v.id);
                  setKindFilter('all');
                  setSidebar(false);
                }}
              >
                {v.members.length > 1 ? <Users size={17} /> : <LockKeyhole size={17} />}
                <span className="vault-name">{v.name}</span>
                <span>{v.items.filter(isActiveItem).length}</span>
              </button>
            ))}
          </nav>
          {!!tags.length && (
            <>
              <div className="nav-section-label">Tags</div>
              <nav aria-label="Tags">
                {tags.map((tag) => (
                  <button
                    key={tag}
                    className={`nav-item ${tagFilter === tag ? 'active' : ''}`}
                    aria-pressed={tagFilter === tag}
                    onClick={() => {
                      setTagFilter(tagFilter === tag ? '' : tag);
                      setSelection(null);
                      setSidebar(false);
                    }}
                  >
                    <Tags size={17} />
                    <span className="vault-name">{tag}</span>
                  </button>
                ))}
              </nav>
            </>
          )}
        </div>
        <div className="sidebar-bottom">
          <nav>
            {(['archive', 'trash'] as const).map((value) => {
              const CollectionIcon = value === 'archive' ? Archive : Trash2;
              return (
                <button
                  key={value}
                  className={kindFilter === value ? 'nav-item active' : 'nav-item'}
                  onClick={() => {
                    setKindFilter(value);
                    setSelection(null);
                    setSidebar(false);
                  }}
                >
                  <CollectionIcon size={18} />
                  {value === 'archive' ? 'Archive' : 'Trash'}
                  <span>{entries.filter((e) => inCollection(e.item, value)).length}</span>
                </button>
              );
            })}
          </nav>
          <button
            className="nav-item"
            onClick={() => {
              setModal('settings');
              setSidebar(false);
            }}
          >
            <Settings2 size={17} />
            Account & security
          </button>
          <div className="sidebar-footer">
            <Shield size={14} />
            <span>End-to-end encrypted</span>
            <button className="icon-button" onClick={lock} aria-label="Lock vault">
              <LockKeyhole size={16} />
            </button>
          </div>
        </div>
      </aside>
      <main className="main" inert={narrow && sidebar}>
        <header className="topbar">
          <button
            ref={navigationToggle}
            className="icon-button mobile-menu"
            aria-label="Open navigation"
            aria-expanded={sidebar}
            aria-controls="vault-navigation"
            onClick={() => setSidebar(!sidebar)}
          >
            <Menu size={20} />
          </button>
          <div className="search-box global-search">
            <Search size={18} />
            <input
              ref={searchInput}
              aria-label="Search your vault"
              placeholder="Search your vault…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
            <kbd>Ctrl / ⌘ K</kbd>
          </div>
          <div className="topbar-actions">
            <span className={`sync-status ${client.online ? '' : 'offline'}`}>
              <span className="status-dot" />
              {client.pendingCount
                ? `${client.pendingCount} pending`
                : client.online
                  ? 'Up to date'
                  : 'Offline copy'}
            </span>
            <button
              className="icon-button"
              aria-label="Sync vaults"
              disabled={busy}
              onClick={() => void perform(() => client.sync(), 'Vaults synchronized.')}
            >
              <RefreshCw size={16} className={busy ? 'spin' : ''} />
            </button>
            <button className="icon-button" aria-label="Lock vault" onClick={lock}>
              <LockKeyhole size={17} />
            </button>
            {browser && (
              <button
                className="icon-button"
                aria-label="Open full vault"
                onClick={() => browser.openFullPage()}
              >
                <ArrowUpRight size={18} />
              </button>
            )}
            <button className="button primary new-item-button" onClick={() => newItem()}>
              <Plus size={17} />
              New item
            </button>
          </div>
        </header>
        {(error || notice) && (
          <div
            className={error ? 'banner error' : 'banner success'}
            role={error ? 'alert' : 'status'}
          >
            {error || notice}
            <button
              className="icon-button"
              aria-label="Dismiss message"
              onClick={() => {
                setError('');
                setNotice('');
              }}
            >
              <X size={15} />
            </button>
          </div>
        )}
        <div className="vault-layout">
          <section className={`item-panel ${selected ? 'has-selection' : ''}`}>
            <div className="page-heading">
              <h1>
                <LayoutGrid size={18} />
                {heading}
                <span className="count-badge">{filtered.length}</span>
              </h1>
            </div>
            {collection !== 'active' && (
              <p className="collection-description">
                {collection === 'trash'
                  ? 'Restore items or delete them permanently.'
                  : 'Archived items are excluded from autofill and agent access.'}
              </p>
            )}
            <div className="list-toolbar">
              <span className="sort-label">Title, A–Z</span>
              <select
                className="tag-filter"
                aria-label="Filter by tag"
                value={tagFilter}
                onChange={(event) => {
                  setTagFilter(event.target.value);
                  setSelection(null);
                }}
              >
                <option value="">All tags</option>
                {tagFilter && !tags.includes(tagFilter) && (
                  <option value={tagFilter}>{tagFilter} (no items)</option>
                )}
                {tags.map((tag) => (
                  <option key={tag} value={tag}>
                    {tag}
                  </option>
                ))}
              </select>
            </div>
            <div className="item-list">
              {filtered.length === 0 ? (
                <div className="empty-list">
                  <FolderLock size={31} />
                  <h3>
                    {search || tagFilter
                      ? 'Nothing found'
                      : collection === 'archive'
                        ? 'No archived items'
                        : collection === 'trash'
                          ? 'Trash is empty'
                          : 'Your space starts here'}
                  </h3>
                  <p>
                    {search
                      ? 'Try another search.'
                      : 'Add a password, a private note, or an important document.'}
                  </p>
                  {!search && !tagFilter && collection === 'active' && (
                    <button className="button secondary small" onClick={() => newItem()}>
                      <Plus size={15} />
                      Add your first item
                    </button>
                  )}
                </div>
              ) : (
                filtered
                  .sort((a, b) => a.item.title.localeCompare(b.item.title))
                  .map(({ item, vault }) => {
                    const I = icons[item.kind];
                    return (
                      <button
                        key={item.id}
                        className={`item-row ${selection?.itemId === item.id ? 'selected' : ''}`}
                        aria-pressed={selection?.itemId === item.id}
                        onClick={() => setSelection({ vaultId: vault.id, itemId: item.id })}
                      >
                        <span className={`item-icon ${item.kind}`}>
                          <I size={21} />
                        </span>
                        <span className="item-summary">
                          <strong>{item.title}</strong>
                          <small>
                            {item.kind === 'login'
                              ? item.fields.find((f) => f.id === 'username')?.value
                              : templates[item.kind].label}
                          </small>
                        </span>
                        {item.favorite && <Star size={12} className="favorite" />}
                        <span className="row-vault">{vault.name}</span>
                      </button>
                    );
                  })
              )}
            </div>
            <div className="list-footer">
              <LockKeyhole size={12} />
              {filtered.length} {filtered.length === 1 ? 'item' : 'items'}
              <span className="list-connection">
                {client.pendingCount
                  ? `${client.pendingCount} pending`
                  : client.online
                    ? 'Synced'
                    : 'Offline'}
              </span>
            </div>
          </section>
          <section className={`detail-panel ${selected ? 'visible' : ''}`}>
            {selected ? (
              <>
                <div className="detail-toolbar">
                  <button
                    className="icon-button back-button"
                    aria-label="Back to items"
                    onClick={() => setSelection(null)}
                  >
                    <ArrowLeft size={18} />
                  </button>
                  <span className="detail-vault">
                    <LockKeyhole size={13} />
                    {selected.vault.name}
                  </span>
                  <div>
                    <button
                      className="icon-button"
                      aria-label="Manage vault sharing"
                      onClick={() => setModal('share')}
                    >
                      <Users size={17} />
                    </button>
                    {selected.vault.role !== 'viewer' && !selected.item.trashedAt && (
                      <button
                        className="button secondary small"
                        onClick={() =>
                          setEditor({ vaultId: selected.vault.id, item: selected.item })
                        }
                      >
                        Edit item
                      </button>
                    )}
                  </div>
                </div>
                <div className="detail-body">
                  <div className="detail-heading">
                    <div className={`detail-icon ${selected.item.kind}`}>
                      <Icon size={30} />
                    </div>
                    <div>
                      <h2>{selected.item.title}</h2>
                      <div className="detail-kind">
                        {templates[selected.item.kind].label}
                        {selected.item.favorite && <Star size={13} className="favorite" />}
                      </div>
                    </div>
                  </div>
                  {browser && selected.item.kind === 'login' && isActiveItem(selected.item) && (
                    <button
                      className="button primary fill-button"
                      onClick={() =>
                        void perform(
                          () => browser.fill(selected.item),
                          'Login filled in the active tab.',
                        )
                      }
                    >
                      <Globe size={16} />
                      Fill in current tab
                    </button>
                  )}
                  {!isActiveItem(selected.item) && (
                    <p className="muted">
                      {selected.item.trashedAt ? 'In trash' : 'Archived'}. Restore this item before
                      filling or granting agent access. Refresh saved system credentials on your
                      devices to remove old suggestions.
                    </p>
                  )}
                  {!!selected.item.tags?.length && (
                    <div className="item-tags">
                      {selected.item.tags.map((tag) => (
                        <button
                          key={tag}
                          className="button secondary small"
                          onClick={() => setTagFilter(tag)}
                        >
                          <Tags size={13} />
                          {tag}
                        </button>
                      ))}
                    </div>
                  )}
                  <div className="detail-fields">
                    {selected.item.passkeys?.map((passkey) => (
                      <div className="detail-field" key={passkey.credentialId}>
                        <label>Passkey · {passkey.rpId}</label>
                        <p>{passkey.userDisplayName || passkey.userName}</p>
                      </div>
                    ))}
                    {selected.item.totp && (
                      <OtpDisplay
                        value={selected.item.totp}
                        onCopy={(code) => void perform(() => copy(code))}
                      />
                    )}
                    {selected.item.fields
                      .filter((f) => f.value)
                      .map((field) => (
                        <div className="detail-field" key={field.id}>
                          <label>{field.label}</label>
                          <div>
                            <span className={field.type === 'secret' ? 'mono secret-value' : ''}>
                              {field.type === 'secret' && !revealed.includes(field.id)
                                ? '••••••••••••'
                                : field.value}
                            </span>
                            <div className="field-actions">
                              {field.type === 'secret' && (
                                <button
                                  className="icon-button"
                                  aria-label={`${revealed.includes(field.id) ? 'Hide' : 'Reveal'} ${field.label}`}
                                  onClick={() =>
                                    setRevealed(
                                      revealed.includes(field.id)
                                        ? revealed.filter((i) => i !== field.id)
                                        : [...revealed, field.id],
                                    )
                                  }
                                >
                                  {revealed.includes(field.id) ? (
                                    <EyeOff size={15} />
                                  ) : (
                                    <Eye size={15} />
                                  )}
                                </button>
                              )}
                              <button
                                className="icon-button"
                                aria-label={`Copy ${field.label}`}
                                onClick={() => void perform(() => copy(field.value))}
                              >
                                <Copy size={15} />
                              </button>
                            </div>
                          </div>
                        </div>
                      ))}
                  </div>
                  {selected.item.notes && (
                    <div className="note-content">
                      <label>{selected.item.kind === 'note' ? 'Secure note' : 'Notes'}</label>
                      <p>{selected.item.notes}</p>
                    </div>
                  )}
                  {selected.item.attachments.length > 0 && (
                    <div className="attachment-section">
                      <label>ATTACHMENTS</label>
                      {selected.item.attachments.map((a) => (
                        <button
                          key={a.id}
                          className="attachment"
                          onClick={() =>
                            void perform(async () => {
                              const bytes = await client.attachment(
                                selected.vault.id,
                                selected.item.id,
                                a.id,
                              );
                              try {
                                await download(a.name, bytes);
                              } finally {
                                wipe(bytes);
                              }
                            })
                          }
                        >
                          <span className="attachment-icon">
                            <FileText size={19} />
                          </span>
                          <span>
                            <strong>{a.name}</strong>
                            <small>
                              {Math.max(1, Math.round(a.size / 1024))} KB · Encrypted file
                            </small>
                          </span>
                          <Download size={17} />
                        </button>
                      ))}
                    </div>
                  )}
                  <div className="detail-meta">
                    Last updated{' '}
                    {new Date(selected.item.updatedAt).toLocaleDateString(undefined, {
                      day: 'numeric',
                      month: 'long',
                      year: 'numeric',
                    })}
                  </div>
                  <button
                    className="button secondary small"
                    disabled={busy}
                    onClick={() =>
                      setHistoryItem({ vaultId: selected.vault.id, itemId: selected.item.id })
                    }
                  >
                    <History size={14} /> Item history
                  </button>
                  {selected.vault.role !== 'viewer' && (
                    <button
                      className="button secondary small"
                      disabled={busy}
                      onClick={() =>
                        setShareItem({
                          vaultId: selected.vault.id,
                          itemId: selected.item.id,
                          title: selected.item.title,
                        })
                      }
                    >
                      <Share2 size={14} /> Secure link
                    </button>
                  )}
                  {selected.vault.role !== 'viewer' && (
                    <div className="item-lifecycle">
                      {selected.item.trashedAt ? (
                        <>
                          <button
                            className="button secondary small"
                            disabled={busy}
                            onClick={() =>
                              void perform(
                                async () => {
                                  await client.restoreItem(selected.vault.id, selected.item.id);
                                  setSelection(null);
                                },
                                () =>
                                  lifecycleNotice(
                                    'Item restored. Restoring does not reinstate revoked agent grants.',
                                  ),
                              )
                            }
                          >
                            <RotateCcw size={14} />
                            {selected.item.archivedAt ? 'Restore to archive' : 'Restore item'}
                          </button>
                          <button
                            className="text-button danger"
                            disabled={busy}
                            onClick={() => {
                              if (
                                window.confirm(
                                  `Permanently delete “${selected.item.title}” and its files? This cannot be undone.`,
                                )
                              )
                                void perform(async () => {
                                  await client.permanentlyDeleteItem(
                                    selected.vault.id,
                                    selected.item.id,
                                  );
                                  setSelection(null);
                                }, 'Item permanently deleted.');
                            }}
                          >
                            <Trash2 size={14} />
                            Permanently delete
                          </button>
                        </>
                      ) : (
                        <>
                          <button
                            className="button secondary small"
                            disabled={busy}
                            onClick={() =>
                              void perform(
                                async () => {
                                  await client.archiveItem(
                                    selected.vault.id,
                                    selected.item.id,
                                    !selected.item.archivedAt,
                                  );
                                  setSelection(null);
                                },
                                () =>
                                  lifecycleNotice(
                                    selected.item.archivedAt
                                      ? 'Item restored to active items.'
                                      : 'Item archived. Refresh saved system credentials on your devices.',
                                  ),
                              )
                            }
                          >
                            <Archive size={14} />
                            {selected.item.archivedAt ? 'Restore to active' : 'Archive item'}
                          </button>
                          <button
                            className="text-button danger"
                            disabled={busy}
                            onClick={() =>
                              void perform(
                                async () => {
                                  await client.trashItem(selected.vault.id, selected.item.id);
                                  setSelection(null);
                                },
                                () =>
                                  lifecycleNotice(
                                    'Moved to trash. Refresh saved system credentials on your devices.',
                                  ),
                              )
                            }
                          >
                            <Trash2 size={14} />
                            Move to trash
                          </button>
                        </>
                      )}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="detail-empty">
                <div className="empty-illustration">
                  <div className="orbit one" />
                  <div className="orbit two" />
                  <span>
                    <Shield size={38} strokeWidth={1.4} />
                  </span>
                  <i className="float-key">
                    <KeyRound size={19} />
                  </i>
                  <i className="float-note">
                    <FileText size={18} />
                  </i>
                </div>
                <h2>No item selected</h2>
                <p>Select an item to view its details, or create a new one.</p>
                <div className="quick-add">
                  {(['login', 'note', 'passport', 'document'] as const).map((kind) => {
                    const I = icons[kind];
                    return (
                      <button key={kind} onClick={() => newItem(kind)}>
                        <I size={18} />
                        {templates[kind].label}
                        <Plus size={13} />
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </section>
        </div>
      </main>
      {mfaPromptModal}
      {historyItem && (
        <ItemHistoryModal
          client={client}
          vaultId={historyItem.vaultId}
          itemId={historyItem.itemId}
          canRestore={vaults.find((v) => v.id === historyItem.vaultId)?.role !== 'viewer'}
          onClose={() => setHistoryItem(null)}
          onRestored={() => {
            refresh();
            setHistoryItem(null);
            setNotice('Earlier revision restored as the current version.');
          }}
        />
      )}
      {shareItem && (
        <ShareLinkModal
          client={client}
          vaultId={shareItem.vaultId}
          itemId={shareItem.itemId}
          itemTitle={shareItem.title}
          onClose={() => setShareItem(null)}
        />
      )}
      {editor && (
        <Editor
          key={editor.item.id}
          item={editor.item}
          initialVaultId={editor.vaultId}
          vaults={vaults}
          browser={browser}
          onClose={() => setEditor(null)}
          onSave={async (vaultId, item, attachments, expected) => {
            await client.saveItem(vaultId, item, attachments, expected);
            refresh();
            setSelection({ vaultId, itemId: item.id });
            setEditor(null);
            setNotice(
              client.online
                ? 'Saved securely.'
                : 'Saved encrypted on this device. Sync when you reconnect.',
            );
          }}
        />
      )}
      {modal === 'create-vault' && (
        <CreateVault
          onClose={() => setModal(null)}
          onCreate={async (name) => {
            const id = await client.createVault(name);
            refresh();
            setVaultFilter(id);
            setKindFilter('all');
            setModal(null);
          }}
        />
      )}
      {modal === 'share' && currentVault && (
        <Sharing
          client={client}
          vault={currentVault}
          onClose={() => setModal(null)}
          onChange={() => refresh()}
        />
      )}
      {modal === 'agents' && (
        <Agents
          client={client}
          selected={
            selected && isActiveItem(selected.item) && selected.vault.role !== 'viewer'
              ? { vaultId: selected.vault.id, item: selected.item }
              : undefined
          }
          onClose={() => setModal(null)}
        />
      )}
      {modal === 'import' && (
        <ImportVault
          client={client}
          vaults={vaults}
          onClose={() => setModal(null)}
          onChange={refresh}
        />
      )}
      {modal === 'health' && (
        <VaultHealth
          vaults={vaults}
          onClose={() => setModal(null)}
          onOpen={(vaultId, itemId) => {
            setVaultFilter(vaultId);
            setKindFilter('all');
            setTagFilter('');
            setSearch('');
            setRevealed([]);
            setSelection({ vaultId, itemId });
            setModal(null);
            setSidebar(false);
          }}
        />
      )}
      {modal === 'credentials' && (
        <CredentialSettings
          client={client}
          onClose={() => setModal(null)}
          onChanged={refresh}
          save={download}
        />
      )}
      {modal === 'sessions' && <SessionSettings client={client} onClose={() => setModal(null)} />}
      {modal === 'mfa' && <MfaSettings client={client} onClose={() => setModal(null)} />}
      {modal === 'share-links' && (
        <ShareLinksModal client={client} onClose={() => setModal(null)} />
      )}
      {modal === 'devices' && <DeviceSettings client={client} onClose={() => setModal(null)} />}
      {modal === 'settings' && (
        <Modal title="Account & security" onClose={() => setModal(null)}>
          <div className="modal-body">
            <div className="settings-block">
              <label>ACCOUNT</label>
              <strong>{client.profile.email}</strong>
              <small>{client.apiUrl}</small>
            </div>
            <div className="settings-block">
              <label>YOUR SHARING FINGERPRINT</label>
              <p className="mono fingerprint">{client.accountFingerprint}</p>
              <p className="muted">
                Share this fingerprint with teammates through a trusted channel so they can verify
                your identity.
              </p>
            </div>
            <div className="settings-block">
              <label>YOUR VAULTS</label>
              {vaults.map((v) => (
                <button
                  key={v.id}
                  className="settings-vault"
                  onClick={() => {
                    setVaultFilter(v.id);
                    setModal('share');
                  }}
                >
                  <FolderLock size={18} />
                  {v.name}
                  <span>
                    {v.members.length} member{v.members.length !== 1 ? 's' : ''}
                  </span>
                  <Users size={16} />
                </button>
              ))}
            </div>
            <p className="muted">
              Your vault locks after 5 minutes of inactivity. If you lose your master password and
              Secret Key, you can recover the account with the Recovery Key from your Emergency Kit.
            </p>
            <DeviceUnlockSettings client={client} label={clientName} />
            <button className="button secondary full" onClick={() => setModal('credentials')}>
              Change password or Secret Key
            </button>
            <button className="button secondary full" onClick={() => setModal('sessions')}>
              Manage server sessions
            </button>
            <button className="button secondary full" onClick={() => setModal('mfa')}>
              Two-factor authentication
            </button>
            <button className="button secondary full" onClick={() => setModal('share-links')}>
              Manage secure links
            </button>
            <button className="button secondary full" onClick={() => setModal('devices')}>
              Manage devices
            </button>
            <button className="button secondary full" onClick={() => setModal('health')}>
              <Shield size={16} />
              Review vault health
            </button>
            {browser?.enablePasskeys && (
              <button
                className="button secondary full"
                disabled={busy}
                onClick={() =>
                  void perform(browser.enablePasskeys!, 'Dovo Pass passkeys enabled for this site.')
                }
              >
                Enable passkeys on this site
              </button>
            )}
            <button
              className="button secondary full"
              onClick={() =>
                void perform(async () => {
                  await download('dovo-pass-encrypted-backup.json', await client.exportEncrypted());
                })
              }
            >
              <Download size={16} />
              Export encrypted backup
            </button>
            <button className="button secondary full" onClick={() => setModal('import')}>
              Import or restore
            </button>
            {client.pendingCount > 0 && (
              <>
                <button
                  className="button secondary full"
                  disabled={busy}
                  onClick={() =>
                    void perform(async () => {
                      await download('dovo-pass-encrypted-drafts.json', client.exportLocalDrafts());
                    })
                  }
                >
                  Export encrypted local drafts
                </button>
                <button
                  className="button secondary full"
                  disabled={busy}
                  onClick={() => {
                    if (
                      window.confirm(
                        'Have you saved your encrypted local drafts? Discard pending changes on this device and load the current server version?',
                      )
                    )
                      void perform(() => client.discardPendingChanges());
                  }}
                >
                  Discard drafts & reload server version
                </button>
              </>
            )}
            <button
              className="button secondary full"
              onClick={() =>
                void perform(async () => {
                  const device = getDeviceUnlock();
                  if (device && (await device.status()).enabled) await device.remove();
                  try {
                    await client.logout();
                  } finally {
                    lock();
                  }
                })
              }
            >
              <LogOut size={16} />
              Sign out
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
function VaultHealth({
  vaults,
  onClose,
  onOpen,
}: {
  vaults: ViewVault[];
  onClose: () => void;
  onOpen: (vaultId: string, itemId: string) => void;
}) {
  const [state, setState] = useState<{
    source: ViewVault[];
    report?: HealthReport;
    error?: string;
  }>();
  const [visible, setVisible] = useState(50);
  useEffect(() => {
    const controller = new AbortController();
    setVisible(50);
    void import('@dovo/core/health')
      .then(({ analyzeVaultHealth }) => analyzeVaultHealth(vaults, { signal: controller.signal }))
      .then((report) => {
        if (!controller.signal.aborted) setState({ source: vaults, report });
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setState({ source: vaults, error: errorMessage(error) });
      });
    return () => controller.abort();
  }, [vaults]);
  const current = state?.source === vaults ? state : undefined;
  const report = current?.report;
  return (
    <Modal title="Vault health" onClose={onClose}>
      <div className="modal-body">
        <p className="muted">
          Checks run on this device using active items already unlocked here. Archive and Trash are
          excluded. Nothing from the analysis is uploaded.
        </p>
        <p className="muted">
          Password strength is an estimate using common and English dictionaries. These checks do
          not include breach monitoring or verify a website’s security.
        </p>
        <div role="status" aria-live="polite">
          {!current && 'Checking your vault…'}
          {report && (
            <>
              <p>
                {report.activeItems} active items · {report.passwordsChecked} passwords assessed
                {report.passwordsSkipped > 0 && ` · ${report.passwordsSkipped} not assessed`}
              </p>
              <p>
                {report.items.length
                  ? `${report.items.length} items to review`
                  : 'No findings from these checks.'}
              </p>
            </>
          )}
        </div>
        {current?.error && (
          <p className="error" role="alert">
            {current.error}
          </p>
        )}
        <div className="health-results">
          {report?.items.slice(0, visible).map((result) => {
            const vault = vaults.find((v) => v.id === result.vaultId);
            const item = vault?.items.find((i) => i.id === result.itemId);
            if (!item) return null;
            return (
              <button
                className="health-result"
                key={`${result.vaultId}/${result.itemId}`}
                onClick={() => onOpen(result.vaultId, result.itemId)}
              >
                <strong>{item.title}</strong>
                <small>{vault?.name}</small>
                {result.findings.map((finding) => (
                  <span key={finding.kind}>{describeHealthFinding(finding)}</span>
                ))}
                <small>Open item →</small>
              </button>
            );
          })}
        </div>
        {report && report.items.length > visible && (
          <button className="button secondary full" onClick={() => setVisible((n) => n + 50)}>
            Show more ({report.items.length - visible} remaining)
          </button>
        )}
      </div>
    </Modal>
  );
}
function CreateVault({
  onClose,
  onCreate,
}: {
  onClose: () => void;
  onCreate: (name: string) => Promise<void>;
}) {
  const [name, setName] = useState(''),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  return (
    <Modal title="New vault" onClose={onClose}>
      <form
        className="modal-body"
        onSubmit={(e) => {
          e.preventDefault();
          setBusy(true);
          void onCreate(name)
            .catch((e) => setError(errorMessage(e)))
            .finally(() => setBusy(false));
        }}
      >
        <p className="muted">
          Keep things together in an encrypted vault. You can share it with teammates later.
        </p>
        <label>
          Vault name
          <input
            autoFocus
            required
            maxLength={100}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Travel, Home, Team…"
          />
        </label>
        {error && (
          <div role="alert" className="error">
            {error}
          </div>
        )}
        <button disabled={busy} className="button primary full">
          {busy ? 'Creating…' : 'Create vault'}
        </button>
      </form>
    </Modal>
  );
}
function Editor({
  item,
  initialVaultId,
  vaults,
  browser,
  onClose,
  onSave,
}: {
  item: Item;
  initialVaultId: string;
  vaults: ViewVault[];
  browser?: BrowserIntegration;
  onClose: () => void;
  onSave: (
    vaultId: string,
    item: Item,
    attachments: AttachmentInput[],
    expected?: Item,
  ) => Promise<void>;
}) {
  const [draft, setDraft] = useState<Item>(structuredClone(item)),
    [otpSetup, setOtpSetup] = useState(item.totp ? totpSetupUri(item.totp) : ''),
    [tagInput, setTagInput] = useState((item.tags ?? []).join(', ')),
    [vaultId, setVaultId] = useState(initialVaultId),
    [files, setFiles] = useState<AttachmentInput[]>([]),
    [attaching, setAttaching] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState('');
  const fileRef = useRef(files),
    mounted = useRef(true);
  fileRef.current = files;
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      for (const file of fileRef.current) wipe(file.bytes);
    };
  }, []);
  const existing = vaults.some((v) => v.items.some((i) => i.id === item.id));
  function kindChange(kind: Item['kind']) {
    setDraft({ ...draft, kind, fields: templates[kind].fields.map((f) => ({ ...f, value: '' })) });
  }
  async function addFiles(list: FileList | null) {
    if (!list || attaching || busy) return;
    const selectedFiles = Array.from(list);
    setAttaching(true);
    setError('');
    const pending: AttachmentInput[] = [];
    try {
      const metas: Item['attachments'] = [];
      if (draft.attachments.length + selectedFiles.length > 20)
        throw new Error('An item supports up to 20 attachments.');
      for (const f of selectedFiles) {
        if (!mounted.current) throw new Error('The editor was closed.');
        if (f.size > 5 * 1024 * 1024) throw new Error(`${f.name} exceeds the 5 MiB limit.`);
        const id = uuid();
        pending.push({ id, bytes: new Uint8Array(await f.arrayBuffer()) });
        metas.push({ id, name: f.name, mime: f.type, size: f.size });
      }
      if (!mounted.current) throw new Error('The editor was closed.');
      fileRef.current = [...fileRef.current, ...pending];
      setFiles(fileRef.current);
      setDraft((current) => ({ ...current, attachments: [...current.attachments, ...metas] }));
    } catch (e) {
      for (const file of pending) wipe(file.bytes);
      if (mounted.current) setError(errorMessage(e));
    } finally {
      if (mounted.current) setAttaching(false);
    }
  }
  return (
    <Modal title={existing ? 'Edit item' : 'New item'} onClose={onClose} wide>
      <form
        className="modal-body"
        onSubmit={(e) => {
          e.preventDefault();
          if (busy || attaching) return;
          let totp: Totp | undefined, tags: string[];
          try {
            totp = parseTotpSetup(otpSetup);
            tags = parseTags(tagInput);
          } catch (error) {
            setError(errorMessage(error));
            return;
          }
          setBusy(true);
          setError('');
          void onSave(
            vaultId,
            {
              ...draft,
              tags,
              totp,
              title: draft.title.trim(),
              updatedAt: new Date().toISOString(),
            },
            files,
            existing ? item : undefined,
          )
            .catch((e) => setError(errorMessage(e)))
            .finally(() => setBusy(false));
        }}
      >
        <div className="form-grid">
          <label>
            Item type
            <select
              value={draft.kind}
              onChange={(e) => kindChange(e.target.value as Item['kind'])}
              disabled={existing}
            >
              {Object.entries(templates).map(([kind, t]) => (
                <option key={kind} value={kind}>
                  {t.label}
                </option>
              ))}
            </select>
          </label>
          <label>
            Save in
            <select
              value={vaultId}
              onChange={(e) => setVaultId(e.target.value)}
              disabled={existing}
            >
              {vaults
                .filter((v) => v.role !== 'viewer')
                .map((v) => (
                  <option key={v.id} value={v.id}>
                    {v.name}
                  </option>
                ))}
            </select>
          </label>
        </div>
        <label>
          Title
          <input
            autoFocus
            required
            maxLength={200}
            value={draft.title}
            onChange={(e) => setDraft({ ...draft, title: e.target.value })}
            placeholder={
              draft.kind === 'passport'
                ? 'My passport'
                : draft.kind === 'note'
                  ? 'Something to remember'
                  : 'Give it a name'
            }
          />
        </label>
        {browser && draft.kind === 'login' && (
          <button
            type="button"
            className="button secondary small"
            onClick={() => {
              setBusy(true);
              void browser
                .capture()
                .then((v) =>
                  setDraft({
                    ...draft,
                    title: draft.title || v.title,
                    fields: draft.fields.map((f) => ({
                      ...f,
                      value:
                        f.id === 'username'
                          ? v.username
                          : f.id === 'password'
                            ? v.password
                            : f.id === 'website'
                              ? v.url
                              : f.value,
                    })),
                  }),
                )
                .catch((e) => setError(errorMessage(e)))
                .finally(() => setBusy(false));
            }}
          >
            <Globe size={15} />
            Capture login from current tab
          </button>
        )}
        {draft.passkeys?.map((p) => (
          <div className="detail-field" key={p.credentialId}>
            <label>Passkey · {p.rpId}</label>
            <p>{p.userDisplayName || p.userName}</p>
            <button
              type="button"
              className="button secondary small"
              onClick={() =>
                setDraft({
                  ...draft,
                  passkeys: draft.passkeys?.filter((key) => key.credentialId !== p.credentialId),
                })
              }
            >
              Remove passkey from vault
            </button>
          </div>
        ))}
        {draft.fields.map((field, index) => (
          <div className="editor-field" key={field.id}>
            <div className="field-label-row">
              <input
                aria-label={`Field ${index + 1} label`}
                required
                maxLength={100}
                value={field.label}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    fields: draft.fields.map((f, i) =>
                      i === index ? { ...f, label: e.target.value } : f,
                    ),
                  })
                }
              />
              <select
                aria-label={`${field.label} field type`}
                value={field.type}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    fields: draft.fields.map((f, i) =>
                      i === index ? { ...f, type: e.target.value as typeof field.type } : f,
                    ),
                  })
                }
              >
                {['text', 'secret', 'date', 'url', 'email', 'multiline'].map((type) => (
                  <option key={type} value={type}>
                    {type}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="icon-button"
                aria-label={`Remove ${field.label} field`}
                onClick={() =>
                  setDraft({ ...draft, fields: draft.fields.filter((_, i) => i !== index) })
                }
              >
                <X size={15} />
              </button>
            </div>
            <div className="field-input-row">
              {field.type === 'multiline' ? (
                <textarea
                  aria-label={field.label}
                  value={field.value}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      fields: draft.fields.map((f, i) =>
                        i === index ? { ...f, value: e.target.value } : f,
                      ),
                    })
                  }
                />
              ) : (
                <input
                  aria-label={field.label}
                  type={
                    field.type === 'secret' ? 'password' : field.type === 'date' ? 'date' : 'text'
                  }
                  autoComplete="off"
                  value={field.value}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      fields: draft.fields.map((f, i) =>
                        i === index ? { ...f, value: e.target.value } : f,
                      ),
                    })
                  }
                />
              )}{' '}
              {field.type === 'secret' && (
                <button
                  type="button"
                  className="button secondary small"
                  aria-label={`Generate ${field.label}`}
                  onClick={() =>
                    setDraft({
                      ...draft,
                      fields: draft.fields.map((f, i) =>
                        i === index ? { ...f, value: generatePassword() } : f,
                      ),
                    })
                  }
                >
                  Generate
                </button>
              )}
            </div>
          </div>
        ))}
        {draft.fields.length < 100 && (
          <button
            type="button"
            className="text-button"
            onClick={() =>
              setDraft({
                ...draft,
                fields: [
                  ...draft.fields,
                  { id: uuid(), label: 'Custom field', type: 'text', value: '' },
                ],
              })
            }
          >
            <Plus size={14} />
            Add custom field
          </button>
        )}
        <label>
          {draft.kind === 'note' ? 'Secure note' : 'Notes'}
          <textarea
            aria-label={draft.kind === 'note' ? 'Secure note' : 'Notes'}
            rows={draft.kind === 'note' ? 8 : 3}
            value={draft.notes}
            onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
            placeholder="Only the people you choose can read this."
          />
        </label>
        <label>
          Tags (comma separated)
          <input
            aria-label="Tags (comma separated)"
            value={tagInput}
            onChange={(e) => setTagInput(e.target.value)}
            placeholder="Personal, Travel, Work"
          />
        </label>
        <label>
          One-time password setup key or otpauth URI
          <input
            type="password"
            autoComplete="off"
            value={otpSetup}
            onChange={(e) => setOtpSetup(e.target.value)}
          />
          <small>Leave empty to remove it. The setup secret is encrypted with this item.</small>
        </label>
        <div className="upload-box">
          <Paperclip size={18} />
          <div>
            <strong>Encrypted attachments</strong>
            <small>Passport scans, PDFs, or any file · up to 5 MiB each</small>
          </div>
          <label className="button secondary small">
            Add files
            <input
              aria-label="Attach files"
              type="file"
              multiple
              disabled={busy || attaching}
              onChange={(e) => {
                void addFiles(e.target.files);
                e.target.value = '';
              }}
            />
          </label>
        </div>
        {draft.attachments.map((a) => (
          <div className="staged-file" key={a.id}>
            <FileText size={16} />
            <span>{a.name}</span>
            <button
              type="button"
              className="icon-button"
              aria-label={`Remove ${a.name}`}
              onClick={() => {
                const removed = files.find((f) => f.id === a.id);
                if (removed) wipe(removed.bytes);
                setFiles(files.filter((f) => f.id !== a.id));
                setDraft({ ...draft, attachments: draft.attachments.filter((f) => f.id !== a.id) });
              }}
            >
              <X size={14} />
            </button>
          </div>
        ))}
        <label className="checkbox">
          <input
            type="checkbox"
            checked={draft.favorite}
            onChange={(e) => setDraft({ ...draft, favorite: e.target.checked })}
          />
          Add to favorites
        </label>
        {error && (
          <div role="alert" className="error">
            {error}
          </div>
        )}
        <div className="modal-actions">
          <button type="button" className="button secondary" disabled={busy} onClick={onClose}>
            Cancel
          </button>
          <button className="button primary" disabled={busy || attaching}>
            {busy ? 'Encrypting & saving…' : 'Save securely'}
            <LockKeyhole size={15} />
          </button>
        </div>
      </form>
    </Modal>
  );
}
function Sharing({
  client,
  vault,
  onClose,
  onChange,
}: {
  client: VaultClient;
  vault: ViewVault;
  onClose: () => void;
  onChange: () => void;
}) {
  const [email, setEmail] = useState(''),
    [recipient, setRecipient] = useState<PublicIdentity | null>(null),
    [verified, setVerified] = useState(''),
    [role, setRole] = useState<'editor' | 'viewer'>('editor'),
    [busy, setBusy] = useState(false),
    [error, setError] = useState('');
  async function act(fn: () => Promise<void>) {
    setBusy(true);
    setError('');
    try {
      await fn();
      onChange();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title={`Share ${vault.name}`} onClose={onClose}>
      <div className="modal-body">
        <p className="muted">
          Everyone uses their own Secret Key. Only members can decrypt this vault.
        </p>
        <div className="member-list">
          {vault.members.map((m) => (
            <div className="member" key={m.user.id}>
              <div className="avatar">{m.user.email[0]?.toUpperCase()}</div>
              <div>
                <strong>{m.user.email}</strong>
                <small>{m.role}</small>
              </div>
              {vault.role === 'owner' && m.role !== 'owner' && (
                <button
                  className="icon-button danger"
                  disabled={busy}
                  aria-label={`Remove ${m.user.email}`}
                  onClick={() => {
                    if (
                      window.confirm(
                        `Remove ${m.user.email}? This re-encrypts the vault and attachments, and revokes all agent grants for it. Previously copied passwords remain accessible to them.`,
                      )
                    )
                      void act(() => client.removeMember(vault.id, m.user.id));
                  }}
                >
                  <Trash2 size={15} />
                </button>
              )}
            </div>
          ))}
        </div>
        {vault.role === 'owner' && (
          <>
            <hr />
            <h3>Add a teammate</h3>
            <p className="muted">They need a Dovo Pass account on this server first.</p>
            <label>
              Teammate email
              <div className="field-input-row">
                <input
                  type="email"
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    setRecipient(null);
                    setVerified('');
                  }}
                  placeholder="teammate@example.com"
                />
                <button
                  className="button secondary"
                  disabled={busy || !email}
                  onClick={() =>
                    void act(async () => {
                      setRecipient(await client.lookup(email));
                    })
                  }
                >
                  Find
                </button>
              </div>
            </label>
            {recipient && (
              <>
                <div className="kit">
                  <strong>Verify their identity</strong>
                  <p>
                    Ask your teammate for the sharing fingerprint shown in their account settings,
                    through a trusted channel. Compare it with:
                  </p>
                  <p className="mono fingerprint">{fingerprint(recipient)}</p>
                </div>
                <label>
                  Paste the fingerprint your teammate sent
                  <input
                    value={verified}
                    onChange={(e) => setVerified(e.target.value)}
                    autoComplete="off"
                    placeholder="Verified fingerprint"
                  />
                </label>
                <label>
                  Access
                  <select value={role} onChange={(e) => setRole(e.target.value as typeof role)}>
                    <option value="editor">Can view and edit</option>
                    <option value="viewer">Can view</option>
                  </select>
                </label>
                <button
                  className="button primary full"
                  disabled={busy || !verified}
                  onClick={() =>
                    void act(async () => {
                      await client.share(vault.id, recipient, verified, role);
                      setRecipient(null);
                      setEmail('');
                      setVerified('');
                    })
                  }
                >
                  <Users size={16} />
                  {busy ? 'Updating encrypted keys…' : 'Share encrypted vault'}
                </button>
              </>
            )}
          </>
        )}
        {error && (
          <div role="alert" className="error">
            {error}
          </div>
        )}
      </div>
    </Modal>
  );
}
function Agents({
  client,
  selected,
  onClose,
}: {
  client: VaultClient;
  selected?: { vaultId: string; item: Item };
  onClose: () => void;
}) {
  const [agents, setAgents] = useState<{ id: string; name: string; boxKey: string }[]>([]),
    [grants, setGrants] = useState<Grant[]>([]),
    [name, setName] = useState(''),
    [agentId, setAgentId] = useState(''),
    [minutes, setMinutes] = useState(15),
    [origin, setOrigin] = useState(''),
    [environment, setEnvironment] = useState(false),
    [http, setHttp] = useState(true),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [created, setCreated] = useState<AgentConfiguration | null>(null);
  async function load() {
    const [a, g] = await Promise.all([client.agents(), client.grants()]);
    setAgents(a);
    setGrants(g);
  }
  useEffect(() => {
    void load().catch((e) => setError(errorMessage(e)));
  }, []);
  async function act(fn: () => Promise<void>) {
    setBusy(true);
    setError('');
    try {
      await fn();
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="Agent access" onClose={onClose}>
      <div className="modal-body">
        <p className="muted">
          Give an agent a specific item for a limited time. Your personal Secret Key stays private.
        </p>
        <label>
          New agent name
          <div className="field-input-row">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="My development agent"
              maxLength={100}
            />
            <button
              className="button secondary"
              disabled={busy || !name.trim()}
              onClick={() =>
                void act(async () => {
                  const config = await client.createAgent(name.trim());
                  setCreated(config);
                  setName('');
                  setAgentId(config.id);
                })
              }
            >
              Create
            </button>
          </div>
        </label>
        {created && (
          <div className="kit">
            <strong>Save this agent’s private configuration</strong>
            <p>
              It is shown only now. Anyone with this file can use its active grants. Store it with
              file permissions 0600.
            </p>
            <button
              className="button secondary small"
              onClick={() =>
                void act(async () => {
                  if (
                    await download(
                      `dovo-agent-${created.id}.json`,
                      JSON.stringify(created, null, 2),
                    )
                  )
                    setCreated(null);
                })
              }
            >
              <Download size={15} />
              Download configuration
            </button>
          </div>
        )}
        {selected ? (
          <>
            <hr />
            <h3>Grant access to “{selected.item.title}”</h3>
            <label>
              Agent
              <select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
                <option value="">Select an agent</option>
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Expires in
              <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
                <option value={15}>15 minutes</option>
                <option value={60}>1 hour</option>
                <option value={1440}>24 hours</option>
              </select>
            </label>
            <label className="checkbox">
              <input type="checkbox" checked={http} onChange={(e) => setHttp(e.target.checked)} />
              HTTP bearer requests to an allowed origin
            </label>
            {http && (
              <label>
                Allowed HTTPS origin
                <input
                  type="url"
                  value={origin}
                  onChange={(e) => setOrigin(e.target.value)}
                  placeholder="https://api.example.com"
                />
              </label>
            )}
            <label className="checkbox">
              <input
                type="checkbox"
                checked={environment}
                onChange={(e) => setEnvironment(e.target.checked)}
              />
              Inject a field into a child process environment
            </label>
            <p className="muted">
              An agent that receives a raw credential can retain it. Expiry and revocation stop
              future delivery; use short-lived service credentials where possible.
            </p>
            <button
              className="button primary full"
              disabled={busy || !agentId || (!http && !environment)}
              onClick={() =>
                void act(async () => {
                  const agent = agents.find((a) => a.id === agentId)!;
                  await client.grant(
                    selected.vaultId,
                    selected.item.id,
                    agent,
                    minutes,
                    [
                      ...(http ? ['http' as const] : []),
                      ...(environment ? ['environment' as const] : []),
                    ],
                    http ? [origin] : [],
                  );
                })
              }
            >
              Grant access
            </button>
          </>
        ) : (
          <p className="kit">Select a vault item before opening Agent access to create a grant.</p>
        )}
        {grants.length > 0 && (
          <>
            <hr />
            <h3>Active grants</h3>
            {grants.map((g) => (
              <div className="member" key={g.id}>
                <Terminal size={17} />
                <div>
                  <strong>{agents.find((a) => a.id === g.agentId)?.name ?? 'Agent'}</strong>
                  <small>Expires {new Date(g.expiresAt).toLocaleString()}</small>
                </div>
                <button
                  className="button secondary small"
                  disabled={busy}
                  onClick={() => void act(() => client.revokeGrant(g.id))}
                >
                  Revoke
                </button>
              </div>
            ))}
          </>
        )}
        {error && (
          <div role="alert" className="error">
            {error}
          </div>
        )}
      </div>
    </Modal>
  );
}

function ImportVault({
  client,
  vaults,
  onClose,
  onChange,
}: {
  client: VaultClient;
  vaults: ViewVault[];
  onClose: () => void;
  onChange: () => void;
}) {
  const writable = vaults.filter((v) => v.role !== 'viewer');
  const [format, setFormat] = useState<ImportFormat>('dovo-backup'),
    [file, setFile] = useState<File | null>(null),
    [password, setPassword] = useState(''),
    [secretKey, setSecretKey] = useState(''),
    [destination, setDestination] = useState(writable[0]?.id ?? ''),
    [plan, setPlan] = useState<ImportPlan>(),
    [busy, setBusy] = useState(false),
    [attempted, setAttempted] = useState(false),
    [progress, setProgress] = useState(0),
    [error, setError] = useState(''),
    [result, setResult] = useState('');
  const lifecycle = useRef(0),
    planRef = useRef<ImportPlan | undefined>(undefined),
    input = useRef<HTMLInputElement>(null);
  useEffect(
    () => () => {
      lifecycle.current++;
      if (planRef.current) disposeImport(planRef.current);
    },
    [],
  );
  const target = writable.find((v) => v.id === destination);
  async function preview() {
    if (!file) return;
    const generation = lifecycle.current;
    setBusy(true);
    setError('');
    try {
      if (file.size > MAX_IMPORT_BYTES) throw new Error('Import files must be at most 64 MiB.');
      const bytes = new Uint8Array(await file.arrayBuffer());
      let next: ImportPlan;
      try {
        next = await prepareImport(
          format,
          format === '1password-1pux' || format === 'proton-zip' ? bytes : decodeImportFile(bytes),
          { password, secretKey },
        );
      } finally {
        wipe(bytes);
      }
      if (generation !== lifecycle.current || !client.unlocked) {
        disposeImport(next);
        return;
      }
      if (generation !== lifecycle.current || !client.unlocked) {
        disposeImport(next);
        return;
      }
      planRef.current = next;
      setPlan(next);
    } catch (e) {
      if (generation === lifecycle.current) setError(errorMessage(e));
    } finally {
      if (generation === lifecycle.current) {
        setPassword('');
        setSecretKey('');
        setFile(null);
        setBusy(false);
        if (input.current) input.current.value = '';
      }
    }
  }
  async function commit() {
    if (!plan || !target) return;
    const generation = lifecycle.current;
    setAttempted(true);
    setBusy(true);
    setError('');
    try {
      const outcome = await client.importItems(destination, plan, (done) => {
        if (generation !== lifecycle.current) throw new Error('Import closed.');
        setProgress(done);
      });
      if (generation !== lifecycle.current) return;
      setResult(
        `${outcome.imported + outcome.skipped} items saved. ${outcome.queued ? `${outcome.queued} encrypted local drafts await sync.` : 'Synced with the server.'}`,
      );
      disposeImport(plan);
      planRef.current = undefined;
      setPlan(undefined);
    } catch (e) {
      if (generation === lifecycle.current)
        setError(
          `${errorMessage(e)} Some items may already be saved. Retry this review to skip unchanged items already imported.`,
        );
    } finally {
      if (generation === lifecycle.current) {
        setBusy(false);
        onChange();
      }
    }
  }
  return (
    <Modal
      title="Import or restore"
      onClose={() => {
        if (!busy) onClose();
      }}
    >
      <div className="modal-body">
        <p className="muted">
          Files are read and decrypted on this device. Imported items are encrypted before sync.
          Imports create copies in one vault.
        </p>
        {!plan && !result && (
          <>
            <label>
              Source format
              <select
                aria-label="Source format"
                disabled={busy}
                value={format}
                onChange={(e) => {
                  const next = importFormats.find((f) => f === e.target.value);
                  if (next) setFormat(next);
                }}
              >
                {importFormats.map((f) => (
                  <option key={f} value={f}>
                    {importFormatLabels[f]}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Import file
              <input
                ref={input}
                aria-label="Import file"
                type="file"
                accept={
                  format === 'dovo-backup'
                    ? '.json'
                    : format === '1password-csv' ||
                        format === 'proton-csv' ||
                        format === 'browser-csv'
                      ? '.csv'
                      : '.1pux,.zip'
                }
                disabled={busy}
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
            </label>
            {format === 'dovo-backup' ? (
              <>
                <p className="muted">
                  Use the original backup account’s credentials, even when restoring to a different
                  account. Local-draft exports are unsupported.
                </p>
                <label>
                  Original master password
                  <input
                    aria-label="Original master password"
                    type="password"
                    autoComplete="off"
                    value={password}
                    disabled={busy}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </label>
                <label>
                  Original Secret Key
                  <input
                    aria-label="Original Secret Key"
                    type="password"
                    autoComplete="off"
                    value={secretKey}
                    disabled={busy}
                    onChange={(e) => setSecretKey(e.target.value)}
                  />
                </label>
              </>
            ) : format === '1password-1pux' || format === 'proton-zip' ? (
              <p className="muted">
                ZIP exports contain plaintext secrets, including document files. Keep the source
                only as long as needed to verify migration.
              </p>
            ) : (
              <p className="muted">
                CSV exports contain plaintext secrets. Keep the source only as long as needed to
                verify migration.
              </p>
            )}
            <button
              className="button primary full"
              disabled={busy || !file || (format === 'dovo-backup' && (!password || !secretKey))}
              onClick={() => void preview()}
            >
              {busy ? 'Reading locally…' : 'Review import'}
            </button>
          </>
        )}
        {plan && (
          <>
            <p role="status">
              {plan.entries.length} items ready to import.{' '}
              {attempted
                ? 'Retry skips unchanged items already saved.'
                : 'Nothing is sent until you choose Import.'}
            </p>
            {plan.warnings.map((w) => (
              <p className="muted" key={w}>
                {w}
              </p>
            ))}
            <label>
              Destination vault
              <select
                aria-label="Destination vault"
                value={destination}
                disabled={busy || attempted}
                onChange={(e) => setDestination(e.target.value)}
              >
                {writable.map((v) => (
                  <option key={v.id} value={v.id}>
                    {v.name} ({v.members.length} {v.members.length === 1 ? 'member' : 'members'})
                  </option>
                ))}
              </select>
            </label>
            <p className="muted">
              {target
                ? `${target.members.length} vault ${target.members.length === 1 ? 'member can' : 'members can'} read these imported items.`
                : 'Create a writable vault before importing.'}
            </p>
            {!!progress && (
              <p role="status">
                Saved {progress} of {plan.entries.length} items.
              </p>
            )}
            <button
              className="button primary full"
              disabled={busy || !target}
              onClick={() => void commit()}
            >
              {busy ? 'Importing…' : attempted ? 'Retry import' : 'Import items'}
            </button>
          </>
        )}
        {!!result && <p role="status">{result}</p>}
        {!!error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <button className="button secondary full" disabled={busy} onClick={onClose}>
          {result ? 'Done' : 'Cancel'}
        </button>
      </div>
    </Modal>
  );
}
