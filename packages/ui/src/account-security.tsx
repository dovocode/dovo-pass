import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  generateRecoveryKey,
  generateSecretKey,
  type CredentialChange,
  type DeviceView,
  type MfaStatus,
  type SessionView,
  type VaultClient,
} from '@dovo/core';
import { Modal } from './modal';

const message = (error: unknown) =>
  error instanceof Error ? error.message : 'Something went wrong.';
export function CredentialSettings({
  client,
  onClose,
  onChanged,
  save,
}: {
  client: VaultClient;
  onClose: () => void;
  onChanged: () => void;
  save: (name: string, contents: string) => Promise<boolean>;
}) {
  const [currentPassword, setCurrentPassword] = useState(''),
    [currentSecret, setCurrentSecret] = useState(''),
    [newPassword, setNewPassword] = useState(''),
    [confirmation, setConfirmation] = useState(''),
    [regenerate, setRegenerate] = useState(false),
    [rotateRecovery, setRotateRecovery] = useState(false),
    [saved, setSaved] = useState(false),
    [prepared, setPrepared] = useState<{
      change: CredentialChange;
      secret: string;
      recoveryKey?: string;
    }>(),
    [busy, setBusy] = useState(false),
    [attempted, setAttempted] = useState(false),
    [done, setDone] = useState(false),
    [error, setError] = useState('');
  const lifecycle = useRef(0);
  useEffect(
    () => () => {
      lifecycle.current++;
    },
    [],
  );
  async function prepare(event: FormEvent) {
    event.preventDefault();
    const generation = lifecycle.current;
    setError('');
    if (newPassword !== confirmation) {
      setError('The new passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const secret = regenerate ? generateSecretKey() : currentSecret.trim();
      const recoveryKey = rotateRecovery ? generateRecoveryKey() : undefined;
      const change = await client.prepareCredentialChange(
        currentPassword,
        currentSecret,
        newPassword,
        secret,
        recoveryKey,
      );
      if (generation !== lifecycle.current || !client.unlocked) return;
      setPrepared({ change, secret, recoveryKey });
      setCurrentPassword('');
      setCurrentSecret('');
      setNewPassword('');
      setConfirmation('');
    } catch (error) {
      if (generation === lifecycle.current) setError(message(error));
    } finally {
      if (generation === lifecycle.current) setBusy(false);
    }
  }
  async function commit() {
    if (!prepared || !saved) return;
    const generation = lifecycle.current;
    setBusy(true);
    setError('');
    setAttempted(true);
    try {
      await client.commitCredentialChange(prepared.change);
      if (generation !== lifecycle.current || !client.unlocked) return;
      setDone(true);
      setPrepared(undefined);
      onChanged();
    } catch (error) {
      if (generation === lifecycle.current) setError(message(error));
    } finally {
      if (generation === lifecycle.current) setBusy(false);
    }
  }
  return (
    <Modal title="Change account credentials" onClose={onClose} canClose={!busy}>
      <div className="modal-body">
        <p className="muted">
          Changes require your current master password and Secret Key. Vault contents and sharing
          identities are preserved. Other server sessions will end.
        </p>
        <p className="muted">
          Protected device unlock, system credential copies and older backups can still work. This
          does not remove a lost device’s keys. Keep both Emergency Kits until the change is
          confirmed.
        </p>
        {done ? (
          <div role="status">
            <p>Account credentials updated.</p>
            <p className="muted">
              Use your new credentials for password sign-in. Trusted device unlock stays enabled.
            </p>
            <button className="button full" onClick={onClose}>
              Done
            </button>
          </div>
        ) : prepared ? (
          <>
            <p role="status">
              Ready to apply credential revision {prepared.change.profile.credentialRevision}.
            </p>
            <p className="muted">
              {regenerate
                ? 'Your personal Secret Key will change.'
                : 'Your personal Secret Key stays the same.'}{' '}
              {prepared.recoveryKey
                ? 'Your Recovery Key will change; save the new one in the kit. The old Recovery Key will stop working.'
                : 'Your Recovery Key stays the same.'}{' '}
              Your master password is never included in the kit.
            </p>
            <button
              className="button secondary full"
              disabled={busy}
              onClick={() => {
                setError('');
                void save(
                  'Dovo Pass Updated Emergency Kit.txt',
                  `DOVO PASS — EMERGENCY KIT\n\nServer: ${client.apiUrl}\nEmail: ${client.profile.email}\nCredential revision: ${prepared.change.profile.credentialRevision}\nSecret Key: ${prepared.secret}\n${prepared.recoveryKey ? `Recovery Key: ${prepared.recoveryKey}\n` : ''}\nYour new master password is also required. Keep both kits until Dovo Pass confirms the change. Older backups may still require older credentials.\n`,
                ).catch((error: unknown) => setError(message(error)));
              }}
            >
              Download updated Emergency Kit
            </button>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={saved}
                onChange={(event) => setSaved(event.target.checked)}
                disabled={busy}
              />
              {prepared.recoveryKey
                ? 'I saved the updated Secret Key and Recovery Key and remember the new master password.'
                : 'I saved the updated Secret Key and remember the new master password.'}
            </label>
            <button className="button full" onClick={() => void commit()} disabled={busy || !saved}>
              {busy
                ? 'Applying…'
                : attempted
                  ? 'Retry credential change'
                  : 'Apply credential change'}
            </button>
          </>
        ) : (
          <form onSubmit={(event) => void prepare(event)}>
            <label>
              Current master password
              <input
                type="password"
                autoComplete="current-password"
                required
                value={currentPassword}
                onChange={(event) => setCurrentPassword(event.target.value)}
                disabled={busy}
              />
            </label>
            <label>
              Current Secret Key
              <input
                type="password"
                autoComplete="off"
                required
                value={currentSecret}
                onChange={(event) => setCurrentSecret(event.target.value)}
                disabled={busy}
              />
            </label>
            <label>
              New master password
              <input
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                maxLength={1024}
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
                disabled={busy}
              />
            </label>
            <label>
              Confirm new master password
              <input
                type="password"
                autoComplete="new-password"
                required
                minLength={12}
                maxLength={1024}
                value={confirmation}
                onChange={(event) => setConfirmation(event.target.value)}
                disabled={busy}
              />
            </label>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={regenerate}
                onChange={(event) => setRegenerate(event.target.checked)}
                disabled={busy}
              />
              Regenerate my personal Secret Key too
            </label>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={rotateRecovery}
                onChange={(event) => setRotateRecovery(event.target.checked)}
                disabled={busy}
              />
              Also generate a new Recovery Key
            </label>
            <button className="button full" type="submit" disabled={busy}>
              {busy ? 'Preparing…' : 'Review credential change'}
            </button>
          </form>
        )}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
      </div>
    </Modal>
  );
}

export function SessionSettings({ client, onClose }: { client: VaultClient; onClose: () => void }) {
  const [state, setState] = useState<{ sessions: SessionView[]; total: number }>(),
    [name, setName] = useState(''),
    [busy, setBusy] = useState(true),
    [error, setError] = useState(''),
    [notice, setNotice] = useState('');
  const lifecycle = useRef(0);
  async function load(generation: number) {
    const result = await client.sessions();
    if (generation !== lifecycle.current || !client.unlocked) return;
    setState(result);
    setName(result.sessions.find((session) => session.current)?.name ?? '');
  }
  useEffect(() => {
    const generation = lifecycle.current;
    void load(generation)
      .catch((error: unknown) => {
        if (generation === lifecycle.current) setError(message(error));
      })
      .finally(() => {
        if (generation === lifecycle.current) setBusy(false);
      });
    return () => {
      lifecycle.current++;
    };
  }, [client]);
  async function act(action: () => Promise<void>, notice: string) {
    const generation = lifecycle.current;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await action();
      await load(generation);
      if (generation === lifecycle.current) setNotice(notice);
    } catch (error) {
      if (generation === lifecycle.current) setError(message(error));
    } finally {
      if (generation === lifecycle.current) setBusy(false);
    }
  }
  const current = state?.sessions.find((session) => session.current);
  return (
    <Modal title="Active server sessions" onClose={onClose} canClose={!busy}>
      <div className="modal-body">
        <p className="muted">
          Session names are encrypted. Ending a session blocks its next server request. It cannot
          erase cached secrets or stop a trusted device key from signing in again after an explicit
          unlock.
        </p>
        <p className="muted">
          These are server sessions, not a device inventory. System providers may create short-lived
          unlabeled sessions. Offline devices and protected unlock keys are not listed here.
        </p>
        <p role="status">
          {busy
            ? 'Updating sessions…'
            : state
              ? `${state.total} active server sessions`
              : 'Sessions unavailable.'}
        </p>
        {state && state.total > state.sessions.length && (
          <p className="muted">
            Showing the latest {state.sessions.length} sessions. End all other sessions applies to
            the full list.
          </p>
        )}
        {current && (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void act(
                () => client.renameSession(current.id, name),
                'Session name saved encrypted.',
              );
            }}
          >
            <label>
              Name this session
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                maxLength={100}
                required
                disabled={busy}
              />
            </label>
            <button className="button secondary full" disabled={busy || !name.trim()}>
              Save session name
            </button>
          </form>
        )}
        <div className="health-results">
          {state?.sessions.map((session) => (
            <div className="health-result" key={session.id}>
              <strong>
                {session.name}
                {session.current ? ' · This session' : ''}
              </strong>
              <small>
                Started:{' '}
                {session.createdAt
                  ? new Date(session.createdAt).toLocaleString()
                  : 'Unknown (legacy session)'}
              </small>
              <small>
                Last used:{' '}
                {session.lastUsedAt ? new Date(session.lastUsedAt).toLocaleString() : 'Unknown'}
              </small>
              <small>Expires: {new Date(session.expiresAt).toLocaleString()}</small>
              {!session.current && (
                <button
                  className="button secondary small"
                  disabled={busy}
                  onClick={() => {
                    if (
                      window.confirm(
                        `End server session “${session.name}”? Cached secrets and trusted device keys will remain.`,
                      )
                    )
                      void act(() => client.revokeSession(session.id), 'Server session ended.');
                  }}
                >
                  End session
                </button>
              )}
            </div>
          ))}
        </div>
        <button
          className="button secondary full"
          disabled={busy}
          onClick={() => {
            if (
              window.confirm(
                'End all other server sessions? Cached secrets and trusted device keys will remain.',
              )
            )
              void act(async () => {
                await client.revokeOtherSessions();
              }, 'Other server sessions ended.');
          }}
        >
          End all other server sessions
        </button>
        <button
          className="button secondary full"
          disabled={busy}
          onClick={() => void act(async () => {}, 'Session list refreshed.')}
        >
          Refresh sessions
        </button>
        {notice && <p role="status">{notice}</p>}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
      </div>
    </Modal>
  );
}

export function MfaSettings({ client, onClose }: { client: VaultClient; onClose: () => void }) {
  const [status, setStatus] = useState<MfaStatus>(),
    [setup, setSetup] = useState<{ secret: string; otpauthUri: string }>(),
    [setupCode, setSetupCode] = useState(''),
    [codes, setCodes] = useState<string[]>(),
    [codesSaved, setCodesSaved] = useState(false),
    [actionCode, setActionCode] = useState(''),
    [disableCode, setDisableCode] = useState(''),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [notice, setNotice] = useState('');
  const lifecycle = useRef(0);
  async function load(generation: number) {
    const loaded = await client.mfaStatus();
    if (generation === lifecycle.current && client.unlocked) setStatus(loaded);
  }
  useEffect(() => {
    const generation = lifecycle.current;
    void load(generation).catch((e: unknown) => {
      if (generation === lifecycle.current) setError(message(e));
    });
    return () => {
      lifecycle.current++;
    };
  }, [client]);
  async function act(action: () => Promise<void>) {
    const generation = lifecycle.current;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await action();
      if (generation !== lifecycle.current || !client.unlocked) return;
      await load(generation);
    } catch (e) {
      if (generation === lifecycle.current) setError(message(e));
    } finally {
      if (generation === lifecycle.current) setBusy(false);
    }
  }
  function showCodes(loaded: string[]) {
    setCodes(loaded);
    setCodesSaved(false);
    setActionCode('');
  }
  return (
    <Modal title="Two-factor authentication" onClose={onClose} canClose={!busy}>
      <div className="modal-body">
        <p className="muted">
          After your master password and Secret Key, sign-in also requires a code from your
          authenticator app (or a one-time recovery code). Codes are not phishing-resistant: only
          enter them on the real Dovo Pass sign-in screen. The server stores your authenticator
          secret encrypted under a server key; losing that server key disables TOTP codes, but
          recovery codes still work.
        </p>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {notice && <p role="status">{notice}</p>}
        {!status && !error && <p role="status">Loading…</p>}
        {status && !status.configured && (
          <p role="status">
            This server has not enabled two-factor authentication (the administrator must set{' '}
            <span className="mono">MFA_ENCRYPTION_KEY</span>).
          </p>
        )}
        {status?.configured && !status.enabled && !setup && (
          <>
            <p className="muted">
              Add your authenticator app, then confirm with a current code. You will get eight
              one-time recovery codes; old codes stop working when you regenerate them.
            </p>
            <button
              className="button full"
              disabled={busy}
              onClick={() =>
                void act(async () => {
                  setSetup(await client.startTotpEnrolment());
                })
              }
            >
              Set up authenticator app
            </button>
          </>
        )}
        {setup && (
          <>
            <label>
              Authenticator secret key
              <input readOnly value={setup.secret} className="mono" />
            </label>
            <label>
              otpauth:// setup URI
              <input readOnly value={setup.otpauthUri} className="mono" />
            </label>
            <label>
              Setup confirmation code
              <input
                required
                inputMode="numeric"
                autoComplete="one-time-code"
                value={setupCode}
                onChange={(e) => setSetupCode(e.target.value)}
                disabled={busy}
              />
            </label>
            <button
              className="button full"
              disabled={busy || !setupCode.trim()}
              onClick={() =>
                void act(async () => {
                  showCodes(await client.confirmTotpEnrolment(setupCode.trim()));
                  setSetup(undefined);
                  setSetupCode('');
                  setNotice('Two-factor authentication is on.');
                })
              }
            >
              Confirm authenticator setup
            </button>
          </>
        )}
        {status?.enabled && (
          <>
            <p role="status">
              Two-factor authentication is on. {status.recoveryCodesRemaining} recovery codes
              remaining.
            </p>
            <label>
              Code to regenerate recovery codes
              <input
                value={actionCode}
                onChange={(e) => setActionCode(e.target.value)}
                disabled={busy}
                autoComplete="off"
              />
            </label>
            <button
              className="button secondary full"
              disabled={busy || !actionCode.trim()}
              onClick={() =>
                void act(async () => {
                  showCodes(await client.regenerateRecoveryCodes(actionCode.trim()));
                  setNotice('Recovery codes regenerated. Previous codes no longer work.');
                })
              }
            >
              Regenerate recovery codes
            </button>
            <label>
              Code to disable two-factor authentication
              <input
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                disabled={busy}
                autoComplete="off"
              />
            </label>
            <button
              className="button secondary full"
              disabled={busy || !disableCode.trim()}
              onClick={() => {
                if (
                  !window.confirm(
                    'Disable two-factor authentication? Sign-in will only need your password and Secret Key.',
                  )
                )
                  return;
                void act(async () => {
                  await client.disableTotp(disableCode.trim());
                  setDisableCode('');
                  setNotice('Two-factor authentication is off.');
                });
              }}
            >
              Disable two-factor authentication
            </button>
          </>
        )}
        {codes && (
          <div className="health-result">
            <strong>Recovery codes — save them now</strong>
            <p className="muted">
              Each code works once. Store them somewhere safe and offline; they are shown only now.
            </p>
            <textarea readOnly rows={8} value={codes.join('\n')} className="mono" />
            <label className="checkbox">
              <input
                type="checkbox"
                checked={codesSaved}
                onChange={(e) => setCodesSaved(e.target.checked)}
                disabled={busy}
              />
              I saved these recovery codes somewhere safe.
            </label>
            <button
              className="button full"
              disabled={busy || !codesSaved}
              onClick={() => {
                setCodes(undefined);
                onClose();
              }}
            >
              Done
            </button>
          </div>
        )}
      </div>
    </Modal>
  );
}

export function DeviceSettings({ client, onClose }: { client: VaultClient; onClose: () => void }) {
  const [devices, setDevices] = useState<DeviceView[]>(),
    [error, setError] = useState(''),
    [notice, setNotice] = useState(''),
    [busy, setBusy] = useState(false);
  const lifecycle = useRef(0);
  async function load(generation: number) {
    const loaded = await client.devices();
    if (generation === lifecycle.current && client.unlocked) setDevices(loaded);
  }
  useEffect(() => {
    const generation = lifecycle.current;
    void load(generation).catch((e: unknown) => {
      if (generation === lifecycle.current) setError(message(e));
    });
    return () => {
      lifecycle.current++;
    };
  }, [client]);
  async function revoke(device: DeviceView) {
    if (
      !window.confirm(
        `Revoke “${device.label}”? Its device-unlock sign-ins and sessions will stop working online. Password sign-in still works.`,
      )
    )
      return;
    const generation = lifecycle.current;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await client.revokeDevice(device.id);
      if (generation !== lifecycle.current) return;
      setNotice('Device revoked.');
      await load(generation);
    } catch (e) {
      if (generation === lifecycle.current) setError(message(e));
    } finally {
      if (generation === lifecycle.current) setBusy(false);
    }
  }
  return (
    <Modal title="Manage devices" onClose={onClose} canClose={!busy}>
      <div className="modal-body">
        <p className="muted">
          Devices registered for protected unlock. Revoking a device ends its sessions and blocks
          its unlock sign-ins the next time it is online; it cannot erase copies already on that
          device, so change your password too if it was lost.
        </p>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {notice && <p role="status">{notice}</p>}
        {!devices && !error && <p role="status">Loading…</p>}
        {devices && devices.length === 0 && (
          <p role="status">
            No registered devices. Enable device unlock on a device to register it.
          </p>
        )}
        {devices?.map((device) => (
          <div className="health-result" key={device.id}>
            <strong>
              {device.label}
              {device.id === client.currentDeviceId ? ' · This device' : ''}
            </strong>
            <small>
              Registered {new Date(device.createdAt).toLocaleString()}
              {device.revokedAt ? ` · revoked ${new Date(device.revokedAt).toLocaleString()}` : ''}
            </small>
            {!device.revokedAt && (
              <button
                className="button secondary small"
                disabled={busy}
                onClick={() => void revoke(device)}
              >
                Revoke device
              </button>
            )}
          </div>
        ))}
      </div>
    </Modal>
  );
}
