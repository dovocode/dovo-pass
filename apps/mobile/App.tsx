import { useState, useEffect, useRef, type ReactNode } from 'react';
import {
  View,
  Text,
  TextInput,
  Pressable,
  ScrollView,
  StyleSheet,
  Modal,
  Alert,
  AppState,
  ActivityIndicator,
  KeyboardAvoidingView,
  Platform,
} from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import AsyncStorage from '@react-native-async-storage/async-storage';
import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import * as Clipboard from 'expo-clipboard';
import * as DocumentPicker from 'expo-document-picker';
import * as Sharing from 'expo-sharing';
import { File, Paths } from 'expo-file-system';
import {
  VaultClient,
  ready,
  uuid,
  generateSecretKey,
  generateRecoveryKey,
  generatePassword,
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
  type AgentConfiguration,
  type Grant,
  type PublicIdentity,
  type Totp,
  type CredentialChange,
  type SessionView,
  type MfaStatus,
  type DeviceView,
} from '@dovo/core';
import { z } from 'zod';
import { Autofill, type AutofillStatus } from './src/autofill';
const cache = {
  get: (key: string) => AsyncStorage.getItem(key),
  set: (key: string, value: string) => AsyncStorage.setItem(key, value),
};
const message = (e: unknown) => (e instanceof Error ? e.message : 'Something went wrong.');
async function shareFile(name: string, value: string | Uint8Array) {
  if (!(await Sharing.isAvailableAsync()))
    throw new Error('File sharing is unavailable on this device.');
  const file = new File(Paths.cache, `${uuid()}-${name.replace(/[^a-zA-Z0-9._-]/g, '_')}`);
  try {
    file.write(value);
    await Sharing.shareAsync(file.uri);
  } finally {
    if (file.exists) file.delete();
  }
}
function Button({
  children,
  onPress,
  secondary = false,
  disabled = false,
}: {
  children: ReactNode;
  onPress: () => void;
  secondary?: boolean;
  disabled?: boolean;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      disabled={disabled}
      onPress={onPress}
      style={[s.button, secondary && s.secondary, disabled && { opacity: 0.5 }]}
    >
      <Text style={[s.buttonText, secondary && { color: '#1759b2' }]}>{children}</Text>
    </Pressable>
  );
}
function Input({
  label,
  value,
  onChangeText,
  secret = false,
  multiline = false,
  placeholder,
  editable = true,
}: {
  label: string;
  value: string;
  onChangeText: (value: string) => void;
  secret?: boolean;
  multiline?: boolean;
  placeholder?: string;
  editable?: boolean;
}) {
  return (
    <View style={s.inputGroup}>
      <Text style={s.label}>{label}</Text>
      <TextInput
        accessibilityLabel={label}
        value={value}
        onChangeText={onChangeText}
        secureTextEntry={secret}
        multiline={multiline}
        placeholder={placeholder}
        placeholderTextColor="#7a8494"
        autoCapitalize="none"
        autoCorrect={false}
        editable={editable}
        style={[s.input, multiline && { minHeight: 110, textAlignVertical: 'top' }]}
      />
    </View>
  );
}
function OtpDisplay({ value }: { value: Totp }) {
  const [now, setNow] = useState(Date.now()),
    [error, setError] = useState('');
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const { code, remaining } = totpCode(value, now);
  return (
    <View style={s.detailField}>
      <Text style={s.label}>ONE-TIME PASSWORD · {remaining}s</Text>
      <Text selectable accessibilityLabel="One-time password code" style={s.detailValue}>
        {code}
      </Text>
      <Button
        secondary
        onPress={() =>
          void Clipboard.setStringAsync(totpCode(value).code).catch((e) => setError(message(e)))
        }
      >
        Copy one-time password
      </Button>
      {!!error && <Text style={s.error}>{error}</Text>}
    </View>
  );
}
function Sheet({
  title,
  children,
  onClose,
  canClose = true,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  canClose?: boolean;
}) {
  return (
    <Modal
      visible
      animationType="slide"
      presentationStyle="pageSheet"
      onRequestClose={() => {
        if (canClose) onClose();
      }}
    >
      <SafeAreaView style={s.safe}>
        <View style={s.sheetHeader}>
          <Text style={s.sheetTitle}>{title}</Text>
          <Pressable
            accessibilityRole="button"
            onPress={onClose}
            disabled={!canClose}
            accessibilityState={{ disabled: !canClose }}
          >
            <Text style={s.link}>Close</Text>
          </Pressable>
        </View>
        <KeyboardAvoidingView
          behavior={Platform.OS === 'ios' ? 'padding' : undefined}
          style={{ flex: 1 }}
        >
          <ScrollView keyboardShouldPersistTaps="handled" contentContainerStyle={s.sheetBody}>
            {children}
          </ScrollView>
        </KeyboardAvoidingView>
      </SafeAreaView>
    </Modal>
  );
}
export default function App() {
  return (
    <SafeAreaProvider>
      <StatusBar style="dark" />
      <VaultApp />
    </SafeAreaProvider>
  );
}
function VaultApp() {
  const [client, setClient] = useState<VaultClient | null>(null),
    [vaults, setVaults] = useState<ViewVault[]>([]),
    [mode, setMode] = useState<'login' | 'create' | 'recover'>('create'),
    [api, setApi] = useState(process.env.EXPO_PUBLIC_API_URL ?? 'http://localhost:3001'),
    [email, setEmail] = useState(''),
    [password, setPassword] = useState(''),
    [secret, setSecret] = useState(''),
    [recoveryKey, setRecoveryKey] = useState(''),
    [saved, setSaved] = useState(false),
    [biometric, setBiometric] = useState(false),
    [deviceAuthentication, setDeviceAuthentication] = useState({
      available: false,
      label: 'Device authentication',
    }),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [search, setSearch] = useState(''),
    [vaultFilter, setVaultFilter] = useState('all'),
    [collection, setCollection] = useState<ItemCollection>('active'),
    [tagFilter, setTagFilter] = useState(''),
    [selection, setSelection] = useState<{ vaultId: string; itemId: string } | null>(null),
    [agentSelection, setAgentSelection] = useState<{ vaultId: string; item: Item } | undefined>(),
    [editor, setEditor] = useState<{ vaultId: string; item: Item } | null>(null),
    [sheet, setSheet] = useState<
      | 'settings'
      | 'share'
      | 'agents'
      | 'vault'
      | 'import'
      | 'health'
      | 'credentials'
      | 'sessions'
      | 'mfa'
      | 'devices'
      | null
    >(null),
    [newVault, setNewVault] = useState('');
  const selectedItem = selection
    ? vaults.find((v) => v.id === selection.vaultId)?.items.find((i) => i.id === selection.itemId)
    : undefined;
  const selected =
    selection && selectedItem ? { vaultId: selection.vaultId, item: selectedItem } : null;
  function setSelected(value: { vaultId: string; item: Item } | null) {
    setSelection(value ? { vaultId: value.vaultId, itemId: value.item.id } : null);
  }
  const [registrationVaultId, setRegistrationVaultId] = useState<string>();
  const [autofillStatus, setAutofillStatus] = useState<AutofillStatus>();
  const [autofillError, setAutofillError] = useState('');
  async function refreshAutofillStatus() {
    try {
      setAutofillStatus(await Autofill.status());
      setAutofillError('');
    } catch (e) {
      setAutofillError(message(e));
    }
  }
  useEffect(() => {
    void refreshAutofillStatus();
    const listener = AppState.addEventListener('change', (state) => {
      if (state === 'active') void refreshAutofillStatus();
    });
    return () => listener.remove();
  }, []);
  const active = useRef<VaultClient | null>(null),
    pendingUnlock = useRef<VaultClient | null>(null),
    unlockAttempt = useRef(0),
    lastActive = useRef(Date.now());
  const [mfaPromptOpen, setMfaPromptOpen] = useState(false),
    [mfaCodeInput, setMfaCodeInput] = useState('');
  const mfaPendingRef = useRef<{
    resolve: (code: string) => void;
    reject: (error: Error) => void;
  } | null>(null);
  function promptMfaCode(): Promise<string> {
    return new Promise<string>((resolve, reject) => {
      mfaPendingRef.current = {
        resolve: (code) => {
          mfaPendingRef.current = null;
          setMfaPromptOpen(false);
          resolve(code);
        },
        reject: (error) => {
          mfaPendingRef.current = null;
          setMfaPromptOpen(false);
          reject(error);
        },
      };
      setMfaCodeInput('');
      setMfaPromptOpen(true);
    });
  }
  function submitMfaCode() {
    const pending = mfaPendingRef.current;
    if (pending && mfaCodeInput.trim()) pending.resolve(mfaCodeInput.trim());
  }
  function cancelMfaPrompt() {
    mfaPendingRef.current?.reject(new Error('Authenticator verification cancelled.'));
  }
  useEffect(() => {
    void Promise.all([
      LocalAuthentication.hasHardwareAsync(),
      LocalAuthentication.isEnrolledAsync(),
      LocalAuthentication.supportedAuthenticationTypesAsync(),
    ])
      .then(([hardware, enrolled, types]) =>
        setDeviceAuthentication({
          available: hardware && enrolled && SecureStore.canUseBiometricAuthentication(),
          label:
            Platform.OS === 'ios'
              ? types.includes(LocalAuthentication.AuthenticationType.FACIAL_RECOGNITION)
                ? 'Face ID'
                : 'Touch ID'
              : 'device biometrics',
        }),
      )
      .catch((e) => setError(message(e)));
    void ready
      .then(() => {
        setSecret(generateSecretKey());
        setRecoveryKey(generateRecoveryKey());
      })
      .catch((e) => setError(message(e)));
    void AsyncStorage.getItem('dovo-device-enabled')
      .then((value) => setBiometric(value === 'yes'))
      .catch((e) => setError(message(e)));
  }, []);
  function lock() {
    cancelMfaPrompt();
    unlockAttempt.current++;
    pendingUnlock.current?.lock();
    pendingUnlock.current = null;
    active.current?.lock();
    active.current = null;
    setClient(null);
    setVaults([]);
    setSelected(null);
    setAgentSelection(undefined);
    setEditor(null);
    setSheet(null);
    setRegistrationVaultId(undefined);
    setSearch('');
    setCollection('active');
    setTagFilter('');
    setPassword('');
    setSecret('');
    setRecoveryKey('');
    setMode('login');
    setError('');
  }
  useEffect(() => {
    let backgroundAt: number | null = null;
    let backgroundTimer: ReturnType<typeof setTimeout> | undefined;
    const listener = AppState.addEventListener('change', (state) => {
      if (state === 'background') {
        backgroundAt = Date.now();
        backgroundTimer = setTimeout(lock, 30_000);
      }
      if (state === 'active') {
        if (backgroundTimer) clearTimeout(backgroundTimer);
        if (backgroundAt && Date.now() - backgroundAt >= 30_000) lock();
        backgroundAt = null;
      }
    });
    const timer = setInterval(() => {
      if (active.current && Date.now() - lastActive.current >= 300_000) lock();
    }, 10_000);
    return () => {
      listener.remove();
      if (backgroundTimer) clearTimeout(backgroundTimer);
      clearInterval(timer);
    };
  }, []);
  function update(c = client) {
    if (c?.unlocked) setVaults(c.vaults);
  }
  async function act(fn: () => Promise<void>) {
    const c = active.current;
    setBusy(true);
    setError('');
    lastActive.current = Date.now();
    try {
      await fn();
      if (c && active.current === c) update(c);
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  function unlocked(c: VaultClient) {
    c.mfaPrompt = promptMfaCode;
    active.current = c;
    setClient(c);
    setVaults(c.vaults);
    setPassword('');
    setSecret('');
    setRecoveryKey('');
    setError('');
    lastActive.current = Date.now();
  }
  async function signin() {
    const attempt = ++unlockAttempt.current;
    const c = new VaultClient(
      api,
      cache,
      __DEV__,
      Platform.OS === 'ios' ? 'iOS app' : 'Android app',
    );
    pendingUnlock.current = c;
    c.mfaPrompt = promptMfaCode;
    try {
      if (mode === 'create') {
        if (!saved) throw new Error('Save your Emergency Kit first.');
        await c.register(email, password, secret, recoveryKey);
      } else if (mode === 'recover') {
        if (!saved) throw new Error('Save your new Emergency Kit first.');
        await c.recoverAccount(email, recoveryKey, password, secret);
      } else await c.login(email, password, secret);
      if (attempt !== unlockAttempt.current) throw new Error('Unlock was interrupted.');
      unlocked(c);
    } catch (error) {
      c.lock();
      throw error;
    } finally {
      if (pendingUnlock.current === c) pendingUnlock.current = null;
    }
  }
  async function deviceUnlock() {
    const attempt = ++unlockAttempt.current;
    const raw = await SecureStore.getItemAsync('dovo-pass-device', {
      requireAuthentication: true,
      authenticationPrompt: 'Unlock Dovo Pass',
    });
    if (!raw) {
      await AsyncStorage.removeItem('dovo-device-enabled');
      setBiometric(false);
      throw new Error('Device unlock is unavailable. Use your master password and Secret Key.');
    }
    const value = z
      .object({ api: z.string(), identity: z.string() })
      .strict()
      .parse(JSON.parse(raw));
    if (attempt !== unlockAttempt.current) throw new Error('Unlock was interrupted.');
    const c = new VaultClient(
      value.api,
      cache,
      __DEV__,
      Platform.OS === 'ios' ? 'iOS app' : 'Android app',
    );
    pendingUnlock.current = c;
    c.mfaPrompt = promptMfaCode;
    try {
      await c.resumeDevice(value.identity);
      if (attempt !== unlockAttempt.current) throw new Error('Unlock was interrupted.');
      unlocked(c);
    } catch (error) {
      c.lock();
      throw error;
    } finally {
      if (pendingUnlock.current === c) pendingUnlock.current = null;
    }
  }
  const mfaPromptFields = (
    <>
      <Text style={s.muted}>
        This account requires a second factor. Enter a current authenticator-app code or a one-time
        recovery code.
      </Text>
      <Input
        label="Authenticator or recovery code"
        value={mfaCodeInput}
        onChangeText={setMfaCodeInput}
        placeholder="123456 or XXXX-XXXX-XXXX"
      />
      <Button disabled={!mfaCodeInput.trim()} onPress={submitMfaCode}>
        Verify and sign in
      </Button>
      <Button secondary onPress={cancelMfaPrompt}>
        Cancel
      </Button>
    </>
  );
  if (!client)
    return (
      <SafeAreaView style={s.safe}>
        <KeyboardAvoidingView
          style={{ flex: 1 }}
          behavior={Platform.OS === 'ios' ? 'padding' : undefined}
        >
          <ScrollView contentContainerStyle={s.auth} keyboardShouldPersistTaps="handled">
            <Text style={s.brand}>
              ▣ dovo<Text style={s.brandLight}>pass</Text>
            </Text>
            <Text style={s.eyebrow}>YOUR PRIVATE SPACE</Text>
            <Text style={s.hero}>
              {mode === 'create'
                ? 'Create your account'
                : mode === 'recover'
                  ? 'Recover your account'
                  : 'Unlock Dovo Pass'}
            </Text>
            <Text style={s.muted}>
              {mode === 'recover'
                ? 'Use your Recovery Key to choose a new master password and Secret Key.'
                : 'Passwords, notes, and important documents. Encrypted on your device.'}
            </Text>
            <View style={s.chips}>
              {(['create', 'login', 'recover'] as const).map((m) => (
                <Pressable
                  key={m}
                  onPress={() => {
                    setMode(m);
                    setSecret(m !== 'login' ? generateSecretKey() : '');
                    setRecoveryKey(m === 'create' ? generateRecoveryKey() : '');
                    setSaved(false);
                    setError('');
                  }}
                  style={[s.chip, mode === m && s.chipActive]}
                >
                  <Text style={s.chipText}>
                    {m === 'create' ? 'Create account' : m === 'recover' ? 'Recover' : 'Sign in'}
                  </Text>
                </Pressable>
              ))}
            </View>
            <Input
              label="Email address"
              value={email}
              onChangeText={setEmail}
              placeholder="you@example.com"
            />
            <Input
              label={mode === 'recover' ? 'New master password' : 'Master password'}
              value={password}
              onChangeText={setPassword}
              secret
            />
            <Input
              label={mode === 'recover' ? 'New personal Secret Key' : 'Personal Secret Key'}
              value={secret}
              onChangeText={setSecret}
              secret={mode === 'login'}
              editable={mode === 'login'}
            />
            {mode === 'create' && (
              <Input
                label="Recovery Key"
                value={recoveryKey}
                onChangeText={setRecoveryKey}
                editable={false}
              />
            )}
            {mode === 'recover' && (
              <Input
                label="Recovery Key (DR1-…)"
                value={recoveryKey}
                onChangeText={setRecoveryKey}
                secret
              />
            )}
            {mode !== 'login' && (
              <View style={s.card}>
                <Text style={s.cardTitle}>Save your Emergency Kit</Text>
                <Text style={s.muted}>
                  {mode === 'recover'
                    ? 'Save the new Secret Key now. Your Recovery Key stays the same unless you rotate it later in account settings.'
                    : 'Your Secret Key and master password are needed on new devices. If you lose both, the Recovery Key can reset them. Dovo cannot recover them.'}
                </Text>
                <Button
                  secondary
                  onPress={() =>
                    void act(async () => {
                      await shareFile(
                        'Dovo Pass Emergency Kit.txt',
                        mode === 'recover'
                          ? `DOVO PASS EMERGENCY KIT (RECOVERED)\nServer: ${api}\nEmail: ${email}\nSecret Key: ${secret}\nRecovery Key: ${recoveryKey}\n\nKeep this file safe. Your new master password is also required.\n`
                          : `DOVO PASS EMERGENCY KIT\nServer: ${api}\nEmail: ${email}\nSecret Key: ${secret}\nRecovery Key: ${recoveryKey}\n\nKeep this file safe. Your master password is also required. If you lose your master password and Secret Key, the Recovery Key can reset them.\n`,
                      );
                    })
                  }
                >
                  Save Emergency Kit
                </Button>
                <Pressable
                  onPress={() => setSaved(!saved)}
                  accessibilityRole="checkbox"
                  accessibilityState={{ checked: saved }}
                >
                  <Text style={s.link}>
                    {saved ? '☑' : '☐'}{' '}
                    {mode === 'recover'
                      ? 'I saved my new Secret Key safely'
                      : 'I saved my Secret Key and Recovery Key safely'}
                  </Text>
                </Pressable>
              </View>
            )}
            <Input label="Server address" value={api} onChangeText={setApi} />
            {error && (
              <Text accessibilityRole="alert" style={s.error}>
                {error}
              </Text>
            )}
            <Button disabled={busy || !secret} onPress={() => void act(signin)}>
              {busy
                ? mode === 'recover'
                  ? 'Recovering…'
                  : 'Unlocking…'
                : mode === 'create'
                  ? 'Create my account'
                  : mode === 'recover'
                    ? 'Recover my account'
                    : 'Unlock vault'}
            </Button>
            {mfaPromptOpen && (
              <View style={s.card}>
                <Text style={s.cardTitle}>Authenticator code</Text>
                {mfaPromptFields}
              </View>
            )}
            {biometric && (
              <Button secondary disabled={busy} onPress={() => void act(deviceUnlock)}>
                Unlock with {deviceAuthentication.label}
              </Button>
            )}
            <Text style={s.footer}>Your master password and Secret Key stay on your device.</Text>
          </ScrollView>
        </KeyboardAvoidingView>
      </SafeAreaView>
    );
  const entries = vaults
    .filter((v) => vaultFilter === 'all' || v.id === vaultFilter)
    .flatMap((v) => v.items.map((item) => ({ vaultId: v.id, vaultName: v.name, item })))
    .filter(
      (e) =>
        inCollection(e.item, collection) &&
        matchesTag(e.item, tagFilter) &&
        matchesItemSearch(e.item, search),
    );
  const tags = [
    ...new Map(
      vaults.flatMap((v) =>
        v.items.flatMap((i) =>
          (i.tags ?? []).map((t) => [t.normalize('NFKC').toLowerCase(), t] as const),
        ),
      ),
    ).values(),
  ].sort((a, b) => a.localeCompare(b));
  const currentVault = vaults.find((v) => v.id === (selected?.vaultId ?? vaultFilter)) ?? vaults[0];
  function createItem(kind: Item['kind']) {
    const v =
      vaults.find((v) => v.id === vaultFilter && v.role !== 'viewer') ??
      vaults.find((v) => v.role !== 'viewer');
    if (!v) {
      setError('Create a vault first.');
      return;
    }
    setEditor({
      vaultId: v.id,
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
  return (
    <SafeAreaView
      style={s.safe}
      onTouchStart={() => {
        lastActive.current = Date.now();
      }}
    >
      <View style={s.header}>
        <Text style={s.brand}>
          ▣ dovo<Text style={s.brandLight}>pass</Text>
        </Text>
        <Pressable accessibilityLabel="Account settings" onPress={() => setSheet('settings')}>
          <Text style={s.link}>Account</Text>
        </Pressable>
        <Pressable accessibilityLabel="Lock vault" onPress={lock}>
          <Text style={s.link}>Lock</Text>
        </Pressable>
      </View>
      <ScrollView keyboardShouldPersistTaps="handled" contentContainerStyle={s.content}>
        <View style={s.headingRow}>
          <View>
            <Text style={s.eyebrow}>DOVO PASS</Text>
            <Text style={s.heading}>
              {collection === 'active'
                ? 'All items'
                : collection === 'archive'
                  ? 'Archive'
                  : 'Trash'}
            </Text>
          </View>
          <Pressable accessibilityLabel="Sync vaults" onPress={() => void act(() => client.sync())}>
            <Text style={s.link}>{busy ? 'Syncing…' : '↻ Sync'}</Text>
          </Pressable>
        </View>
        <Text style={s.status}>
          {client.online ? '● Up to date' : '● Offline copy'}
          {client.pendingCount ? ` · ${client.pendingCount} pending` : ''}
        </Text>
        {client.pendingCount > 0 && (
          <Text style={s.muted}>
            Encrypted changes are saved on this device. Server changes and agent revocations take
            effect after sync.
          </Text>
        )}
        {autofillStatus && (!autofillStatus.configured || !autofillStatus.passwordsEnabled) && (
          <Button secondary onPress={() => setSheet('settings')}>
            Set up system passwords &amp; passkeys
          </Button>
        )}
        <View style={s.inline}>
          {(['active', 'archive', 'trash'] as const).map((value) => (
            <Button
              key={value}
              secondary
              disabled={busy}
              onPress={() => {
                setCollection(value);
                setSelected(null);
              }}
            >
              {collection === value ? '✓ ' : ''}
              {value === 'active' ? 'Active' : value === 'archive' ? 'Archive' : 'Trash'}
            </Button>
          ))}
        </View>
        {collection !== 'active' && (
          <Text style={s.muted}>
            {collection === 'trash'
              ? 'Items stay here until you restore or permanently delete them.'
              : 'Archived items stay out of active items and new credential use.'}{' '}
            Refresh saved system credentials on your devices to remove old suggestions.
          </Text>
        )}
        <Input
          label="Search"
          value={search}
          onChangeText={setSearch}
          placeholder="Search your vault…"
        />
        <ScrollView horizontal showsHorizontalScrollIndicator={false} style={s.filterBar}>
          {[{ id: 'all', name: 'All vaults' }, ...vaults].map((v) => (
            <Pressable
              key={v.id}
              onPress={() => setVaultFilter(v.id)}
              style={[s.chip, vaultFilter === v.id && s.chipActive]}
            >
              <Text style={s.chipText}>{v.name}</Text>
            </Pressable>
          ))}
          <Pressable style={s.chip} onPress={() => setSheet('vault')}>
            <Text style={s.chipText}>+ Vault</Text>
          </Pressable>
        </ScrollView>
        {(!!tags.length || !!tagFilter) && (
          <ScrollView horizontal showsHorizontalScrollIndicator={false} style={s.filterBar}>
            <Pressable
              style={[s.chip, !tagFilter && s.chipActive]}
              onPress={() => setTagFilter('')}
            >
              <Text style={s.chipText}>All tags</Text>
            </Pressable>
            {(tagFilter && !tags.includes(tagFilter) ? [tagFilter, ...tags] : tags).map((tag) => (
              <Pressable
                key={tag}
                style={[s.chip, tagFilter === tag && s.chipActive]}
                onPress={() => setTagFilter(tag)}
              >
                <Text style={s.chipText}>{tag}</Text>
              </Pressable>
            ))}
          </ScrollView>
        )}
        <View style={s.quickAdd}>
          {(Object.keys(templates) as Item['kind'][]).map((kind) => (
            <Pressable key={kind} style={s.quickCard} onPress={() => createItem(kind)}>
              <Text style={s.quickSymbol}>
                {kind === 'login' ? '⌘' : kind === 'note' ? '▤' : kind === 'passport' ? '▣' : '▧'}
              </Text>
              <Text style={s.quickLabel}>+ {templates[kind].label}</Text>
            </Pressable>
          ))}
        </View>
        {error && (
          <Text accessibilityRole="alert" style={s.error}>
            {error}
          </Text>
        )}
        {entries.length === 0 ? (
          <View style={s.empty}>
            <Text style={s.emptyIcon}>▣</Text>
            <Text style={s.emptyTitle}>
              {search || tagFilter
                ? 'Nothing found'
                : collection === 'archive'
                  ? 'No archived items'
                  : collection === 'trash'
                    ? 'Trash is empty'
                    : 'Your vault is ready'}
            </Text>
            <Text style={s.muted}>Add a password, a private note, or an important document.</Text>
          </View>
        ) : (
          entries
            .sort((a, b) => a.item.title.localeCompare(b.item.title))
            .map((e) => (
              <Pressable
                key={e.item.id}
                style={s.itemRow}
                onPress={() => setSelected({ vaultId: e.vaultId, item: e.item })}
              >
                <View
                  style={[s.itemIcon, e.item.kind === 'passport' && { backgroundColor: '#e7eafa' }]}
                >
                  <Text style={s.quickSymbol}>
                    {e.item.kind === 'login' ? '⌘' : e.item.kind === 'note' ? '▤' : '▣'}
                  </Text>
                </View>
                <View style={{ flex: 1 }}>
                  <Text style={s.itemTitle}>{e.item.title}</Text>
                  <Text style={s.itemSubtitle}>
                    {templates[e.item.kind].label} · {e.vaultName}
                  </Text>
                </View>
                <Text style={s.chevron}>›</Text>
              </Pressable>
            ))
        )}
        <Text style={s.footer}>Protected with end-to-end encryption</Text>
      </ScrollView>
      {selected && (
        <ItemSheet
          key={selected.item.id}
          selected={selected}
          busy={busy}
          actionError={error}
          client={client}
          writable={vaults.find((v) => v.id === selected.vaultId)?.role !== 'viewer'}
          onClose={() => setSelected(null)}
          onEdit={() => {
            setEditor(selected);
            setSelected(null);
          }}
          onShare={() => {
            setSheet('share');
            setSelected(null);
            setVaultFilter(selected.vaultId);
          }}
          onAgent={() => {
            setAgentSelection(selected);
            setSelected(null);
            setSheet('agents');
          }}
          onTrash={() =>
            void act(async () => {
              await client.trashItem(selected.vaultId, selected.item.id);
              setSelected(null);
            })
          }
          onArchive={() =>
            void act(async () => {
              await client.archiveItem(
                selected.vaultId,
                selected.item.id,
                !selected.item.archivedAt,
              );
              setSelected(null);
            })
          }
          onRestore={() =>
            void act(async () => {
              await client.restoreItem(selected.vaultId, selected.item.id);
              setSelected(null);
            })
          }
          onPermanentDelete={() =>
            void act(async () => {
              await client.permanentlyDeleteItem(selected.vaultId, selected.item.id);
              setSelected(null);
            })
          }
          onHistoryRestored={() =>
            void act(async () => {
              update();
            })
          }
        />
      )}
      {editor && (
        <MobileEditor
          initial={editor}
          vaults={vaults}
          onClose={() => setEditor(null)}
          onSave={async (vaultId, item, files, expected) => {
            await client.saveItem(vaultId, item, files, expected);
            update();
            setEditor(null);
            setSelected({ vaultId, item });
          }}
        />
      )}
      {sheet === 'vault' && (
        <Sheet title="Create a vault" onClose={() => setSheet(null)}>
          <Input label="Vault name" value={newVault} onChangeText={setNewVault} />
          <Button
            disabled={busy || !newVault.trim()}
            onPress={() =>
              void act(async () => {
                const id = await client.createVault(newVault.trim());
                setVaultFilter(id);
                setNewVault('');
                setSheet(null);
              })
            }
          >
            Create encrypted vault
          </Button>
          {error && <Text style={s.error}>{error}</Text>}
        </Sheet>
      )}
      {sheet === 'share' && currentVault && (
        <MobileSharing
          client={client}
          vault={currentVault}
          onClose={() => setSheet(null)}
          onChange={() => update()}
        />
      )}
      {sheet === 'agents' && (
        <MobileAgents client={client} selected={agentSelection} onClose={() => setSheet(null)} />
      )}
      {sheet === 'import' && (
        <ImportVault
          client={client}
          vaults={vaults}
          onClose={() => setSheet(null)}
          onChange={() => {
            if (client.unlocked) setVaults(client.vaults);
          }}
        />
      )}
      {sheet === 'health' && (
        <VaultHealth
          vaults={vaults}
          onClose={() => setSheet(null)}
          onOpen={(vaultId, itemId) => {
            setVaultFilter(vaultId);
            setCollection('active');
            setTagFilter('');
            setSearch('');
            setSelection({ vaultId, itemId });
            setSheet(null);
          }}
        />
      )}
      {mfaPromptOpen && (
        <Sheet title="Authenticator code" onClose={cancelMfaPrompt}>
          {mfaPromptFields}
        </Sheet>
      )}
      {sheet === 'credentials' && (
        <CredentialSettings
          client={client}
          onClose={() => setSheet(null)}
          onChanged={() => update()}
        />
      )}
      {sheet === 'sessions' && <SessionSettings client={client} onClose={() => setSheet(null)} />}
      {sheet === 'mfa' && <MobileMfaSettings client={client} onClose={() => setSheet(null)} />}
      {sheet === 'devices' && (
        <MobileDeviceSettings client={client} onClose={() => setSheet(null)} />
      )}
      {sheet === 'settings' && (
        <Sheet title="Account & security" onClose={() => setSheet(null)}>
          <Text style={s.cardTitle}>{client.profile.email}</Text>
          <Text style={s.muted}>{client.apiUrl}</Text>
          <Text style={s.label}>YOUR SHARING FINGERPRINT</Text>
          <Text selectable style={s.fingerprint}>
            {client.accountFingerprint}
          </Text>
          <Text style={s.muted}>
            Verify this fingerprint through a trusted channel when sharing vaults.
          </Text>
          {deviceAuthentication.available && (
            <Button
              secondary
              onPress={() =>
                void act(async () => {
                  if (!SecureStore.canUseBiometricAuthentication())
                    throw new Error(
                      'Enroll secure device biometrics before enabling device unlock.',
                    );
                  await client.enrolCurrentDevice(
                    Platform.OS === 'ios' ? 'iOS app device' : 'Android app device',
                  );
                  await SecureStore.setItemAsync(
                    'dovo-pass-device',
                    JSON.stringify({ api: client.apiUrl, identity: client.exportDeviceIdentity() }),
                    {
                      requireAuthentication: true,
                      authenticationPrompt: 'Enable Dovo Pass device unlock',
                      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
                    },
                  );
                  if (!client.unlocked) {
                    await SecureStore.deleteItemAsync('dovo-pass-device');
                    return;
                  }
                  await AsyncStorage.setItem('dovo-device-enabled', 'yes');
                  setBiometric(true);
                  Alert.alert(
                    'Device unlock enabled',
                    'Use device authentication the next time your vault is locked.',
                  );
                })
              }
            >
              Enable {deviceAuthentication.label}
            </Button>
          )}
          {biometric && (
            <Button
              secondary
              onPress={() =>
                void act(async () => {
                  await SecureStore.deleteItemAsync('dovo-pass-device');
                  await AsyncStorage.removeItem('dovo-device-enabled');
                  setBiometric(false);
                })
              }
            >
              Disable device unlock
            </Button>
          )}
          <Button secondary onPress={() => setSheet('credentials')}>
            Change password or Secret Key
          </Button>
          <Button secondary onPress={() => setSheet('sessions')}>
            Manage server sessions
          </Button>
          <Button secondary onPress={() => setSheet('mfa')}>
            Two-factor authentication
          </Button>
          <Button secondary onPress={() => setSheet('devices')}>
            Manage devices
          </Button>
          <Text style={s.label}>SYSTEM PASSWORDS &amp; PASSKEYS</Text>
          <Text style={s.muted}>
            {autofillStatus
              ? `Protected credentials: ${autofillStatus.configured ? 'saved on this device' : 'not set up'}. Password AutoFill: ${autofillStatus.passwordsEnabled ? 'enabled' : 'disabled'}. Passkey provider: ${!autofillStatus.passkeysAvailable ? 'requires a newer OS' : autofillStatus.passkeysEnabled ? 'enabled' : 'disabled'}.`
              : autofillError || 'Checking system credentials…'}
          </Text>
          <Button
            secondary
            onPress={() =>
              void act(async () => {
                await Autofill.openSettings('passwords');
                await refreshAutofillStatus();
              })
            }
          >
            {Platform.OS === 'ios'
              ? 'Set up Password AutoFill & passkeys'
              : 'Set up Password AutoFill'}
          </Button>
          {Platform.OS === 'android' && autofillStatus?.passkeysAvailable && (
            <Button
              secondary
              onPress={() =>
                void act(async () => {
                  await Autofill.openSettings('credentials');
                  await refreshAutofillStatus();
                })
              }
            >
              Set up system password &amp; passkey chooser
            </Button>
          )}
          <Text style={s.label}>SAVE NEW SYSTEM CREDENTIALS IN</Text>
          <Text style={s.muted}>
            System credentials require device authentication. New passkeys and Android password
            saves are saved online to the selected vault. Refresh after changing credentials or
            sharing access.
          </Text>
          <View style={s.chips}>
            <Pressable onPress={() => setRegistrationVaultId('')} style={s.chip}>
              <Text style={s.chipText}>
                {registrationVaultId === '' ? '✓ ' : ''}Disable system saves
              </Text>
            </Pressable>
            {vaults
              .filter((v) => v.role !== 'viewer')
              .map((v) => (
                <Pressable key={v.id} onPress={() => setRegistrationVaultId(v.id)} style={s.chip}>
                  <Text style={s.chipText}>
                    {(registrationVaultId ??
                      vaults.find((entry) => entry.role !== 'viewer')?.id) === v.id
                      ? '✓ '
                      : ''}
                    {v.name}
                  </Text>
                </Pressable>
              ))}
          </View>
          <Button
            secondary
            onPress={() =>
              void act(async () => {
                const target = registrationVaultId ?? vaults.find((v) => v.role !== 'viewer')?.id;
                // Pull in records created by the system provider before exporting.
                // Pending drafts/conflicts must be resolved before replacing device credentials.
                const expected = await Autofill.beginRefresh();
                if (!client.unlocked)
                  throw new Error('Unlock the vault before refreshing system credentials.');
                await client.sync();
                await Autofill.save(
                  client.exportNativeCredentials(target || undefined, __DEV__),
                  expected,
                );
                await refreshAutofillStatus();
                Alert.alert(
                  'System credentials updated',
                  'Use the setup buttons to enable Dovo Pass in system settings. Sync the app to see credentials saved by the system provider. Refresh system credentials after edits or changes to vault access.',
                );
              })
            }
          >
            Update system passwords & passkeys
          </Button>
          {autofillStatus?.configured && (
            <Button
              secondary
              onPress={() =>
                void act(async () => {
                  await Autofill.clear();
                  await refreshAutofillStatus();
                })
              }
            >
              Remove credentials from system AutoFill
            </Button>
          )}
          <Button
            secondary
            onPress={() =>
              void act(async () => {
                await shareFile('dovo-pass-encrypted-backup.json', await client.exportEncrypted());
              })
            }
          >
            Export encrypted backup
          </Button>
          <Button secondary onPress={() => setSheet('import')}>
            Import or restore
          </Button>
          <Button secondary onPress={() => setSheet('health')}>
            Review vault health
          </Button>
          {client.pendingCount > 0 && (
            <>
              <Button
                secondary
                disabled={busy}
                onPress={() =>
                  void act(async () => {
                    await shareFile('dovo-pass-encrypted-drafts.json', client.exportLocalDrafts());
                  })
                }
              >
                Export encrypted local drafts
              </Button>
              <Button
                secondary
                disabled={busy}
                onPress={() =>
                  Alert.alert(
                    'Discard local drafts?',
                    'Save your encrypted local drafts first. This replaces pending changes on this device with the current server version.',
                    [
                      { text: 'Cancel', style: 'cancel' },
                      {
                        text: 'Discard & reload',
                        style: 'destructive',
                        onPress: () => void act(() => client.discardPendingChanges()),
                      },
                    ],
                  )
                }
              >
                Discard drafts & reload server version
              </Button>
            </>
          )}
          {vaults.map((v) => (
            <Button
              key={v.id}
              secondary
              onPress={() => {
                setVaultFilter(v.id);
                setSheet('share');
              }}
            >
              Share {v.name} · {v.members.length} member(s)
            </Button>
          ))}
          <Button secondary onPress={() => setSheet('agents')}>
            Manage agent access
          </Button>
          <Button
            secondary
            onPress={() =>
              void act(async () => {
                await SecureStore.deleteItemAsync('dovo-pass-device');
                await AsyncStorage.removeItem('dovo-device-enabled');
                setBiometric(false);
                await Autofill.clear();
                try {
                  await client.logout();
                } finally {
                  lock();
                }
              })
            }
          >
            Sign out & remove device access
          </Button>
          {error && <Text style={s.error}>{error}</Text>}
          <Text style={s.footer}>
            Your vault locks after 30 seconds in the background and 5 minutes of inactivity.
          </Text>
        </Sheet>
      )}
      {busy && (
        <View pointerEvents="none" style={s.loading}>
          <ActivityIndicator color="#0969e8" />
        </View>
      )}
    </SafeAreaView>
  );
}
function MobileDeviceSettings({ client, onClose }: { client: VaultClient; onClose: () => void }) {
  const [devices, setDevices] = useState<DeviceView[]>(),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [notice, setNotice] = useState('');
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
    <Sheet title="Manage devices" onClose={onClose} canClose={!busy}>
      <Text style={s.muted}>
        Devices registered for protected unlock. Revoking a device ends its sessions and blocks its
        unlock sign-ins the next time it is online; it cannot erase copies already on that device.
      </Text>
      {!!error && (
        <Text accessibilityRole="alert" style={s.error}>
          {error}
        </Text>
      )}
      {!!notice && <Text style={s.muted}>{notice}</Text>}
      {!devices && !error && <Text style={s.muted}>Loading…</Text>}
      {!!devices && devices.length === 0 && (
        <Text style={s.muted}>
          No registered devices. Enable device unlock on a device to register it.
        </Text>
      )}
      {devices?.map((device) => (
        <View key={device.id} style={s.card}>
          <Text style={s.cardTitle}>
            {device.label}
            {device.id === client.currentDeviceId ? ' · This device' : ''}
          </Text>
          <Text style={s.muted}>
            Registered {new Date(device.createdAt).toLocaleString()}
            {device.revokedAt ? ` · revoked ${new Date(device.revokedAt).toLocaleString()}` : ''}
          </Text>
          {!device.revokedAt && (
            <Button
              secondary
              disabled={busy}
              onPress={() =>
                Alert.alert(
                  'Revoke this device?',
                  `“${device.label}” will lose device-unlock sign-in online. Password sign-in still works.`,
                  [
                    { text: 'Cancel', style: 'cancel' },
                    {
                      text: 'Revoke',
                      style: 'destructive',
                      onPress: () => void revoke(device),
                    },
                  ],
                )
              }
            >
              Revoke device
            </Button>
          )}
        </View>
      ))}
    </Sheet>
  );
}
function MobileMfaSettings({ client, onClose }: { client: VaultClient; onClose: () => void }) {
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
    <Sheet title="Two-factor authentication" onClose={onClose} canClose={!busy}>
      <Text style={s.muted}>
        After your master password and Secret Key, sign-in also requires a code from your
        authenticator app (or a one-time recovery code). Codes are not phishing-resistant: only
        enter them on the real Dovo Pass sign-in screen.
      </Text>
      {!!error && (
        <Text accessibilityRole="alert" style={s.error}>
          {error}
        </Text>
      )}
      {!!notice && <Text style={s.muted}>{notice}</Text>}
      {!status && !error && <Text style={s.muted}>Loading…</Text>}
      {status && !status.configured && (
        <Text style={s.muted}>
          This server has not enabled two-factor authentication (the administrator must set
          MFA_ENCRYPTION_KEY).
        </Text>
      )}
      {status?.configured && !status.enabled && !setup && (
        <>
          <Text style={s.muted}>
            Add your authenticator app, then confirm with a current code. You will get eight
            one-time recovery codes.
          </Text>
          <Button
            disabled={busy}
            onPress={() =>
              void act(async () => {
                setSetup(await client.startTotpEnrolment());
              })
            }
          >
            Set up authenticator app
          </Button>
        </>
      )}
      {!!setup && (
        <>
          <Input
            label="Authenticator secret key"
            value={setup.secret}
            onChangeText={() => {}}
            editable={false}
          />
          <Input
            label="otpauth:// setup URI"
            value={setup.otpauthUri}
            onChangeText={() => {}}
            editable={false}
          />
          <Input label="Setup confirmation code" value={setupCode} onChangeText={setSetupCode} />
          <Button
            disabled={busy || !setupCode.trim()}
            onPress={() =>
              void act(async () => {
                showCodes(await client.confirmTotpEnrolment(setupCode.trim()));
                setSetup(undefined);
                setSetupCode('');
                setNotice('Two-factor authentication is on.');
              })
            }
          >
            Confirm authenticator setup
          </Button>
        </>
      )}
      {!!status?.enabled && (
        <>
          <Text style={s.muted}>
            Two-factor authentication is on. {status.recoveryCodesRemaining} recovery codes
            remaining.
          </Text>
          <Input
            label="Code to regenerate recovery codes"
            value={actionCode}
            onChangeText={setActionCode}
          />
          <Button
            secondary
            disabled={busy || !actionCode.trim()}
            onPress={() =>
              void act(async () => {
                showCodes(await client.regenerateRecoveryCodes(actionCode.trim()));
                setNotice('Recovery codes regenerated. Previous codes no longer work.');
              })
            }
          >
            Regenerate recovery codes
          </Button>
          <Input
            label="Code to disable two-factor authentication"
            value={disableCode}
            onChangeText={setDisableCode}
          />
          <Button
            secondary
            disabled={busy || !disableCode.trim()}
            onPress={() =>
              Alert.alert(
                'Disable two-factor authentication?',
                'Sign-in will only need your master password and Secret Key.',
                [
                  { text: 'Cancel', style: 'cancel' },
                  {
                    text: 'Disable',
                    style: 'destructive',
                    onPress: () =>
                      void act(async () => {
                        await client.disableTotp(disableCode.trim());
                        setDisableCode('');
                        setNotice('Two-factor authentication is off.');
                      }),
                  },
                ],
              )
            }
          >
            Disable two-factor authentication
          </Button>
        </>
      )}
      {!!codes && (
        <>
          <Text style={s.cardTitle}>Recovery codes — save them now</Text>
          <Text style={s.muted}>
            Each code works once. Store them somewhere safe and offline; they are shown only now.
          </Text>
          <Input
            label="Recovery codes"
            value={codes.join('\n')}
            onChangeText={() => {}}
            editable={false}
            multiline
          />
          <Pressable
            accessibilityRole="checkbox"
            accessibilityState={{ checked: codesSaved }}
            disabled={busy}
            onPress={() => setCodesSaved(!codesSaved)}
          >
            <Text style={s.muted}>
              {codesSaved ? '☑' : '☐'} I saved these recovery codes somewhere safe.
            </Text>
          </Pressable>
          <Button disabled={busy || !codesSaved} onPress={onClose}>
            Done
          </Button>
        </>
      )}
    </Sheet>
  );
}
function CredentialSettings({
  client,
  onClose,
  onChanged,
}: {
  client: VaultClient;
  onClose: () => void;
  onChanged: () => void;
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
  async function prepare() {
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
    <Sheet title="Change account credentials" onClose={onClose} canClose={!busy}>
      <Text style={s.muted}>
        Changes require your current master password and Secret Key. Vault contents and sharing
        identities are preserved. Other server sessions will end.
      </Text>
      <Text style={s.muted}>
        Protected device unlock, system credential copies and older backups can still work. This
        does not remove a lost device’s keys. Keep both Emergency Kits until the change is
        confirmed.
      </Text>
      {done ? (
        <>
          <Text style={s.cardTitle} accessibilityLiveRegion="polite">
            Account credentials updated.
          </Text>
          <Text style={s.muted}>
            Use your new credentials for password sign-in. Trusted device unlock stays enabled.
          </Text>
          <Button onPress={onClose}>Done</Button>
        </>
      ) : prepared ? (
        <>
          <Text style={s.cardTitle}>
            Ready to apply credential revision {prepared.change.profile.credentialRevision}.
          </Text>
          <Text style={s.muted}>
            {regenerate
              ? 'Your personal Secret Key will change.'
              : 'Your personal Secret Key stays the same.'}{' '}
            {prepared.recoveryKey
              ? 'Your Recovery Key will change; save the new one in the kit.'
              : 'Your Recovery Key stays the same.'}{' '}
            Your master password is never included in the kit.
          </Text>
          <Button
            secondary
            disabled={busy}
            onPress={() => {
              setError('');
              void shareFile(
                'Dovo Pass Updated Emergency Kit.txt',
                `DOVO PASS — EMERGENCY KIT\n\nServer: ${client.apiUrl}\nEmail: ${client.profile.email}\nCredential revision: ${prepared.change.profile.credentialRevision}\nSecret Key: ${prepared.secret}\n${prepared.recoveryKey ? `Recovery Key: ${prepared.recoveryKey}\n` : ''}\nYour new master password is also required. Keep both kits until Dovo Pass confirms the change. Older backups may still require older credentials.\n`,
              ).catch((error: unknown) => setError(message(error)));
            }}
          >
            Save updated Emergency Kit
          </Button>
          <Pressable
            accessibilityRole="checkbox"
            accessibilityState={{ checked: saved }}
            disabled={busy}
            onPress={() => setSaved(!saved)}
          >
            <Text style={s.muted}>
              {saved ? '☑' : '☐'}{' '}
              {prepared.recoveryKey
                ? 'I saved the updated Secret Key and Recovery Key and remember the new master password.'
                : 'I saved the updated Secret Key and remember the new master password.'}
            </Text>
          </Pressable>
          <Button onPress={() => void commit()} disabled={busy || !saved}>
            {busy ? 'Applying…' : attempted ? 'Retry credential change' : 'Apply credential change'}
          </Button>
        </>
      ) : (
        <>
          <Input
            label="Current master password"
            secret
            value={currentPassword}
            onChangeText={setCurrentPassword}
            editable={!busy}
          />
          <Input
            label="Current Secret Key"
            secret
            value={currentSecret}
            onChangeText={setCurrentSecret}
            editable={!busy}
          />
          <Input
            label="New master password"
            secret
            value={newPassword}
            onChangeText={setNewPassword}
            editable={!busy}
          />
          <Input
            label="Confirm new master password"
            secret
            value={confirmation}
            onChangeText={setConfirmation}
            editable={!busy}
          />
          <Pressable
            accessibilityRole="checkbox"
            accessibilityState={{ checked: regenerate }}
            disabled={busy}
            onPress={() => setRegenerate(!regenerate)}
          >
            <Text style={s.muted}>
              {regenerate ? '☑' : '☐'} Regenerate my personal Secret Key too
            </Text>
          </Pressable>
          <Pressable
            accessibilityRole="checkbox"
            accessibilityState={{ checked: rotateRecovery }}
            disabled={busy}
            onPress={() => setRotateRecovery(!rotateRecovery)}
          >
            <Text style={s.muted}>
              {rotateRecovery ? '☑' : '☐'} Also generate a new Recovery Key
            </Text>
          </Pressable>
          <Button
            onPress={() => void prepare()}
            disabled={busy || !currentPassword || !currentSecret || !newPassword || !confirmation}
          >
            {busy ? 'Preparing…' : 'Review credential change'}
          </Button>
        </>
      )}
      {!!error && (
        <Text style={s.error} accessibilityRole="alert">
          {error}
        </Text>
      )}
    </Sheet>
  );
}

function SessionSettings({ client, onClose }: { client: VaultClient; onClose: () => void }) {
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
    <Sheet title="Active server sessions" onClose={onClose} canClose={!busy}>
      <Text style={s.muted}>
        Session names are encrypted. Ending a session blocks its next server request. It cannot
        erase cached secrets or stop a trusted device key from signing in again after an explicit
        unlock.
      </Text>
      <Text style={s.muted}>
        These are server sessions, not a device inventory. System providers may create short-lived
        unlabeled sessions. Offline devices and protected unlock keys are not listed here.
      </Text>
      <Text style={s.cardTitle} accessibilityLiveRegion="polite">
        {busy
          ? 'Updating sessions…'
          : state
            ? `${state.total} active server sessions`
            : 'Sessions unavailable.'}
      </Text>
      {state && state.total > state.sessions.length && (
        <Text style={s.muted}>
          Showing the latest {state.sessions.length} sessions. End all other sessions applies to the
          full list.
        </Text>
      )}
      {current && (
        <>
          <Input label="Name this session" value={name} onChangeText={setName} editable={!busy} />
          <Button
            secondary
            disabled={busy || !name.trim()}
            onPress={() =>
              void act(
                () => client.renameSession(current.id, name),
                'Session name saved encrypted.',
              )
            }
          >
            Save session name
          </Button>
        </>
      )}
      {state?.sessions.map((session) => (
        <View style={s.card} key={session.id}>
          <Text style={s.cardTitle}>
            {session.name}
            {session.current ? ' · This session' : ''}
          </Text>
          <Text style={s.muted}>
            Started:{' '}
            {session.createdAt
              ? new Date(session.createdAt).toLocaleString()
              : 'Unknown (legacy session)'}
          </Text>
          <Text style={s.muted}>
            Last used:{' '}
            {session.lastUsedAt ? new Date(session.lastUsedAt).toLocaleString() : 'Unknown'}
          </Text>
          <Text style={s.muted}>Expires: {new Date(session.expiresAt).toLocaleString()}</Text>
          {!session.current && (
            <Button
              secondary
              disabled={busy}
              onPress={() =>
                Alert.alert(
                  'End server session?',
                  'Cached secrets and trusted device keys will remain.',
                  [
                    { text: 'Cancel', style: 'cancel' },
                    {
                      text: 'End session',
                      style: 'destructive',
                      onPress: () =>
                        void act(() => client.revokeSession(session.id), 'Server session ended.'),
                    },
                  ],
                )
              }
            >
              End session
            </Button>
          )}
        </View>
      ))}
      <Button
        secondary
        disabled={busy}
        onPress={() =>
          Alert.alert(
            'End all other server sessions?',
            'Cached secrets and trusted device keys will remain.',
            [
              { text: 'Cancel', style: 'cancel' },
              {
                text: 'End sessions',
                style: 'destructive',
                onPress: () =>
                  void act(async () => {
                    await client.revokeOtherSessions();
                  }, 'Other server sessions ended.'),
              },
            ],
          )
        }
      >
        End all other server sessions
      </Button>
      <Button
        secondary
        disabled={busy}
        onPress={() => void act(async () => {}, 'Session list refreshed.')}
      >
        Refresh sessions
      </Button>
      {!!notice && (
        <Text style={s.muted} accessibilityLiveRegion="polite">
          {notice}
        </Text>
      )}
      {!!error && (
        <Text style={s.error} accessibilityRole="alert">
          {error}
        </Text>
      )}
    </Sheet>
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
        if (!controller.signal.aborted) setState({ source: vaults, error: message(error) });
      });
    return () => controller.abort();
  }, [vaults]);
  const current = state?.source === vaults ? state : undefined;
  const report = current?.report;
  return (
    <Sheet title="Vault health" onClose={onClose}>
      <Text style={s.muted}>
        Checks run on this device using active items already unlocked here. Archive and Trash are
        excluded. Nothing from the analysis is uploaded.
      </Text>
      <Text style={s.muted}>
        Password strength is an estimate using common and English dictionaries. These checks do not
        include breach monitoring or verify a website’s security.
      </Text>
      {!current && <ActivityIndicator accessibilityLabel="Checking your vault" color="#0969e8" />}
      {current?.error && (
        <Text style={s.error} accessibilityRole="alert">
          {current.error}
        </Text>
      )}
      {report && (
        <>
          <Text style={s.muted} accessibilityLiveRegion="polite">
            {report.activeItems} active items · {report.passwordsChecked} passwords assessed
            {report.passwordsSkipped > 0 ? ` · ${report.passwordsSkipped} not assessed` : ''}
          </Text>
          <Text style={s.cardTitle} accessibilityLiveRegion="polite">
            {report.items.length
              ? `${report.items.length} items to review`
              : 'No findings from these checks.'}
          </Text>
          {report.items.slice(0, visible).map((result) => {
            const vault = vaults.find((v) => v.id === result.vaultId);
            const item = vault?.items.find((i) => i.id === result.itemId);
            if (!item) return null;
            return (
              <Pressable
                key={`${result.vaultId}/${result.itemId}`}
                accessibilityRole="button"
                style={s.card}
                onPress={() => onOpen(result.vaultId, result.itemId)}
              >
                <Text style={s.cardTitle}>{item.title}</Text>
                <Text style={s.muted}>{vault?.name}</Text>
                {result.findings.map((finding) => (
                  <Text key={finding.kind} style={s.note}>
                    {describeHealthFinding(finding)}
                  </Text>
                ))}
                <Text style={s.link}>Open item →</Text>
              </Pressable>
            );
          })}
          {report.items.length > visible && (
            <Button secondary onPress={() => setVisible((n) => n + 50)}>
              Show more ({report.items.length - visible} remaining)
            </Button>
          )}
        </>
      )}
    </Sheet>
  );
}

function ItemSheet({
  selected,
  client,
  writable,
  onClose,
  onEdit,
  onShare,
  onAgent,
  onTrash,
  onArchive,
  onRestore,
  onPermanentDelete,
  onHistoryRestored,
  busy,
  actionError,
}: {
  selected: { vaultId: string; item: Item };
  client: VaultClient;
  writable: boolean;
  onClose: () => void;
  onEdit: () => void;
  onShare: () => void;
  onAgent: () => void;
  onTrash: () => void;
  onArchive: () => void;
  onRestore: () => void;
  onPermanentDelete: () => void;
  onHistoryRestored: () => void;
  busy: boolean;
  actionError: string;
}) {
  const [revealed, setRevealed] = useState<string[]>([]),
    [error, setError] = useState(''),
    [history, setHistory] = useState<ItemHistoryEntry[]>(),
    [historyBusy, setHistoryBusy] = useState(false),
    [shareUrl, setShareUrl] = useState('');
  const item = selected.item;
  async function loadHistory() {
    setHistoryBusy(true);
    setError('');
    try {
      setHistory(await client.itemHistory(selected.vaultId, item.id));
    } catch (e) {
      setError(message(e));
    } finally {
      setHistoryBusy(false);
    }
  }
  async function createShareLink() {
    const webUrl = process.env.EXPO_PUBLIC_WEB_URL?.replace(/\/$/, '');
    if (!webUrl) {
      setError(
        'Secure links are created from the web app. Open Dovo Pass in a browser to create one.',
      );
      return;
    }
    setHistoryBusy(true);
    setError('');
    try {
      const link = await client.createShareLink(selected.vaultId, item.id);
      setShareUrl(`${webUrl}/#/share/${link.id}#${link.key}`);
    } catch (e) {
      setError(message(e));
    } finally {
      setHistoryBusy(false);
    }
  }
  async function restoreRevision(entry: ItemHistoryEntry) {
    setHistoryBusy(true);
    setError('');
    try {
      await client.restoreItemRevision(selected.vaultId, item.id, entry.revision);
      setHistory(undefined);
      onHistoryRestored();
    } catch (e) {
      setError(message(e));
    } finally {
      setHistoryBusy(false);
    }
  }
  return (
    <Sheet title={item.title} onClose={onClose}>
      <Text style={s.eyebrow}>{templates[item.kind].label.toUpperCase()}</Text>
      {!isActiveItem(item) && (
        <Text style={s.muted}>
          {item.trashedAt ? 'In trash' : 'Archived'}. Restore before filling or granting agent
          access. Refresh saved system credentials on your devices.
        </Text>
      )}
      {!!item.tags?.length && <Text style={s.muted}>Tags: {item.tags.join(', ')}</Text>}
      {item.totp && <OtpDisplay value={item.totp} />}
      {item.passkeys?.map((p) => (
        <View key={p.credentialId} style={s.detailField}>
          <Text style={s.label}>Passkey · {p.rpId}</Text>
          <Text style={s.detailValue}>{p.userDisplayName || p.userName}</Text>
        </View>
      ))}
      {item.fields
        .filter((f) => f.value)
        .map((f) => (
          <View key={f.id} style={s.detailField}>
            <Text style={s.label}>{f.label}</Text>
            <Text selectable style={s.detailValue}>
              {f.type === 'secret' && !revealed.includes(f.id) ? '••••••••••••' : f.value}
            </Text>
            <View style={s.inline}>
              {f.type === 'secret' && (
                <Pressable
                  onPress={() =>
                    setRevealed(
                      revealed.includes(f.id)
                        ? revealed.filter((id) => id !== f.id)
                        : [...revealed, f.id],
                    )
                  }
                >
                  <Text style={s.link}>{revealed.includes(f.id) ? 'Hide' : 'Reveal'}</Text>
                </Pressable>
              )}
              <Pressable
                onPress={() =>
                  void Clipboard.setStringAsync(f.value).catch((e) => setError(message(e)))
                }
              >
                <Text style={s.link}>Copy</Text>
              </Pressable>
            </View>
          </View>
        ))}
      {item.notes && (
        <View style={s.detailField}>
          <Text style={s.label}>{item.kind === 'note' ? 'Secure note' : 'Notes'}</Text>
          <Text selectable style={s.note}>
            {item.notes}
          </Text>
        </View>
      )}
      {item.attachments.map((a) => (
        <Button
          key={a.id}
          secondary
          onPress={() => {
            void client
              .attachment(selected.vaultId, item.id, a.id)
              .then(async (bytes) => {
                try {
                  await shareFile(a.name, bytes);
                } finally {
                  wipe(bytes);
                }
              })
              .catch((e) => setError(message(e)));
          }}
        >
          ↓ {a.name}
        </Button>
      ))}
      {writable && !item.trashedAt && (
        <Button disabled={busy} onPress={onEdit}>
          Edit item
        </Button>
      )}
      <Button secondary onPress={onShare}>
        Vault sharing
      </Button>
      {writable && (
        <Button secondary disabled={historyBusy} onPress={() => void createShareLink()}>
          Secure share link
        </Button>
      )}
      {!!shareUrl && (
        <View style={s.card}>
          <Text style={s.cardTitle}>Secure link</Text>
          <Text selectable style={s.muted}>
            {shareUrl}
          </Text>
          <Text style={s.muted}>Anyone with this link can view this snapshot. Keep it secret.</Text>
        </View>
      )}
      <Button secondary disabled={historyBusy} onPress={() => void loadHistory()}>
        Item history
      </Button>
      {history && history.length === 0 && <Text style={s.muted}>No earlier revisions.</Text>}
      {history?.map((entry) => (
        <View key={entry.revision} style={s.card}>
          <Text style={s.cardTitle}>
            Revision {entry.revision} · superseded {new Date(entry.supersededAt).toLocaleString()}
          </Text>
          {entry.item.fields
            .filter((f) => f.value)
            .map((f) => (
              <Text key={f.id} style={s.muted}>
                {f.label}: {f.value}
              </Text>
            ))}
          {!!entry.item.notes && <Text style={s.muted}>{entry.item.notes}</Text>}
          {writable && !item.trashedAt && (
            <Button
              secondary
              disabled={historyBusy}
              onPress={() =>
                Alert.alert(
                  'Restore this revision?',
                  'The current version stays in history. Attachments deleted since then will not come back.',
                  [
                    { text: 'Cancel', style: 'cancel' },
                    { text: 'Restore', onPress: () => void restoreRevision(entry) },
                  ],
                )
              }
            >
              Restore this revision
            </Button>
          )}
        </View>
      ))}
      {writable && isActiveItem(item) && (
        <Button secondary disabled={busy} onPress={onAgent}>
          Grant agent access
        </Button>
      )}
      {writable &&
        (item.trashedAt ? (
          <>
            <Button secondary disabled={busy} onPress={onRestore}>
              {item.archivedAt ? 'Restore to archive' : 'Restore item'}
            </Button>
            <Button
              secondary
              disabled={busy}
              onPress={() =>
                Alert.alert(
                  'Permanently delete?',
                  `Delete “${item.title}” and its files? This cannot be undone.`,
                  [
                    { text: 'Cancel', style: 'cancel' },
                    {
                      text: 'Permanently delete',
                      style: 'destructive',
                      onPress: onPermanentDelete,
                    },
                  ],
                )
              }
            >
              Permanently delete
            </Button>
          </>
        ) : (
          <>
            <Button secondary disabled={busy} onPress={onArchive}>
              {item.archivedAt ? 'Restore to active' : 'Archive item'}
            </Button>
            <Button secondary disabled={busy} onPress={onTrash}>
              Move to trash
            </Button>
          </>
        ))}
      {(error || actionError) && (
        <Text accessibilityRole="alert" style={s.error}>
          {error || actionError}
        </Text>
      )}
    </Sheet>
  );
}
function MobileEditor({
  initial,
  vaults,
  onClose,
  onSave,
}: {
  initial: { vaultId: string; item: Item };
  vaults: ViewVault[];
  onClose: () => void;
  onSave: (vaultId: string, item: Item, files: AttachmentInput[], expected?: Item) => Promise<void>;
}) {
  const [draft, setDraft] = useState<Item>(JSON.parse(JSON.stringify(initial.item))),
    [otpSetup, setOtpSetup] = useState(initial.item.totp ? totpSetupUri(initial.item.totp) : ''),
    [tagInput, setTagInput] = useState((initial.item.tags ?? []).join(', ')),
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
  async function attach() {
    if (busy || attaching) return;
    setAttaching(true);
    setError('');
    const added: AttachmentInput[] = [],
      metas: Item['attachments'] = [];
    let assets: DocumentPicker.DocumentPickerAsset[] = [];
    try {
      const result = await DocumentPicker.getDocumentAsync({
        multiple: true,
        copyToCacheDirectory: true,
      });
      if (result.canceled) return;
      assets = result.assets;
      if (draft.attachments.length + result.assets.length > 20)
        throw new Error('An item supports up to 20 attachments.');
      for (const asset of result.assets) {
        if (!mounted.current) throw new Error('The editor was closed.');
        const file = new File(asset.uri);
        if (file.size > 5 * 1024 * 1024) throw new Error('Each attachment must be at most 5 MiB.');
        const id = uuid(),
          bytes = await file.bytes();
        added.push({ id, bytes });
        metas.push({ id, name: asset.name, mime: asset.mimeType ?? '', size: bytes.length });
      }
      if (!mounted.current) throw new Error('The editor was closed.');
      fileRef.current = [...fileRef.current, ...added];
      setFiles(fileRef.current);
      setDraft((current) => ({ ...current, attachments: [...current.attachments, ...metas] }));
    } catch (error) {
      for (const file of added) wipe(file.bytes);
      throw error;
    } finally {
      try {
        for (const asset of assets) {
          const file = new File(asset.uri);
          // Only remove the picker's local copies, never an original external file.
          if (file.uri.startsWith(Paths.cache.uri) && file.exists) file.delete();
        }
      } finally {
        if (mounted.current) setAttaching(false);
      }
    }
  }
  return (
    <Sheet
      title={initial.item.title ? 'Edit item' : 'New ' + templates[draft.kind].label.toLowerCase()}
      onClose={onClose}
    >
      <Text style={s.muted}>Saving in {vaults.find((v) => v.id === initial.vaultId)?.name}</Text>
      <Input
        label="Title"
        value={draft.title}
        onChangeText={(title) => setDraft({ ...draft, title })}
      />
      {draft.fields.map((f, index) => (
        <View style={s.customField} key={f.id}>
          <Input
            label={`Field ${index + 1} label`}
            value={f.label}
            onChangeText={(label) =>
              setDraft({
                ...draft,
                fields: draft.fields.map((v, i) => (i === index ? { ...v, label } : v)),
              })
            }
          />
          <View style={s.inline}>
            <Pressable
              onPress={() => {
                const types = ['text', 'secret', 'date', 'url', 'email', 'multiline'] as const;
                const type = types[(types.indexOf(f.type) + 1) % types.length]!;
                setDraft({
                  ...draft,
                  fields: draft.fields.map((v, i) => (i === index ? { ...v, type } : v)),
                });
              }}
            >
              <Text style={s.link}>Type: {f.type} ↻</Text>
            </Pressable>
            <Pressable
              onPress={() =>
                setDraft({ ...draft, fields: draft.fields.filter((v) => v.id !== f.id) })
              }
            >
              <Text style={s.link}>Remove</Text>
            </Pressable>
          </View>
          <Input
            label={f.label}
            value={f.value}
            secret={f.type === 'secret'}
            multiline={f.type === 'multiline'}
            onChangeText={(value) =>
              setDraft({
                ...draft,
                fields: draft.fields.map((v, i) => (i === index ? { ...v, value } : v)),
              })
            }
          />
          {f.type === 'secret' && (
            <Button
              secondary
              onPress={() =>
                setDraft({
                  ...draft,
                  fields: draft.fields.map((v, i) =>
                    i === index ? { ...v, value: generatePassword() } : v,
                  ),
                })
              }
            >
              Generate password
            </Button>
          )}
        </View>
      ))}
      <Button
        secondary
        onPress={() =>
          setDraft({
            ...draft,
            fields: [
              ...draft.fields,
              { id: uuid(), label: 'Custom field', type: 'text', value: '' },
            ],
          })
        }
      >
        + Custom field
      </Button>
      <Input
        label={draft.kind === 'note' ? 'Secure note' : 'Notes'}
        multiline
        value={draft.notes}
        onChangeText={(notes) => setDraft({ ...draft, notes })}
      />
      <Input
        label="Tags (comma separated)"
        value={tagInput}
        onChangeText={setTagInput}
        placeholder="Personal, Travel, Work"
      />
      <Input
        label="One-time password setup key or otpauth URI"
        secret
        value={otpSetup}
        onChangeText={setOtpSetup}
      />
      <Text style={s.muted}>
        Leave empty to remove it. The setup secret is encrypted with this item.
      </Text>
      {draft.passkeys?.map((p) => (
        <View key={p.credentialId} style={s.member}>
          <Text style={s.itemTitle}>
            Passkey · {p.rpId} · {p.userName}
          </Text>
          <Button
            secondary
            onPress={() =>
              setDraft({
                ...draft,
                passkeys: draft.passkeys?.filter((key) => key.credentialId !== p.credentialId),
              })
            }
          >
            Remove passkey from vault
          </Button>
        </View>
      ))}
      <Button
        secondary
        disabled={busy || attaching}
        onPress={() => void attach().catch((e) => mounted.current && setError(message(e)))}
      >
        + Encrypted attachment · up to 5 MiB
      </Button>
      {draft.attachments.map((a) => (
        <View key={a.id} style={s.member}>
          <Text style={s.itemTitle}>{a.name}</Text>
          <Pressable
            onPress={() => {
              const file = files.find((f) => f.id === a.id);
              if (file) wipe(file.bytes);
              setFiles(files.filter((f) => f.id !== a.id));
              setDraft({ ...draft, attachments: draft.attachments.filter((f) => f.id !== a.id) });
            }}
          >
            <Text style={s.link}>Remove</Text>
          </Pressable>
        </View>
      ))}
      <Button secondary onPress={() => setDraft({ ...draft, favorite: !draft.favorite })}>
        {draft.favorite ? '★ Favorite' : '☆ Add to favorites'}
      </Button>
      {error && <Text style={s.error}>{error}</Text>}
      <Button
        disabled={busy || attaching || !draft.title.trim()}
        onPress={() => {
          let totp: Totp | undefined, tags: string[];
          try {
            totp = parseTotpSetup(otpSetup);
            tags = parseTags(tagInput);
          } catch (error) {
            setError(message(error));
            return;
          }
          setBusy(true);
          void onSave(
            initial.vaultId,
            {
              ...draft,
              tags,
              totp,
              title: draft.title.trim(),
              updatedAt: new Date().toISOString(),
            },
            files,
            vaults.some((v) => v.items.some((i) => i.id === initial.item.id))
              ? initial.item
              : undefined,
          )
            .catch((e) => setError(message(e)))
            .finally(() => setBusy(false));
        }}
      >
        {busy ? 'Encrypting…' : 'Save securely'}
      </Button>
    </Sheet>
  );
}
function MobileSharing({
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
    [viewer, setViewer] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState('');
  async function act(fn: () => Promise<void>) {
    setBusy(true);
    try {
      await fn();
      onChange();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Sheet title={`Share ${vault.name}`} onClose={onClose}>
      {vault.members.map((m) => (
        <View key={m.user.id} style={s.member}>
          <View style={{ flex: 1 }}>
            <Text style={s.itemTitle}>{m.user.email}</Text>
            <Text style={s.itemSubtitle}>{m.role}</Text>
          </View>
          {vault.role === 'owner' && m.role !== 'owner' && (
            <Pressable
              disabled={busy}
              onPress={() =>
                Alert.alert(
                  'Remove member?',
                  'This rotates the vault key, re-encrypts all content and revokes its agent grants. Already copied passwords remain accessible.',
                  [
                    { text: 'Cancel', style: 'cancel' },
                    {
                      text: 'Remove',
                      style: 'destructive',
                      onPress: () => void act(() => client.removeMember(vault.id, m.user.id)),
                    },
                  ],
                )
              }
            >
              <Text style={s.link}>Remove</Text>
            </Pressable>
          )}
        </View>
      ))}
      {vault.role === 'owner' && (
        <>
          <Text style={s.muted}>Your teammate needs an account on this server.</Text>
          <Input
            label="Teammate email"
            value={email}
            onChangeText={(v) => {
              setEmail(v);
              setRecipient(null);
            }}
          />
          <Button
            secondary
            disabled={busy}
            onPress={() =>
              void act(async () => {
                setRecipient(await client.lookup(email));
              })
            }
          >
            Find teammate
          </Button>
          {recipient && (
            <>
              <Text style={s.label}>COMPARE THROUGH A TRUSTED CHANNEL</Text>
              <Text selectable style={s.fingerprint}>
                {fingerprint(recipient)}
              </Text>
              <Input
                label="Fingerprint your teammate sent"
                value={verified}
                onChangeText={setVerified}
              />
              <Button secondary onPress={() => setViewer(!viewer)}>
                Access: {viewer ? 'Can view' : 'Can view and edit'}
              </Button>
              <Button
                disabled={busy || !verified}
                onPress={() =>
                  void act(async () => {
                    await client.share(vault.id, recipient, verified, viewer ? 'viewer' : 'editor');
                    setRecipient(null);
                    setEmail('');
                    setVerified('');
                  })
                }
              >
                Share encrypted vault
              </Button>
            </>
          )}
        </>
      )}
      {error && <Text style={s.error}>{error}</Text>}
    </Sheet>
  );
}
function MobileAgents({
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
    [created, setCreated] = useState<AgentConfiguration | null>(null),
    [environment, setEnvironment] = useState(false),
    [origin, setOrigin] = useState(''),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  async function load() {
    const [a, g] = await Promise.all([client.agents(), client.grants()]);
    setAgents(a);
    setGrants(g);
  }
  useEffect(() => {
    void load().catch((e) => setError(message(e)));
  }, []);
  async function act(fn: () => Promise<void>) {
    setBusy(true);
    try {
      await fn();
      await load();
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Sheet title="Agent access" onClose={onClose}>
      <Text style={s.muted}>
        Grant a specific item for 15 minutes. Agents never receive your personal Secret Key.
      </Text>
      <Input label="New agent name" value={name} onChangeText={setName} />
      <Button
        secondary
        disabled={busy || !name}
        onPress={() =>
          void act(async () => {
            const config = await client.createAgent(name);
            setCreated(config);
            setAgentId(config.id);
            setName('');
          })
        }
      >
        Create agent identity
      </Button>
      {created && (
        <View style={s.card}>
          <Text style={s.muted}>
            Save this configuration now. It contains private agent credentials. Set file permissions
            to 0600.
          </Text>
          <Button
            onPress={() =>
              void act(async () => {
                await shareFile(`dovo-agent-${created.id}.json`, JSON.stringify(created, null, 2));
                setCreated(null);
              })
            }
          >
            Save private agent configuration
          </Button>
        </View>
      )}
      {selected ? (
        <>
          <Text style={s.cardTitle}>Grant “{selected.item.title}”</Text>
          {agents.map((a) => (
            <Button key={a.id} secondary onPress={() => setAgentId(a.id)}>
              {agentId === a.id ? '●' : '○'} {a.name}
            </Button>
          ))}
          <Button secondary onPress={() => setEnvironment(!environment)}>
            Operation: {environment ? 'Child process environment' : 'HTTP bearer request'}
          </Button>
          {!environment && (
            <Input
              label="Allowed HTTPS origin"
              value={origin}
              onChangeText={setOrigin}
              placeholder="https://api.example.com"
            />
          )}
          <Text style={s.muted}>
            Raw credentials can be retained by a recipient. Revocation stops future delivery.
          </Text>
          <Button
            disabled={busy || !agentId}
            onPress={() =>
              void act(async () => {
                const agent = agents.find((a) => a.id === agentId)!;
                await client.grant(
                  selected.vaultId,
                  selected.item.id,
                  agent,
                  15,
                  [environment ? 'environment' : 'http'],
                  environment ? [] : [origin],
                );
              })
            }
          >
            Grant access for 15 minutes
          </Button>
        </>
      ) : (
        <Text style={s.muted}>Open an item to grant access to it.</Text>
      )}
      {grants.map((g) => (
        <View style={s.member} key={g.id}>
          <View style={{ flex: 1 }}>
            <Text style={s.itemTitle}>{agents.find((a) => a.id === g.agentId)?.name}</Text>
            <Text style={s.itemSubtitle}>Expires {new Date(g.expiresAt).toLocaleTimeString()}</Text>
          </View>
          <Pressable onPress={() => void act(() => client.revokeGrant(g.id))}>
            <Text style={s.link}>Revoke</Text>
          </Pressable>
        </View>
      ))}
      {error && <Text style={s.error}>{error}</Text>}
    </Sheet>
  );
}
const s = StyleSheet.create({
  safe: { flex: 1, backgroundColor: '#ffffff' },
  auth: { padding: 26, paddingBottom: 45, maxWidth: 520, width: '100%', alignSelf: 'center' },
  brand: { fontSize: 27, fontWeight: '700', letterSpacing: -1, color: '#0969e8' },
  brandLight: { fontWeight: '400', color: '#667085' },
  eyebrow: { fontSize: 9, letterSpacing: 1.6, color: '#667085', marginTop: 28, marginBottom: 9 },
  hero: {
    fontSize: 34,
    lineHeight: 41,
    fontWeight: '600',
    color: '#202631',
    marginBottom: 16,
  },
  muted: { fontSize: 13, lineHeight: 21, color: '#667085', marginVertical: 9 },
  chips: { flexDirection: 'row', flexWrap: 'wrap', gap: 9, marginTop: 20 },
  chip: {
    paddingHorizontal: 14,
    paddingVertical: 10,
    borderRadius: 8,
    borderWidth: 1,
    borderColor: '#dfe3eb',
    marginRight: 7,
    backgroundColor: '#f6f8fc',
  },
  chipActive: { backgroundColor: '#e0ebfc', borderColor: '#c9dbf7' },
  chipText: { fontSize: 12, color: '#526580' },
  inputGroup: { marginVertical: 9 },
  label: { fontSize: 12, color: '#667085', marginBottom: 8, marginTop: 8 },
  input: {
    borderWidth: 1,
    borderColor: '#cdd3de',
    borderRadius: 9,
    padding: 13,
    backgroundColor: '#fff',
    color: '#202631',
    fontSize: 15,
  },
  button: {
    backgroundColor: '#0969e8',
    padding: 15,
    borderRadius: 9,
    alignItems: 'center',
    marginVertical: 7,
  },
  secondary: { backgroundColor: '#f6f8fc', borderWidth: 1, borderColor: '#d6dae2' },
  buttonText: { color: '#fff', fontSize: 14, fontWeight: '600' },
  link: { fontSize: 13, color: '#0969e8', paddingVertical: 8 },
  card: {
    padding: 16,
    backgroundColor: '#f1f6ff',
    borderRadius: 11,
    borderWidth: 1,
    borderColor: '#d4e1f5',
    marginVertical: 15,
  },
  cardTitle: { fontSize: 15, color: '#344054', fontWeight: '600', marginVertical: 10 },
  footer: { fontSize: 10, lineHeight: 18, color: '#667085', textAlign: 'center', marginTop: 27 },
  error: {
    fontSize: 12,
    lineHeight: 20,
    color: '#b42318',
    backgroundColor: '#fff4f2',
    padding: 13,
    borderRadius: 8,
    marginVertical: 10,
  },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 15,
    paddingHorizontal: 22,
    paddingVertical: 15,
    borderBottomWidth: 1,
    borderColor: '#e1e5ec',
  },
  content: { padding: 20, paddingBottom: 40, maxWidth: 700, width: '100%', alignSelf: 'center' },
  headingRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' },
  heading: { fontSize: 29, fontWeight: '700', color: '#202631', letterSpacing: -0.6, marginTop: 1 },
  status: { fontSize: 10, color: '#667085', marginTop: 12, marginBottom: 12 },
  filterBar: { marginTop: 10, marginBottom: 18 },
  quickAdd: { flexDirection: 'row', flexWrap: 'wrap', gap: 8, marginBottom: 17 },
  quickCard: {
    flexDirection: 'row',
    alignItems: 'center',
    backgroundColor: '#f6f8fc',
    borderWidth: 1,
    borderColor: '#e1e5ec',
    borderRadius: 9,
    paddingVertical: 10,
    paddingHorizontal: 12,
    gap: 8,
  },
  quickSymbol: { fontSize: 20, color: '#4b82cc' },
  quickLabel: { fontSize: 12, color: '#526580' },
  empty: { alignItems: 'center', paddingVertical: 48, gap: 10 },
  emptyIcon: { fontSize: 56, color: '#7e9fce' },
  emptyTitle: {
    fontSize: 18,
    lineHeight: 26,
    textAlign: 'center',
    fontWeight: '600',
    color: '#475467',
  },
  itemRow: {
    flexDirection: 'row',
    gap: 13,
    alignItems: 'center',
    paddingVertical: 15,
    borderBottomWidth: 1,
    borderColor: '#e8ebf0',
  },
  itemIcon: {
    width: 42,
    height: 44,
    borderRadius: 10,
    backgroundColor: '#e8efff',
    alignItems: 'center',
    justifyContent: 'center',
  },
  itemTitle: { fontSize: 16, fontWeight: '500', color: '#202631', flexShrink: 1 },
  itemSubtitle: { fontSize: 12, color: '#667085', marginTop: 6 },
  chevron: { fontSize: 25, color: '#98a2b3' },
  sheetHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    padding: 21,
    borderBottomWidth: 1,
    borderColor: '#e1e5ec',
  },
  sheetTitle: { fontSize: 19, fontWeight: '600', color: '#202631', flex: 1 },
  sheetBody: { padding: 23, paddingBottom: 50, maxWidth: 650, width: '100%', alignSelf: 'center' },
  detailField: {
    padding: 16,
    borderWidth: 1,
    borderColor: '#e1e5ec',
    borderRadius: 10,
    marginVertical: 5,
    backgroundColor: '#fff',
  },
  detailValue: { fontSize: 15, lineHeight: 25, color: '#344054' },
  inline: { flexDirection: 'row', flexWrap: 'wrap', gap: 12 },
  note: { fontSize: 14, lineHeight: 25, color: '#475467' },
  customField: { borderBottomWidth: 1, borderColor: '#e1e5ec', paddingVertical: 12 },
  member: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 13,
    paddingVertical: 14,
    borderBottomWidth: 1,
    borderColor: '#e1e5ec',
  },
  fingerprint: {
    fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace',
    fontSize: 13,
    lineHeight: 25,
    color: '#1759b2',
    backgroundColor: '#f1f6ff',
    padding: 15,
    borderRadius: 8,
    marginVertical: 12,
  },
  loading: {
    position: 'absolute',
    bottom: 30,
    right: 20,
    padding: 14,
    backgroundColor: '#eaf1fc',
    borderRadius: 30,
  },
});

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
    planRef = useRef<ImportPlan | undefined>(undefined);
  useEffect(
    () => () => {
      lifecycle.current++;
      if (planRef.current) disposeImport(planRef.current);
    },
    [],
  );
  const target = writable.find((v) => v.id === destination);
  async function preview() {
    const generation = lifecycle.current;
    setBusy(true);
    setError('');
    let cached: File | undefined;
    try {
      const picked = await DocumentPicker.getDocumentAsync({
        copyToCacheDirectory: true,
        multiple: false,
        type: '*/*',
      });
      if (picked.canceled) return;
      cached = new File(picked.assets[0]!.uri);
      if (cached.size > MAX_IMPORT_BYTES) throw new Error('Import files must be at most 64 MiB.');
      const bytes = await cached.bytes();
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
      if (generation === lifecycle.current) setError(message(e));
    } finally {
      try {
        if (cached?.exists) cached.delete();
      } catch (e) {
        if (generation === lifecycle.current)
          setError(`Could not remove the temporary import copy: ${message(e)}`);
      }
      if (generation === lifecycle.current) {
        setPassword('');
        setSecretKey('');
        setBusy(false);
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
          `${message(e)} Some items may already be saved. Retry this review to skip unchanged items already imported.`,
        );
    } finally {
      if (generation === lifecycle.current) {
        setBusy(false);
        onChange();
      }
    }
  }
  return (
    <Sheet
      title="Import or restore"
      onClose={() => {
        if (!busy) onClose();
      }}
    >
      <Text style={s.muted}>
        Files are read and decrypted on this device. Imported items are encrypted before sync.
        Imports create copies in one vault.
      </Text>
      {!plan && !result && (
        <>
          <Text style={s.label}>Source format</Text>
          {importFormats.map((f) => (
            <Button key={f} secondary disabled={busy} onPress={() => setFormat(f)}>
              {format === f ? '✓ ' : ''}
              {importFormatLabels[f]}
            </Button>
          ))}
          {format === 'dovo-backup' ? (
            <>
              <Text style={s.muted}>
                Use the original backup account’s credentials, even when restoring to a different
                account. Local-draft exports are unsupported.
              </Text>
              <Input
                label="Original master password"
                value={password}
                onChangeText={setPassword}
                secret
                editable={!busy}
              />
              <Input
                label="Original Secret Key"
                value={secretKey}
                onChangeText={setSecretKey}
                secret
                editable={!busy}
              />
            </>
          ) : format === '1password-1pux' || format === 'proton-zip' ? (
            <Text style={s.muted}>
              ZIP exports contain plaintext secrets, including document files. Keep the source only
              as long as needed to verify migration.
            </Text>
          ) : (
            <Text style={s.muted}>
              CSV exports contain plaintext secrets. Keep the source only as long as needed to
              verify migration.
            </Text>
          )}
          <Button
            disabled={busy || (format === 'dovo-backup' && (!password || !secretKey))}
            onPress={() => void preview()}
          >
            {busy ? 'Reading locally…' : 'Choose file & review'}
          </Button>
        </>
      )}
      {plan && (
        <>
          <Text style={s.muted}>
            {plan.entries.length} items ready.{' '}
            {attempted
              ? 'Retry skips unchanged items already saved.'
              : 'Nothing is sent until you choose Import.'}
          </Text>
          {plan.warnings.map((w) => (
            <Text key={w} style={s.muted}>
              {w}
            </Text>
          ))}
          <Text style={s.label}>Destination vault</Text>
          {writable.map((v) => (
            <Button
              key={v.id}
              secondary
              disabled={busy || attempted}
              onPress={() => setDestination(v.id)}
            >
              {destination === v.id ? '✓ ' : ''}
              {v.name} ({v.members.length} members)
            </Button>
          ))}
          <Text style={s.muted}>
            {target
              ? `${target.members.length} vault members can read these imported items.`
              : 'Create a writable vault before importing.'}
          </Text>
          {!!progress && (
            <Text style={s.muted}>
              Saved {progress} of {plan.entries.length} items.
            </Text>
          )}
          <Button disabled={busy || !target} onPress={() => void commit()}>
            {busy ? 'Importing…' : attempted ? 'Retry import' : 'Import items'}
          </Button>
        </>
      )}
      {!!result && (
        <Text accessibilityRole="alert" style={s.muted}>
          {result}
        </Text>
      )}
      {!!error && (
        <Text accessibilityRole="alert" style={s.error}>
          {error}
        </Text>
      )}
      <Button secondary disabled={busy} onPress={onClose}>
        {result ? 'Done' : 'Cancel'}
      </Button>
    </Sheet>
  );
}
