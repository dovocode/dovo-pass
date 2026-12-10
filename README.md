# Dovo Pass

A central encrypted vault for personal use and small teams, with web, desktop, Chrome and native mobile clients, plus scoped credential access for agents.

**Development preview. The protocol and native integrations have not had an independent security review. Use test credentials while evaluating it.** See [SECURITY.md](SECURITY.md).

## Run locally

Use Node.js 24+, pnpm 12.11.2 and Docker with Compose.

```sh
pnpm install --frozen-lockfile
pnpm db:up
pnpm dev
```

Open <http://localhost:5173>. The API runs at <http://localhost:3001>; PostgreSQL is bound to localhost:54329. The database schema is initialized by the API. All defaults are for development. To override settings, export variables from [.env.example](.env.example) in your shell; the API does not automatically load `.env` files.

Create an account, save its Emergency Kit and remember the master password. Use the same server, email, password and personal `DP1-…` Secret Key on every client. The server receives encrypted identity keys, never the password or Secret Key. The Emergency Kit also contains a `DR1-…` Recovery Key: with it (and the server address and email) you can reset your master password and Secret Key if you lose both, without changing your account identity or vault contents. Treat the Recovery Key like a master password; losing it plus both sign-in factors still loses the account.

## Included flows

The shared web, desktop and Chrome vault uses a compact sidebar, item list and detail pane, with a blue/neutral theme, collapsible categories and local tag navigation. Press **Ctrl/⌘ K** to focus client-only search. Narrow screens switch between the list and details and use a keyboard-accessible navigation drawer; sync remains available. Mobile uses matching controls, item rows and field cards.

- Logins with generated passwords, secure notes, passports and custom documents with typed custom fields.
- Encrypted tags with local filtering, favorites, Archive and Trash on every vault client. Restoring from Trash preserves any prior archive state. Permanent deletion requires an explicit confirmation and online sync; there is no automatic purge.
- Encrypted item history: the server keeps up to the 50 most recent superseded revisions of each item. Open **Item history** on an item to inspect an earlier version (including old passwords) or restore it as a new current revision. Attachments deleted since that revision are not restored. History is cleared when vault keys rotate and is permanently deleted with the item.
- TOTP setup keys or `otpauth://totp` URIs, live codes and copying on every client (SHA1/256/512, 6/8 digits).
- Website passkeys through Chrome and native mobile provider implementations, encrypted and synchronized with vault records. Each operation requires fresh authentication and explicit approval. Android 14+ supports system creation/sign-in; iOS supports sign-in from 17 and creation from 18. The native providers still need device verification; the iOS simulator build (including the Swift passkey provider) passes in CI, but signed device builds and on-device credential flows remain unverified; see the verification record.
- Encrypted attachments, up to **5 MiB each and 20 per item**. File names and media types are encrypted with the record.
- Personal and shared vaults with owner, editor and viewer roles. Both people need accounts; verify the recipient's fingerprint through a trusted channel. Removing a member rotates the vault key and re-encrypts records and attachments atomically.
- Offline unlock from the encrypted device cache, queued item saves, explicit sync and revision conflicts. Offline attachments are available after downloading them on that device. Conflicting drafts can be exported separately before reloading the server version.
- Optional TOTP two-factor sign-in (authenticator app) with eight one-time recovery codes, managed under **Account & security → Two-factor authentication**. The server stores the authenticator secret encrypted under its `MFA_ENCRYPTION_KEY`; recovery codes are stored as hashes only. Fresh interactive sign-ins prompt for a code; background/native sessions fail closed rather than bypass it. TOTP is not phishing-resistant.
- Registered devices for protected unlock: enabling device unlock enrolls a per-device signing key (label encrypted to your account), sessions created with it are bound to the device, and **Account & security → Manage devices** can revoke a device to end its sessions and block its unlock sign-ins when online. Revocation cannot erase data already copied on a lost device; change credentials too.
- Secure share links: create a read-only link to an encrypted snapshot of an item from **Secure link** in its detail view, with optional expiry and view limit, and revoke links under **Account & security → Manage secure links**. The decryption key lives only in the URL fragment; anyone with the link can view the snapshot until it expires or is revoked. Attachments are not included. Mobile creation needs `EXPO_PUBLIC_WEB_URL` configured.
- Agent identities and encrypted item grants with expiry up to 24 hours, revocation, and separate HTTP/environment permissions.
- Search runs entirely on decrypted records already available on the device, including offline. It searches titles, notes, descriptive fields, file names and passkey account details. Secret field values, OTP seeds and passkey private keys are excluded; attachment contents are not indexed.
- Local vault health checks for weak/reused login passwords, HTTP websites and expired passports/documents. Open **Vault health** in the sidebar or **Account & security → Review vault health** on mobile. Results link to items; Archive and Trash are excluded. Password strength uses zxcvbn common/English dictionaries, with passwords over 256 characters marked unassessed. There is no breach monitoring yet.
- Encrypted snapshot export and local restore, including attachments, OTP and website passkey material. Import 1Password 1PUX and unencrypted Proton Pass ZIP exports (including document attachments), 1Password/Proton Pass/browser CSV with local review and encrypted offline drafts. See the migration instructions below.

## Account credentials and server sessions

Open **Account & security → Change password or Secret Key** on any vault client. Enter both current factors, choose a new password and optionally regenerate the personal Secret Key or generate a new Recovery Key (this also enables one for accounts created before Recovery Keys existed). To change only the Secret Key, enter the current password as the new password too. Review the prepared change, save the updated Emergency Kit and confirm that you have kept the key and remember the password before applying. The kit does not contain your master password. Changing credentials requires the API online and ends all other server sessions while preserving this session, vault contents, sharing identities and encrypted local drafts.

The change re-encrypts the same account identity keys. It does **not** disable trusted device unlock, native credential-provider keys, agent grants or old offline caches/backups. Use the original factors for older exports. This is not lost-device revocation. If confirmation is interrupted, keep both kits and retry the same prepared change; an exact retry is safe. After closing or locking, sign in online with the new factors to confirm which profile is current.

**Account & security → Manage server sessions** lists active sessions, their encrypted names and server timestamps. Rename this session, end an individual other session or end all others. Sync reuses the current bearer; expired/revoked sessions require an explicit lock/unlock or sign-in rather than automatically authenticating again. Sign-out also works when that session has already ended. The list is not a device inventory: offline devices and protected device keys are not represented, and trusted keys can sign in again after an explicit unlock.

## Migration and parity target

The target is combined **personal, family and small-team parity with 1Password and Proton Pass**; enterprise follows. This development preview does not yet meet that target. The [feature inventory](docs/feature-parity.md) records implementation, acceptance criteria and remaining gaps.

Open **Account & security → Import or restore**, select the source format and file, then review locally before importing into a writable vault. Everyone in the selected vault can read the imported items. Dovo backups need the **original source account** master password and Secret Key; restoration works without the source server and creates new copies in the destination account. Sharing settings and agent grants are not restored. Keep the Emergency Kit separately. Local-draft exports are not restorable through this flow.

Imports accept UTF-8 files up to 64 MiB and 10,000 items, with the existing per-item/file limits. 1PUX ZIP exports (`export.data` plus `files/`) import logins with custom fields, TOTP setup, tags/favorites/archive state, password history (appended to notes), and document attachments up to 5 MiB each (larger files are skipped with a warning). CSV lacks attachments and website passkey key material; unknown columns are retained as secret custom fields. Unencrypted Proton Pass ZIP exports (`Proton Pass/data.json` plus `files/`) import logins (including TOTP URIs, with non-default autofill URL rules preserved as inert secret fields), notes, credit cards, identities, custom items, SSH keys, Wi-Fi, and alias addresses as text, with the same attachment limits. PGP-encrypted Proton exports are not supported yet; export an unencrypted ZIP instead. Keep original exports until migration is verified; protect plaintext CSV files and remove them when no longer needed. If an import stops, retry the same review to skip unchanged records already saved. Closing and reopening a source creates a new set of copies. Offline imports are encrypted local drafts until sync. New backups have a signed manifest covering records, files and source metadata. Legacy v1 backups remain readable with an omission warning; neither format proves that an old valid backup is the latest snapshot.

## Chrome extension

The passkey engine uses [1Password's passkey-rs](https://github.com/1Password/passkey-rs), compiled locally to WebAssembly. Install stable Rust and the matching binding generator once:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.129 --locked
pnpm --filter @dovo/passkeys build
pnpm --filter @dovo/extension build
```

In `chrome://extensions`, enable Developer mode and **Load unpacked** → `apps/extension/dist`. Pin Dovo Pass. Click its toolbar button on a website, unlock the standalone vault, then choose **New item → Capture login from current tab** or **Fill in current tab**. Filling requires the saved website's exact origin and an explicit click. HTTPS is required, except for local development. It does not submit the form. Custom HTTPS API origins request permission at sign-in.

For website passkeys, open **Account & security → Enable passkeys on this site** from that toolbar-opened vault. This grants persistent access only to the selected site and installs its WebAuthn bridge. Register or sign in on the website normally; Dovo opens a separate locked approval page showing the requesting origin, passkey domain and account. Private key state stays inside the extension and encrypted vault. Canceling, closing the approval tab, navigating the requesting page or reaching the two-minute limit cancels the operation. Revoke a site's access in Chrome's extension settings and reload that site to remove its bridge.

The initial provider supports explicit top-level ES256 passkey requests and discoverable accounts. Hardware attestation is not offered. Conditional autofill, embedded-frame requests and PRF/large-blob/credential-protection extensions for website passkeys are unsupported and rejected. It does not replace Chrome's provider on sites where it has not been enabled.

## Desktop

Tauri targets Windows, macOS and Linux. Install Rust and the [Tauri system prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS.

```sh
pnpm --filter @dovo/desktop dev
pnpm --filter @dovo/desktop build
```

The desktop client uses native file save dialogs and clipboard access. It shares the web vault UI and encrypted cache. Account settings enable protected device unlock with Touch ID on macOS or Windows Hello on Windows. Linux uses the master password and Secret Key. Native OS-wide desktop autofill is not implemented.

Web and Chrome can also enable device unlock when the browser and platform authenticator support WebAuthn PRF. An authenticated PRF output encrypts the saved identity; a verification prompt without key protection is never accepted as a fallback. Your OS may permit its device credential instead of biometrics. Keep your master password and Emergency Kit; device unlock cannot recover a lost account.

## iOS and Android

This is an Expo/React Native app with native crypto and autofill code. **Expo Go is insufficient.** Install Android Studio/JDK 17+ and NDK 27.1.12297006 on Linux/macOS for Android, or Xcode/CocoaPods on macOS for iOS. Native Android builds from a Windows host are not configured. Install stable Rust and the matching targets before building:

```sh
rustup target add aarch64-linux-android x86_64-linux-android
# On the Mac, add simulator targets and the physical-device target as needed:
rustup target add aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-ios
```

Gradle builds and packages the Rust JNI engine for the selected Android ABIs. CocoaPods builds and links the same engine into the iOS credential extension. `ANDROID_HOME` (or `ANDROID_NDK_HOME`) must point to the installed SDK/NDK. The iOS extension requires a current Xcode SDK with the iOS 18 passkey request APIs; its minimum OS is 17.

```sh
# Android emulator: localhost on the computer is 10.0.2.2 on the emulator.
EXPO_PUBLIC_API_URL=http://10.0.2.2:3001 pnpm --filter @dovo/mobile android

# iOS simulator on the Mac running the API
EXPO_PUBLIC_API_URL=http://localhost:3001 pnpm --filter @dovo/mobile ios
```

For physical devices use a reachable HTTPS API. Development builds permit HTTP API addresses. For remote Device Hub emulators, forward the API and Metro ports to their owning host; the debug APK expects Metro at `10.0.2.2:8081` unless configured otherwise.

For signed iOS device builds, set `ios.appleTeamId` in `apps/mobile/app.config.ts` to your existing Apple developer team, then prebuild and use that Mac user's Xcode signing/provisioning. The app and autofill extension need matching shared Keychain entitlements. Signing identities and provisioning profiles are not included.

Account settings can enable Face ID/Touch ID on iOS and enrolled Android biometrics. The saved identity uses authenticated, device-only OS secure storage. Enrollment changes can invalidate this key; use your master password and Secret Key to sign in again.

Account settings show provider status and open the native setup flow: Password AutoFill on iOS; Autofill and the system credential chooser separately on Android. Choose a writable vault under **Save new system credentials in**, or disable system saves, then select **Update system passwords & passkeys**. Refresh authenticates, syncs the central vault and conditionally replaces the protected snapshot; a concurrent provider save aborts refresh instead of overwriting it. The snapshot stays available when the main vault locks. Refresh after changing credentials or sharing access. **Remove credentials from system AutoFill** clears it without signing out; signing out removes it and the device-unlock identity.

Android 14+ exposes both passwords and passkeys in Credential Manager. The Android 9+ Autofill service offers authenticated filling, compatible keyboard suggestions, native save/update prompts and generation for `newPassword` fields. Generated passwords are saved as a new encrypted login before filling, so an interrupted signup does not lose them. Native password saves require the API online; updates preserve the entire record and its files and reject revision conflicts. Native-app saves ask for a website if the OS supplies none, then verify its package/certificate association. The iOS provider exposes password/passkey selection and setup; password save/generation and system OTP suggestions are not implemented there. See the [OS integration matrix](docs/os-integration.md) for supported surfaces and remaining work.

Native passkey requests require fresh device authentication and account/website approval. Creation requires the API online: the encrypted, signed item is saved to the selected vault before returning success. Open Dovo Pass and sync to see it on other clients. Cached passkeys can sign without the vault API; Android native-app association checks additionally require the website online. If registration is interrupted after upload, sync and refresh system credentials before retrying.

Android checks a native app's package and signing-certificate fingerprint against the RP's HTTPS Digital Asset Links. Browser origins are accepted only from the pinned stable Chrome/Firefox certificates in `native/android/assets/dovo_privileged_browsers.json`; other browsers fail closed. iOS uses the RP and client-data hash supplied by AuthenticationServices, which handles app/domain association. Unsupported security extensions are rejected. Related Origin Requests are not supported.

Android Credential Manager passwords match the exact HTTPS origin for pinned browsers and require verified Digital Asset Links for native apps. The legacy Autofill service accepts website assertions only from pinned browsers or associated native apps, requires exact HTTPS hostnames at the standard port and filters unverified native-app logins. iOS password selection shows the destination and account for approval; its domain index does not distinguish website ports. OS autocomplete indexes may store public account names and domains locally; private key/password values remain in protected storage.

## Agents

Create an agent in account settings and download its private configuration. Agent labels are encrypted to their owner's identity. Grant a selected item with an expiry and operation policy; OTP seeds and passkey private keys are excluded. HTTP grants require exact HTTPS origins and use a bearer field without returning it directly to the language model. The agent configuration contains its token and private key; protect it like a credential.

```sh
chmod 600 ./agent.json
pnpm --filter @dovo/agent build
node apps/agent/dist/main.js mcp --config ./agent.json
node apps/agent/dist/main.js run --config ./agent.json --grant GRANT_UUID --field password --env API_TOKEN -- your-command
```

The stdio MCP server exposes `list_credentials` and `http_request`. Environment grants inject a field into a child process without a shell. A grant is an item snapshot; password changes require a new grant. Revoking it blocks future server fetches but cannot erase secrets already copied by an agent or child process. HTTP output redacts the literal credential only; a destination can still echo transformed secrets. Run the broker on a trusted host.

Archiving or trashing an item revokes its server grants atomically with the save. Offline changes apply revocation after successful sync, even if you undo the lifecycle change before syncing. Restoring never reinstates old grants. Hidden items are excluded from Chrome filling/passkeys and newly exported system credentials; refresh or remove existing OS snapshots on each device to remove their older copies. These operations cannot erase secrets already copied elsewhere.

## Verification

```sh
# Build the passkey engine first (toolchain setup above).
pnpm --filter @dovo/passkeys build
pnpm typecheck
pnpm format:check
# PostgreSQL must be running. Each integration suite starts its own API process
# with production rate limits; the command also runs unit tests and builds the Rust CLI.
pnpm test:integration
pnpm --filter @dovo/extension build
pnpm exec playwright install chromium
pnpm test:e2e
```

The CI workflow checks formatting, types, live PostgreSQL/API integration, browser flows and builds the portable clients. Native build jobs cover Android, desktop OS targets and an unsigned iOS simulator build; publishing/signing are separate.

[docs/architecture.md](docs/architecture.md) describes the trust boundaries and [docs/verification.md](docs/verification.md) records what has actually been exercised.
