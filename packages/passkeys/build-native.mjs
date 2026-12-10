import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const option = (name, fallback) => (args.includes(name) ? args[args.indexOf(name) + 1] : fallback);
const out = resolve(option('--out', resolve(root, 'generated/native')));
const targetDir = resolve(root, process.env.CARGO_TARGET_DIR ?? 'target');
const cargo =
  process.env.DOVO_CARGO ??
  (existsSync(resolve(homedir(), '.cargo/bin/cargo'))
    ? resolve(homedir(), '.cargo/bin/cargo')
    : 'cargo');
const run = (cmd, args, env = process.env) =>
  execFileSync(cmd, args, { cwd: root, env, stdio: 'inherit' });
if (args[0] === 'android') {
  if (!['linux', 'darwin'].includes(process.platform))
    throw new Error(
      'Build the native Android provider on Linux or macOS; Windows-host NDK builds are not configured.',
    );
  const sdk = process.env.ANDROID_HOME ?? process.env.ANDROID_SDK_ROOT;
  const ndkRoot = process.env.ANDROID_NDK_HOME ?? (sdk && resolve(sdk, 'ndk'));
  if (!ndkRoot || !existsSync(ndkRoot))
    throw new Error('Set ANDROID_HOME or ANDROID_NDK_HOME to the installed Android SDK/NDK.');
  const versions = readdirSync(ndkRoot).sort((a, b) =>
    a.localeCompare(b, undefined, { numeric: true }),
  );
  if (!existsSync(resolve(ndkRoot, 'toolchains')) && !versions.length)
    throw new Error('Install an Android NDK in the selected SDK.');
  const ndk = existsSync(resolve(ndkRoot, 'toolchains'))
    ? ndkRoot
    : resolve(ndkRoot, versions.at(-1));
  const host = process.platform === 'darwin' ? 'darwin-x86_64' : 'linux-x86_64';
  const bin = resolve(ndk, 'toolchains/llvm/prebuilt', host, 'bin');
  const targets = {
    'arm64-v8a': ['aarch64-linux-android', 'aarch64-linux-android24-clang'],
    x86_64: ['x86_64-linux-android', 'x86_64-linux-android24-clang'],
    'armeabi-v7a': ['armv7-linux-androideabi', 'armv7a-linux-androideabi24-clang'],
    x86: ['i686-linux-android', 'i686-linux-android24-clang'],
  };
  for (const abi of option('--abis', 'arm64-v8a,x86_64').split(',')) {
    const target = targets[abi];
    if (!target) throw new Error(`Unsupported Android ABI: ${abi}`);
    const [triple, cc] = target;
    const key = triple.replaceAll('-', '_');
    const env = {
      ...process.env,
      CARGO_TARGET_DIR: targetDir,
      [`CARGO_TARGET_${key.toUpperCase()}_LINKER`]: resolve(bin, cc),
      [`CC_${key}`]: resolve(bin, cc),
      [`AR_${key}`]: resolve(bin, 'llvm-ar'),
      [`CARGO_TARGET_${key.toUpperCase()}_RUSTFLAGS`]: `${process.env[`CARGO_TARGET_${key.toUpperCase()}_RUSTFLAGS`] ?? process.env.RUSTFLAGS ?? ''} -C link-arg=-Wl,-z,max-page-size=16384`,
    };
    run(cargo, ['build', '--locked', '--release', '--lib', '--target', triple], env);
    mkdirSync(resolve(out, abi), { recursive: true });
    copyFileSync(
      resolve(targetDir, triple, 'release/libdovo_pass_passkeys.so'),
      resolve(out, abi, 'libdovo_pass_passkeys.so'),
    );
  }
} else if (args[0] === 'ios') {
  if (process.platform !== 'darwin') throw new Error('Build iOS on a Mac with Xcode.');
  const simulator = (process.env.PLATFORM_NAME ?? 'iphonesimulator') === 'iphonesimulator';
  const archives = [];
  for (const arch of (process.env.ARCHS ?? 'arm64').split(/\s+/).filter(Boolean)) {
    const triple =
      arch === 'arm64'
        ? simulator
          ? 'aarch64-apple-ios-sim'
          : 'aarch64-apple-ios'
        : arch === 'x86_64' && simulator
          ? 'x86_64-apple-ios'
          : undefined;
    if (!triple) throw new Error(`Unsupported iOS architecture: ${arch}`);
    run(cargo, ['build', '--locked', '--release', '--lib', '--target', triple], {
      ...process.env,
      CARGO_TARGET_DIR: targetDir,
    });
    archives.push(resolve(targetDir, triple, 'release/libdovo_pass_passkeys.a'));
  }
  mkdirSync(out, { recursive: true });
  if (archives.length === 1) copyFileSync(archives[0], resolve(out, 'libdovo_pass_passkeys.a'));
  else run('lipo', ['-create', ...archives, '-output', resolve(out, 'libdovo_pass_passkeys.a')]);
} else
  throw new Error(
    'Usage: node build-native.mjs android|ios [--out directory] [--abis arm64-v8a,x86_64]',
  );
