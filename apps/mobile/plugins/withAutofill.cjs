const {
  withAndroidManifest,
  withMainApplication,
  withDangerousMod,
  withXcodeProject,
  withInfoPlist,
  withEntitlementsPlist,
  withPodfile,
  withAppBuildGradle,
} = require('@expo/config-plugins');
const fs = require('node:fs/promises');
const path = require('node:path');
module.exports = function withAutofill(config) {
  config = withAndroidManifest(config, (c) => {
    const app = c.modResults.manifest.application[0];
    app.service ??= [];
    if (!app.service.some((s) => s.$['android:name'] === '.autofill.DovoAutofillService'))
      app.service.push({
        $: {
          'android:name': '.autofill.DovoAutofillService',
          'android:permission': 'android.permission.BIND_AUTOFILL_SERVICE',
          'android:exported': 'true',
        },
        'intent-filter': [
          { action: [{ $: { 'android:name': 'android.service.autofill.AutofillService' } }] },
        ],
        'meta-data': [
          { $: { 'android:name': 'android.autofill', 'android:resource': '@xml/dovo_autofill' } },
        ],
      });
    app.activity ??= [];
    if (!app.service.some((s) => s.$['android:name'] === '.autofill.DovoCredentialProviderService'))
      app.service.push({
        $: {
          'android:name': '.autofill.DovoCredentialProviderService',
          'android:permission': 'android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE',
          'android:exported': 'true',
          'android:enabled': '@bool/dovo_passkeys_enabled',
        },
        'intent-filter': [
          {
            action: [
              { $: { 'android:name': 'android.service.credentials.CredentialProviderService' } },
            ],
          },
        ],
        'meta-data': [
          {
            $: {
              'android:name': 'android.credentials.provider',
              'android:resource': '@xml/dovo_passkeys',
            },
          },
        ],
      });
    if (!app.activity.some((a) => a.$['android:name'] === '.autofill.DovoPasskeyActivity'))
      app.activity.push({
        $: {
          'android:name': '.autofill.DovoPasskeyActivity',
          'android:exported': 'false',
          'android:excludeFromRecents': 'true',
          'android:theme': '@android:style/Theme.Material.Light.NoActionBar',
        },
      });
    if (!app.activity.some((a) => a.$['android:name'] === '.autofill.CredentialActivity'))
      app.activity.push({
        $: {
          'android:name': '.autofill.CredentialActivity',
          'android:exported': 'false',
          'android:excludeFromRecents': 'true',
          'android:theme': '@android:style/Theme.Material.Light.NoActionBar',
        },
      });
    return c;
  });
  config = withAppBuildGradle(config, (c) => {
    const marker = '// Dovo native passkey engine';
    if (!c.modResults.contents.includes(marker))
      c.modResults.contents += `
${marker}
dependencies {
  implementation("androidx.credentials:credentials:1.5.0")
  implementation("androidx.autofill:autofill:1.3.0")
}
android.sourceSets.main.jniLibs.srcDir(layout.buildDirectory.dir("generated/dovoPasskeys/jniLibs"))
def dovoPasskeyBuild = tasks.register("buildDovoPasskeys", Exec) {
  workingDir rootProject.projectDir
  commandLine "node", new File(rootProject.projectDir, "../../../packages/passkeys/build-native.mjs"), "android", "--out", layout.buildDirectory.dir("generated/dovoPasskeys/jniLibs").get().asFile, "--abis", (findProperty("reactNativeArchitectures") ?: "arm64-v8a,x86_64")
}
tasks.named("preBuild").configure { dependsOn(dovoPasskeyBuild) }
`;
    return c;
  });
  config = withMainApplication(config, (c) => {
    if (!c.modResults.contents.includes('add(com.dovocode.pass.autofill.DovoAutofillPackage())')) {
      const source = c.modResults.contents;
      const needle = 'PackageList(this).packages.apply {';
      if (!source.includes(needle))
        throw new Error(
          'Cannot register Dovo autofill package: unsupported MainApplication template.',
        );
      c.modResults.contents = source.replace(
        needle,
        `${needle}\n              add(com.dovocode.pass.autofill.DovoAutofillPackage())`,
      );
    }
    return c;
  });
  config = withDangerousMod(config, [
    'android',
    async (c) => {
      const root = c.modRequest.platformProjectRoot;
      const dest = path.join(root, 'app/src/main/java/com/dovocode/pass/autofill');
      await fs.mkdir(dest, { recursive: true });
      const source = path.join(__dirname, '../native/android');
      for (const name of await fs.readdir(source))
        if (name.endsWith('.kt')) await fs.copyFile(path.join(source, name), path.join(dest, name));
      await fs.mkdir(path.join(root, 'app/src/main/res/xml'), { recursive: true });
      await fs.writeFile(
        path.join(root, 'app/src/main/res/xml/dovo_autofill.xml'),
        '<?xml version="1.0" encoding="utf-8"?><autofill-service xmlns:android="http://schemas.android.com/apk/res/android" android:settingsActivity="com.dovocode.pass.MainActivity" android:supportsInlineSuggestions="true" />',
      );
      await fs.writeFile(
        path.join(root, 'app/src/main/res/xml/dovo_passkeys.xml'),
        '<?xml version="1.0" encoding="utf-8"?><credential-provider xmlns:android="http://schemas.android.com/apk/res/android" android:settingsActivity="com.dovocode.pass.MainActivity"><capabilities><capability name="android.credentials.TYPE_PASSWORD_CREDENTIAL" /><capability name="android.credentials.TYPE_PUBLIC_KEY_CREDENTIAL" /></capabilities></credential-provider>',
      );
      for (const [directory, enabled] of [
        ['values', false],
        ['values-v34', true],
      ]) {
        await fs.mkdir(path.join(root, 'app/src/main/res', directory), { recursive: true });
        await fs.writeFile(
          path.join(root, 'app/src/main/res', directory, 'dovo_passkeys.xml'),
          `<resources><bool name="dovo_passkeys_enabled">${enabled}</bool></resources>`,
        );
      }
      const assets = path.join(root, 'app/src/main/assets');
      await fs.mkdir(assets, { recursive: true });
      await fs.copyFile(
        path.join(source, 'assets/dovo_privileged_browsers.json'),
        path.join(assets, 'dovo_privileged_browsers.json'),
      );
      return c;
    },
  ]);
  config = withInfoPlist(config, (c) => {
    c.modResults.DovoKeychainAccessGroup = '$(AppIdentifierPrefix)com.dovocode.pass.shared';
    c.modResults.UIApplicationSceneManifest = {
      UIApplicationSupportsMultipleScenes: false,
      UISceneConfigurations: {
        UIWindowSceneSessionRoleApplication: [
          {
            UISceneConfigurationName: 'Default Configuration',
            UISceneDelegateClassName: '$(PRODUCT_MODULE_NAME).DovoSceneDelegate',
          },
        ],
      },
    };
    return c;
  });
  config = withEntitlementsPlist(config, (c) => {
    const key = 'keychain-access-groups';
    c.modResults[key] = [
      ...new Set([...(c.modResults[key] ?? []), '$(AppIdentifierPrefix)com.dovocode.pass.shared']),
    ];
    return c;
  });
  config = withPodfile(config, (c) => {
    const passkeys = "pod 'DovoPasskeys', :path => '../native/passkeys'";
    if (!c.modResults.contents.includes(passkeys))
      c.modResults.contents += `\ntarget 'DovoAutofill' do\n  ${passkeys}\nend\n`;
    const marker = '# Dovo: keep dependency resource bundles on the React Native minimum';
    if (!c.modResults.contents.includes(marker)) {
      const hook = 'post_install do |installer|';
      if (!c.modResults.contents.includes(hook))
        throw new Error('Cannot set the iOS dependency minimum: unsupported Podfile template.');
      // Xcode 27 rejects older pod resource-bundle targets even when the app itself
      // targets 15.1. Preserve higher library minima while raising outdated ones.
      c.modResults.contents = c.modResults.contents.replace(
        hook,
        `${hook}
    ${marker}
    installer.pods_project.targets.each do |target|
      target.build_configurations.each do |build_config|
        current = build_config.build_settings['IPHONEOS_DEPLOYMENT_TARGET']
        if current && Gem::Version.new(current) < Gem::Version.new('15.1')
          build_config.build_settings['IPHONEOS_DEPLOYMENT_TARGET'] = '15.1'
        end
      end
    end`,
      );
    }
    return c;
  });
  config = withXcodeProject(config, async (c) => {
    const name = c.modRequest.projectName;
    const dest = path.join(c.modRequest.platformProjectRoot, name);
    await fs.mkdir(dest, { recursive: true });
    for (const filename of ['DovoAutofill.swift', 'DovoAutofill.m', 'DovoSceneDelegate.swift']) {
      await fs.copyFile(path.join(__dirname, '../native/ios', filename), path.join(dest, filename));
      const filePath = `${name}/${filename}`;
      if (!c.modResults.hasFile(filePath))
        c.modResults.addSourceFile(
          filePath,
          {},
          c.modResults.getFirstProject().firstProject.mainGroup,
        );
    }
    const sharedSnapshot = '../targets/autofill/CredentialSnapshot.swift';
    if (!c.modResults.hasFile(sharedSnapshot))
      c.modResults.addSourceFile(
        sharedSnapshot,
        {},
        c.modResults.getFirstProject().firstProject.mainGroup,
      );
    return c;
  });
  return config;
};
