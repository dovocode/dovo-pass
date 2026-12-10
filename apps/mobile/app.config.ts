export default {
  expo: {
    name: 'Dovo Pass',
    slug: 'dovo-pass',
    scheme: 'dovopass',
    version: '0.1.0',
    orientation: 'default',
    userInterfaceStyle: 'light',
    ios: {
      bundleIdentifier: 'com.dovocode.pass',
      supportsTablet: true,
      infoPlist: { NSFaceIDUsageDescription: 'Unlock your encrypted Dovo Pass vault.' },
    },
    android: { package: 'com.dovocode.pass', permissions: ['USE_BIOMETRIC'] },
    plugins: [
      'expo-secure-store',
      'expo-document-picker',
      'react-native-libsodium',
      './plugins/withAutofill.cjs',
      '@bacons/apple-targets',
    ],
  },
};
