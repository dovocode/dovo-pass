module.exports = {
  type: 'credentials-provider',
  name: 'DovoAutofill',
  displayName: 'Dovo Pass',
  bundleIdentifier: '.autofill',
  deploymentTarget: '17.0',
  frameworks: ['AuthenticationServices', 'Security', 'LocalAuthentication'],
  entitlements: {
    'com.apple.developer.authentication-services.autofill-credential-provider': true,
    'keychain-access-groups': ['$(AppIdentifierPrefix)com.dovocode.pass.shared'],
  },
};
