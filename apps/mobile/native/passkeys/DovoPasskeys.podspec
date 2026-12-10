Pod::Spec.new do |s|
  s.name = 'DovoPasskeys'
  s.version = '0.1.0'
  s.summary = 'Dovo Pass native passkey-rs engine'
  s.homepage = 'https://github.com/dovocode/dovo-pass'
  s.license = { :type => 'Private' }
  s.author = 'Dovocode'
  s.source = { :git => 'https://github.com/dovocode/dovo-pass.git' }
  s.platform = :ios, '15.1'
  s.source_files = 'DovoPasskeys.{h,m}'
  s.public_header_files = 'DovoPasskeys.h'
  s.frameworks = 'Security', 'SystemConfiguration'
  s.libraries = 'resolv', 'iconv'
  s.pod_target_xcconfig = { 'ENABLE_USER_SCRIPT_SANDBOXING' => 'NO', 'DEFINES_MODULE' => 'YES' }
  s.user_target_xcconfig = {
    'OTHER_LDFLAGS' => '$(inherited) -L"$(PODS_CONFIGURATION_BUILD_DIR)/DovoPasskeys/rust" -ldovo_pass_passkeys'
  }
  s.script_phase = {
    :name => 'Build Dovo Pass Rust passkey engine',
    :execution_position => :before_compile,
    :script => 'set -e
if [ -f "${PODS_ROOT}/../.xcode.env" ]; then . "${PODS_ROOT}/../.xcode.env"; fi
"${NODE_BINARY:-node}" "${PODS_TARGET_SRCROOT}/../../../../packages/passkeys/build-native.mjs" ios --out "${PODS_CONFIGURATION_BUILD_DIR}/DovoPasskeys/rust"'
  }
end
