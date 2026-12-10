import 'fast-text-encoding';
import * as native from 'react-native-libsodium';
export default {
  ...native,
  from_string: (value: string): Uint8Array => new TextEncoder().encode(value),
  memzero: (bytes: Uint8Array): void => {
    bytes.fill(0);
  },
};
