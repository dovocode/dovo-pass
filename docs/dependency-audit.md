# Dependency audit

`pnpm audit --prod` checked on 2026-10-19. The current dependency tree still reports **two high and one moderate advisory**. This check does not pass, and a clean dependency scan would not establish application security either.

Patched compatible dependencies through the workspace overrides: xmldom 0.8.15, PostCSS 8.5.23, the full Metro 0.83.8 family and UUID 11.1.1 for the Xcode project generators. Expo's iOS/Android prebuilds and Android JavaScript export pass with these overrides. Metro no longer brings in the vulnerable image-size parser. Keep these overrides until the pinned Expo/tooling releases incorporate those versions.

| Package    | Advisory                                                                           | Current dependency path and exposure                                                                                                                                                   |
| ---------- | ---------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| node-forge | [GHSA-86w9-cpqp-85rv](https://github.com/advisories/GHSA-86w9-cpqp-85rv), high     | Expo CLI development certificate/code-signing tooling. The Dovo API and vault cryptography do not use it. No patched npm release is reported by the registry.                          |
| braces     | [GHSA-vfj7-8cjw-p6xm](https://github.com/advisories/GHSA-vfj7-8cjw-p6xm), high     | Metro/Jest/micromatch build-time pattern matching. Vault search does not use glob expressions or this parser. No patched npm release is reported by the registry.                      |
| sprintf-js | [GHSA-hp3w-g68c-fv3c](https://github.com/advisories/GHSA-hp3w-g68c-fv3c), moderate | Mobile/React Native tooling's formatting dependencies. Vault fields and search do not interpret user strings as format specifiers. No patched npm release is reported by the registry. |

These are unresolved upstream dependencies, not suppressed or allowlisted advisories. Build tools must still be treated as exposed when building untrusted projects/assets. Before a production release, update or replace affected tooling and repeat the scan, native builds and application tests. The scope analysis above is not a proof that every transitive path is unreachable.
