# Fixture sources

v1 and v2 are real files copied unmodified from public repositories; v3 is generated (see below).

| Fixture | Repo | Commit | License |
| --- | --- | --- | --- |
| `swiftpm/resolved-v1.json` | https://github.com/realm/SwiftLint (`Package.resolved`) | `54ccc39e72244e8f62095a3d539584bc44aadd54` (2022-10-05) | MIT |
| `swiftpm/resolved-v2.json` | https://github.com/realm/SwiftLint (`Package.resolved`) | `42e7fb19e6be886787a3dff134d44cbfa64e67bf` (2026-11-20) | MIT |
| `swiftpm/resolved-v3.json` | Output of `swift package resolve` on a two-dependency scratch package (swift-argument-parser, swift-log), Swift 6.x; no upstream repo | n/a | n/a |
| `swiftpm/native-sample.cdx.json` | Unmodified output of `swift package generate-sbom --sbom-spec cyclonedx` (Swift 6.4.2) on the same scratch package | n/a | n/a |
| `swiftpm/show-deps-sample.json` | `swift package show-dependencies --format json` (Swift 6.4.2) on the same scratch package; its absolute directory is replaced with `/FIXTURE` | n/a | n/a |
| `swiftpm/branch-pin/{Package.resolved,show-deps.json}` | Derived from `resolved-v3.json` and `show-deps-sample.json`: swift-log is turned into a branch pin (`branch: main`, no version) and its show-dependencies version into `unspecified` | n/a | n/a |
| `swiftpm/pathdep/{App,Lib}` | Two scratch packages: `App` (executable product `app`) depends on `../Lib` by path. Used by the real-toolchain test, which copies them to a temp directory first | n/a | n/a |

Notes:
- v1 includes a pin with `"version": null` (revision only), used to check the revision fallback.
- v2 includes a prerelease version (`605.0.0-prerelease-2026-09-15`).
- Tests load fixtures through `fixture(_:)` in `Tests/MartletCatalogersTests/TestSupport.swift` (resolved via `#filePath`).
