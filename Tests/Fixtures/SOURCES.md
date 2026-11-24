# Fixture sources

v1 and v2 are real files copied unmodified from public repositories; v3 is generated (see below).

| Fixture | Repo | Commit | License |
| --- | --- | --- | --- |
| `swiftpm/resolved-v1.json` | https://github.com/realm/SwiftLint (`Package.resolved`) | `54ccc39e72244e8f62095a3d539584bc44aadd54` (2022-10-05) | MIT |
| `swiftpm/resolved-v2.json` | https://github.com/realm/SwiftLint (`Package.resolved`) | `42e7fb19e6be886787a3dff134d44cbfa64e67bf` (2026-11-20) | MIT |
| `swiftpm/resolved-v3.json` | Output of `swift package resolve` on a two-dependency scratch package (swift-argument-parser, swift-log), Swift 6.x; no upstream repo | n/a | n/a |

Notes:
- v1 includes a pin with `"version": null` (revision only), used to check the revision fallback.
- v2 includes a prerelease version (`605.0.0-prerelease-2026-09-15`).
- Tests load fixtures through `fixture(_:)` in `Tests/MartletCatalogersTests/TestSupport.swift` (resolved via `#filePath`).
