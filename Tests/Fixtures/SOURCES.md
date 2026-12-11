# Fixture sources

Fixtures under `swiftpm/` are described below: v1 and v2 are real files copied unmodified from public repositories; v3 is generated. Every fixture under `npm/` is a real lockfile copied unmodified.

| Fixture | Repo | Commit | License |
| --- | --- | --- | --- |
| `swiftpm/resolved-v1.json` | https://github.com/realm/SwiftLint (`Package.resolved`) | `54ccc39e72244e8f62095a3d539584bc44aadd54` (2022-10-05) | MIT |
| `swiftpm/resolved-v2.json` | https://github.com/realm/SwiftLint (`Package.resolved`) | `42e7fb19e6be886787a3dff134d44cbfa64e67bf` (2026-11-20) | MIT |
| `swiftpm/resolved-v3.json` | Output of `swift package resolve` on a two-dependency scratch package (swift-argument-parser, swift-log), Swift 6.x; no upstream repo | n/a | n/a |
| `swiftpm/native-sample.cdx.json` | Unmodified output of `swift package generate-sbom --sbom-spec cyclonedx` (Swift 6.4.2) on the same scratch package | n/a | n/a |
| `swiftpm/show-deps-sample.json` | `swift package show-dependencies --format json` (Swift 6.4.2) on the same scratch package; its absolute directory is replaced with `/FIXTURE` | n/a | n/a |
| `swiftpm/branch-pin/{Package.resolved,show-deps.json}` | Derived from `resolved-v3.json` and `show-deps-sample.json`: swift-log is turned into a branch pin (`branch: main`, no version) and its show-dependencies version into `unspecified` | n/a | n/a |
| `swiftpm/pathdep/{App,Lib}` | Two scratch packages: `App` (executable product `app`) depends on `../Lib` by path. Used by the real-toolchain test, which copies them to a temp directory first | n/a | n/a |
| `npm/lock-v1.json` | https://github.com/http-party/node-http-proxy (`package-lock.json`, lockfileVersion 1) | `9b96cd725127a024dabebec6c7ea8c807272223d` (2020-05-17) | MIT (see its `LICENSE`) |
| `npm/lock-v2.json` | https://github.com/microsoft/vscode-extension-samples (`package-lock.json`, lockfileVersion 2) | `7c8d5ea5c0d231617240ea6e681479b193667d3f` (2025-07-24) | MIT |
| `npm/lock-v3.json` | https://github.com/tj/commander.js (`package-lock.json`, lockfileVersion 3) | `a5a7dc084d4d2b7932e85ca049c5204e50a2c721` (2026-11-07) | MIT |
| `npm/lock-v3-workspaces.json` | https://github.com/modelcontextprotocol/servers (`package-lock.json`, lockfileVersion 3; npm workspaces `src/*` with four `link: true` entries and 16 packages installed at two or three versions) | `a4a2e2434edf6476762e23c10099ae4931f62519` (2026-11-18) | MIT and Apache-2.0 (the project is mid-transition; see its `LICENSE`) |
| `npm/lock-v1.package.json` | https://github.com/http-party/node-http-proxy (`package.json`, the manifest beside `lock-v1.json`; renamed so it is not picked up as a real manifest) | `9b96cd725127a024dabebec6c7ea8c807272223d` (2020-05-17) | MIT |
| `licenses/swift-argument-parser.LICENSE.txt` | https://github.com/apple/swift-argument-parser (`LICENSE.txt`) | `6a52f3251125d74daf04fcbd5e6f08a75d074382` | Apache-2.0 WITH Swift-exception |
| `licenses/swift-nio.LICENSE.txt` | https://github.com/apple/swift-nio (`LICENSE.txt`) | `6db9d9abd92ad7399b8a564cafbb87d3507245fa` | Apache-2.0 |
| `licenses/Yams.LICENSE` | https://github.com/jpsim/Yams (`LICENSE`) | `a27b21e0c81c5bf42049b897a62aaf387e80f279` | MIT |
| `licenses/PathKit.LICENSE` | https://github.com/kylef/PathKit (`LICENSE`) | `3bfd2737b700b9a36565a8c94f4ad2b050a5e574` | BSD-2-Clause |
| `licenses/LegibleError.LICENSE` | https://github.com/mxcl/LegibleError (`LICENSE`; an Unlicense variant titled "Unlicense (Public Domain)") | `bc596702d7ff618c3f90ba480eeb48b3e83a2fbe` | Unlicense |
| `licenses/GPL-2.0-only.txt` | https://github.com/spdx/license-list-data (`text/GPL-2.0-only.txt`, from the v3.27.0 tarball whose SHA-256 the generator pins) | tag `v3.27.0` | GPL-2.0 text (verbatim copying permitted) |
| `licenses/GPL-3.0-or-later.txt` | https://github.com/spdx/license-list-data (`text/GPL-3.0-or-later.txt`, same tarball) | tag `v3.27.0` | GPL-3.0 text (verbatim copying permitted) |
| `licenses/Apache-1.1.txt` | https://github.com/spdx/license-list-data (`text/Apache-1.1.txt`, same tarball) | tag `v3.27.0` | Apache-1.1 |
| `licenses/BlueOak-1.0.0.txt` | https://github.com/spdx/license-list-data (`text/BlueOak-1.0.0.txt`, same tarball) | tag `v3.27.0` | BlueOak-1.0.0 |
| `licenses/CC-BY-4.0.txt` | https://github.com/spdx/license-list-data (`text/CC-BY-4.0.txt`, same tarball) | tag `v3.27.0` | CC-BY-4.0 |
| `licenses/MPL-1.1.txt` | https://github.com/spdx/license-list-data (`text/MPL-1.1.txt`, same tarball) | tag `v3.27.0` | MPL-1.1 |
| `licenses/MPL-2.0.txt` | https://github.com/spdx/license-list-data (`text/MPL-2.0.txt`, same tarball) | tag `v3.27.0` | MPL-2.0 |
| `repos/mono/` | Hand-made monorepo for the scanner tests. `server/Package.resolved` is a copy of `swiftpm/resolved-v3.json`; `ios/App.xcodeproj/.../Package.resolved` is one pin from `swiftpm/resolved-v2.json` in v3 form (its `originHash` is a placeholder); `web/package-lock.json` is a v3 lock for `web/package.json` (direct `lodash@4.17.20`, dev `is-number@7.0.0`) with integrities from the npm registry, accepted by `npm ls --package-lock-only`; `android/app/gradle.lockfile`, `desktop/packages.lock.json` (two entries from `nuget/packages.lock.json`) and `tools/go.mod` are hand-written | n/a | n/a |
| `repos/licensed/` | Hand-made scan root for license reading. `server/Package.swift` and `server/Package.resolved` are copies of `repos/mono/server/Package.swift` and `swiftpm/resolved-v3.json`; `server/.build/workspace-state.json` (version 7) is hand-written: swift-argument-parser at its pinned revision, swift-log at another revision (a stale checkout). Both `server/.build/checkouts/*/LICENSE.txt` are copies of `licenses/swift-argument-parser.LICENSE.txt`. `web/package.json` and `web/package-lock.json` are copies of `repos/mono/web`. `web/node_modules/is-number/LICENSE` is the file installed from the npm package `is-number@7.0.0` (SHA-256 `35bdd8a4...70f2`). `web/node_modules/lodash/LICENSE` is the file installed from the npm packages `lodash@4.17.21` and `lodash@4.17.23` (identical, SHA-256 `f71e8ed1...9abc`): no `lodash@4.17.20` copy was available offline. Each `web/node_modules/*/package.json` is hand-written with only the `name` and `version` of the release its `LICENSE` came from (`is-number@7.0.0`, `lodash@4.17.21`), so lodash is a stale install of the pinned `4.17.20`. Git cannot track a `.git` directory, so tests copy the tree to a temp directory and write each checkout's `.git/HEAD` (see `licensedFixture()` in `Tests/MartletTests/TestSupport.swift`) | n/a | MIT (is-number, lodash), Apache-2.0 WITH Swift-exception (swift-argument-parser) |

Notes:
- v1 includes a pin with `"version": null` (revision only), used to check the revision fallback.
- v2 includes a prerelease version (`605.0.0-prerelease-2026-09-15`).
- Tests load fixtures through `fixture(_:)` in `Tests/MartletCatalogersTests/TestSupport.swift` (resolved via `#filePath`).
- `licenses/` files are byte-for-byte copies of the blobs at the listed commits (read from local clones of those repositories with `git show <commit>:<path>`).
- npm fixtures: `lock-v1.json` has sha1 integrities and nested `dependencies`; `lock-v2.json` has aliased installs (`string-width-cjs`); `lock-v3-workspaces.json` supplies both the workspace-link and the multiple-versions tests (no hand-written lock was needed).
- `schemas/cyclonedx-{1.5,1.6,1.7}/`: `bom-<version>.schema.json` with the `spdx.schema.json`, `jsf-0.82.schema.json` and (1.7) `cryptography-defs.schema.json` it references, byte-for-byte from `schema/` of <https://github.com/CycloneDX/specification> at commits `c320fc0f` (1.5), `55343ba1` (1.6) and `4b3f5945` (1.7). Apache-2.0.
- `schemas/spdx-2.3/spdx-2.3.schema.json`: `schemas/spdx-schema.json` of <https://github.com/spdx/spdx-spec> at tag `v2.3` (`aadf3b0b`). Community Specification License 1.0.
- `schemas/spdx-3.0.1/spdx-json-schema.json`: <https://spdx.org/schema/3.0.1/spdx-json-schema.json>, SHA-256 `582c64e8...234b1` (the hash CI pins). Community Specification License 1.0.
- `SchemaTests.swift` validates the output for each golden fixture against these with the test-only validator in `JSONSchema.swift`.
- `schemas/github-dependency-snapshot.schema.json`: JSON Schema of the `POST /repos/{owner}/{repo}/dependency-graph/snapshots` request body, derived from <https://docs.github.com/en/rest/dependency-graph/dependency-submission?apiVersion=2022-11-28>.
