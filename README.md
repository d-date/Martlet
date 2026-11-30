# Martlet

Martlet is a command-line tool that writes a software bill of materials (SBOM) for a whole repository. It is written in Swift and builds to one binary.

Swift projects rarely stop at SwiftPM. An iOS app might also have CocoaPods, and a server-side Swift service often ships with an npm front end. Martlet scans a directory, merges what it finds into one inventory, and writes CycloneDX or SPDX JSON.

This is the foundation release. It reads SwiftPM, Xcode-resolved Swift packages, and npm lockfiles (`package-lock.json` and `npm-shrinkwrap.json`), and writes CycloneDX 1.6 and SPDX 2.3. The [roadmap](#roadmap) lists the rest.

## Why use Martlet

1. **Swift is the best-covered ecosystem.** Martlet takes the Swift dependency graph from SwiftPM itself instead of guessing it from a lockfile. It then normalizes the purls.
2. **One tool for the whole repository.** A scan of a monorepo merges Swift and npm into one SBOM.
3. **One binary.** Martlet does not need a Go, Node, Ruby, JVM, or .NET runtime. It builds with the Swift toolchain.
4. **SPDX 2.3 for Swift.** SwiftPM writes only CycloneDX 1.7 and SPDX 3.0.1. Martlet also writes SPDX 2.3.
5. **Honest SBOMs.** When a lockfile cannot show the full graph, Martlet marks that part incomplete in the format's own completeness field. It does not fill gaps with guesses.
6. **Reproducible output.** The same input gives the same bytes, so you can diff SBOMs in CI and sign them.

## What SwiftPM's built-in SBOM does not cover

SwiftPM 6.4 can generate an SBOM with `swift package generate-sbom` ([SE-0509](https://github.com/swiftlang/swift-evolution/blob/main/proposals/0509-swift-sboms-via-swiftpm.md)). We ran it on a sample package with Swift 6.4.2 and found these gaps.

| Area | What we measured |
|---|---|
| Formats | CycloneDX 1.7 and SPDX 3.0.1 only. No SPDX 2.3. |
| Licenses | No license for dependencies, only for the tool itself ([swiftlang/swift-package-manager#9717](https://github.com/swiftlang/swift-package-manager/issues/9717)). |
| Hashes | None ([#9723](https://github.com/swiftlang/swift-package-manager/issues/9723)). |
| purl | The product name leaks into the purl name, as in `pkg:swift/github.com/apple/swift-log:Logging@1.17.2`. The root is `pkg:swift/sample`, with no namespace. |
| SPDX 3 structure | `description` holds a debug string such as `<ResolvedPackage: sample>`, and CreationInfo `specVersion` holds the SwiftPM version, `6.4.2`. We did not validate the output against the SPDX schema. |
| Reproducibility | The timestamp and the serial number UUID change on every run. |
| Scope | SwiftPM packages only. Xcode projects, CocoaPods, Carthage, xcframeworks, and SDK frameworks are out of scope ([#9737](https://github.com/swiftlang/swift-package-manager/issues/9737)). |

## How Martlet compares

We researched these tools in November 2026. Sources are listed below the table.

| | syft | Trivy | cdxgen | sbom-tool | **Martlet** |
|---|---|---|---|---|---|
| Runtime | Go | Go | Node plus the Swift toolchain | .NET | Swift, single binary |
| Swift dependency graph | Not verified | None (flat) | Uses `show-dependencies` | Flat | SwiftPM 6.4 graph |
| Xcode projects | None | None | Dependency edges are lost ([#921](https://github.com/cdxgen/cdxgen/issues/921)) | None | Reads resolved files and marks the result incomplete |
| SPDX 2.3 | Yes | Yes | No | 2.2 | Yes |
| Known purl bugs | Lowercased names ([#5615](https://github.com/anchore/syft/issues/5615)) | Trailing slash ([#11608](https://github.com/aquasecurity/trivy/issues/11608)) | None known | None known | Follows purl-spec, with tests |
| Reproducible output | Not verified | Not verified | Not verified | Not verified | Byte-identical for the same input |

The foundation release does not yet match every cell in the Martlet column. It does not detect Swift licenses from local checkouts, and the graph for Xcode projects is flat. See [what Martlet ships today](#supported-ecosystems).

Sources:

- syft: <https://oss.anchore.com/docs/capabilities/swift/>, [anchore/syft#5615](https://github.com/anchore/syft/issues/5615)
- Trivy: <https://trivy.dev/latest/docs/coverage/language/swift/>, [aquasecurity/trivy#11608](https://github.com/aquasecurity/trivy/issues/11608)
- cdxgen: [cdxgen/cdxgen#921](https://github.com/cdxgen/cdxgen/issues/921)
- sbom-tool: <https://github.com/microsoft/sbom-tool>
- purl type definition: <https://github.com/package-url/purl-spec/blob/main/types/swift-definition.json>

## Install

Building Martlet needs a Swift 6.4 toolchain.

```sh
git clone https://github.com/d-date/swift-sbom.git
cd swift-sbom
swift build -c release
```

The binary is `.build/release/martlet`. Copy it anywhere on your `PATH`.

## Usage

Scan a directory and write a CycloneDX 1.6 file:

```sh
martlet scan path/to/repo -o out
```

The file name comes from the scanned directory. Scanning `repo` writes `out/repo.cdx.json`. Use `--name` to set the name of the top-level component and of the files. A file or symlink already at that path is replaced; a symlink is not followed.

Write more than one format in one run:

```sh
martlet scan path/to/repo -f cyclonedx -f spdx -o out
```

This writes `repo.cdx.json` (CycloneDX 1.6) and `repo.spdx.json` (SPDX 2.3). `-f cyclonedx` and `-f spdx` select the default version of each. `--stdout` prints one format to standard output instead of writing a file.

Other options:

| Option | Effect |
|---|---|
| `--no-swift` | Do not run `swift`. Read `Package.resolved` files instead. |
| `--exclude GLOB` | Skip matching paths. Repeatable. `*` and `?` match within one path segment, `**` spans any depth. As in `.gitignore`, a pattern without `/` (such as `examples`) matches at any depth, and one with a leading `/` or `./`, or an inner `/` (such as `/examples`, `./examples` or `web/examples`), is relative to the scan root. A trailing `/` (such as `examples/`) does not anchor the pattern; it matches directories only. |
| `--no-default-excludes` | Scan directories that are skipped by default, such as `node_modules` and `.build`. `vendor`, `target` and `bin` are among them but can hold real projects, so each one skipped gets a note. |
| `--include-dev` | Include npm dev dependencies and Swift test-only dependencies (test products, and the packages only they use when the root package's products build all of its other targets), with scope `optional`. |
| `--timestamp auto\|now` | `auto` uses `SOURCE_DATE_EPOCH`, then the git commit time (skipped with `--no-swift`), then 1970-01-01. `now` uses the clock and breaks reproducibility. |
| `--fail-on none\|incomplete\|warning` | Exit with code 1 when the scan is incomplete (`incomplete`), or when it is incomplete or reports a warning or an error (`warning`). `note:` lines, such as the caveat that SwiftPM's graph ignores build conditions, do not count. |

List the supported inputs with `martlet ecosystems`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan finished and wrote its output. |
| 1 | `--fail-on` matched. |
| 2 | The run itself failed, for example the scan root cannot be read or the output cannot be written. |
| 64 | Invalid command-line usage (160 on Windows, following swift-argument-parser). |

A lockfile that is malformed, unreadable, or in an unsupported version does not stop the scan. Martlet prints an `error:` line for it, keeps its project in the SBOM with completeness `unknown`, and exits 0. Use `--fail-on incomplete` to make that fail the run.

Martlet writes paths with `/` and NFC-normalized names. When two entries would get the same path, such as `web\package-lock.json` beside `web/package-lock.json`, it reads neither, nor anything inside one. It warns, and treats the path as one that cannot be read.

A name that would not read as a path below its directory once `\` is read as `/`, such as `..\evil`, `\`, or `.\x`, is not read either, nor anything inside it. Martlet warns and lists it as a path that cannot be read, spelling each `\` in the name as `%5C`.

### Reproducible output

Martlet sorts keys and arrays, and derives the CycloneDX serial number and SPDX identifiers from the content. Set `SOURCE_DATE_EPOCH` to pin the timestamp:

```sh
SOURCE_DATE_EPOCH=1700000000 martlet scan . -f cyclonedx -o /tmp/a
SOURCE_DATE_EPOCH=1700000000 martlet scan . -f cyclonedx -o /tmp/b
cmp /tmp/a/*.cdx.json /tmp/b/*.cdx.json
```

The CI workflow runs this comparison on the `mono` test fixture.

## Supported ecosystems

| Ecosystem | Input | purl type | Dependency graph |
|---|---|---|---|
| SwiftPM | `swift package generate-sbom` (Swift 6.4 or later), then `Package.resolved` | `swift` | Complete with Swift 6.4 and resolved dependencies. Incomplete from `Package.resolved` alone. |
| Swift in Xcode | `Package.resolved` in `*.xcodeproj` and `*.xcworkspace` | `swift` | Incomplete. Pinned packages only, no edges. |
| npm | `package-lock.json` and `npm-shrinkwrap.json` (lockfileVersion 1, 2, and 3) | `npm` | Complete. A lockfileVersion 1 file is complete only next to its `package.json`. |

For npm, Martlet reads the declared license and the integrity hash from the lockfile. When a directory has both files, Martlet reads only `npm-shrinkwrap.json`, as npm does, and notes that it ignored `package-lock.json`.

### SwiftPM needs resolved dependencies

By default Martlet runs `swift package generate-sbom`. That command needs the dependencies on disk at the revisions `Package.resolved` pins, so run `swift package resolve` first. If `.build` is missing, or its checkouts are missing or do not match `Package.resolved`, Martlet warns and falls back to `Package.resolved`, and marks the Swift part incomplete. If `swift` is missing or older than 6.4, the same fallback applies. `--no-swift` forces it.

A local package that another package in the scan depends on by path, such as an app's `Packages/Feature`, needs no resolving of its own. When it has neither `.build` nor `Package.resolved` but the dependent's graph from Swift 6.4 is complete and lists it, Martlet gets it from that graph and prints a note instead of a warning.

### Scanning untrusted repositories

`swift package dump-package`, `generate-sbom` and `show-dependencies` evaluate `Package.swift`, and a manifest is Swift code that runs on your machine. The sandbox SwiftPM applies on macOS limits what it can do, but it is still code from the repository. For a repository you do not trust, use `--no-swift`. Martlet then reads `Package.resolved` as data and runs nothing, not even `git` for the timestamp: `--timestamp auto` uses `SOURCE_DATE_EPOCH` or else 1970-01-01.

### No network by default

Martlet makes no network requests of its own, and does not look up licenses or hashes online. For Swift it runs the local `swift` tool with `--disable-automatic-resolution`, so SwiftPM does not re-resolve, and with `--disable-experimental-prebuilts`, so it does not download prebuilt swift-syntax for macros. Martlet runs it only for a package whose `.build/workspace-state.json` it can read and whose checkouts match its `Package.resolved`: every pin checked out under `.build` at its pinned revision and its pinned version or branch, or downloaded at its pinned registry version, and every remote binary artifact the workspace state records present on disk. Before `generate-sbom` it runs `swift package dump-package`, which evaluates the root `Package.swift` without resolving or fetching, and checks that the workspace state records every remote binary target of that manifest as downloaded from the same URL and checksum. It does the same for each local (path) or edited dependency, whose manifest is not pinned. Other dependency manifests are pinned and their checkouts checked, so they cannot add one. If any check fails, it reads `Package.resolved` instead and warns.

One gap remains. Martlet does not compare a `Package.resolved` that the scan skips or cannot read. `--no-swift` rules out network access entirely.

### Where license files are read

Martlet reads license files from dependencies already on disk and never downloads them. A Swift package's dependency is read from `<package>/.build/checkouts/<name>` only when `.build/workspace-state.json` records that checkout at the revision `Package.resolved` pins and the checkout's `.git/HEAD` is a detached HEAD at that same commit. A stale checkout, a branch HEAD (`ref: ...`) or a `.git` file (a linked worktree) is not read, so an old version's license is never attached to the pinned one.

Xcode keeps package checkouts outside the repository, in DerivedData, so for an Xcode project Martlet reads them only from a directory you name with `--source-packages`. It does not search DerivedData, which can hold stale copies. Pass the directory that holds `checkouts/` and `workspace-state.json`; the same revision and `.git/HEAD` checks apply. Resolving into a known directory outside the scanned tree makes this repeatable (inside it, the scan would also catalog the checkouts as projects):

```sh
xcodebuild -resolvePackageDependencies -project App.xcodeproj -clonedSourcePackagesDirPath ../SourcePackages
martlet scan . --source-packages ../SourcePackages
```

`--source-packages` only reads files, so it works with `--no-swift`.

A license file names a license only when its whole text matches exactly one bundled SPDX template. Case, punctuation, whitespace, SPDX's equivalent words and the copyright lines before the text are ignored. Two kinds of text cannot name a single license:

- GPL, LGPL and AGPL texts conclude nothing. The `-only` and `-or-later` variants share the license text; the choice is made in each source file's notice.
- An MPL-2.0 text concludes `MPL-2.0`. `MPL-2.0-no-copyleft-exception` has the same text, and its marker ("Incompatible With Secondary Licenses") sits in the source notices, so it is not bundled. A package that uses it is reported as `MPL-2.0`.

### purl notes

- Git dependencies become `pkg:swift/<host>/<owner>/<repo>@<version>`. The `.git` suffix and trailing slashes are removed and the case is kept. A non-default port stays with the host, as in `pkg:swift/git.example.com:8443/team/repo`, because it names a different server.
- SwiftPM products are child components of their package and have no purl. Match vulnerabilities against the package purl.
- Dependencies from a Swift package registry (SE-0292) use `pkg:swift/<scope>/<name>`. The purl-spec does not define this form, so it is unverified.
- Local path dependencies and the root package have no purl. They carry a `file:` identifier only. A local package outside the scan root is skipped with a warning and the section is marked incomplete, because its identifier would depend on where the repository is checked out.
- npm packages installed from git or a `file:` path have no purl, because a registry purl `pkg:npm/<name>@<version>` would name different code and invite false vulnerability matches. They carry a `file:` identifier for their install location (for example `file:node_modules/lib`), and git sources record the repository and commit as a VCS reference. An http(s) `resolved` URL is a registry install, and gets `pkg:npm/<name>@<version>`, when its path has the registry tarball shape (`/-/`, as on the public registry and most private ones) or it comes from GitHub Packages (`npm.pkg.github.com`). Any other tarball URL may hold any code, so it is treated like a `file:` source. A lockfileVersion 1 file records git, file and tarball sources in place of the version, so there such components have no version. npm workspace members are local code too: they have no purl and carry a `file:` identifier for their directory. Only the members that the root `workspaces` globs declare are project code, whose dependencies count as direct. Any other directory a `file:` dependency links to is an ordinary local package with a `file:` identifier for its directory, and one outside the scan root is skipped with a warning and the section is marked incomplete.

## Roadmap

These ecosystems are planned and not yet implemented.

- CocoaPods (`Podfile.lock`)
- Carthage (`Cartfile.resolved`)
- Yarn, pnpm, and Bun lockfiles
- Go (`go.mod`, `go.sum`)
- Rust (`Cargo.lock`)
- Gradle and Maven
- RubyGems (`Gemfile.lock`)
- GitHub Actions workflows
- NuGet
- Dart and Flutter (`pubspec.lock`)
- Python (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`)
- PHP (`composer.lock`)
- Elixir (`mix.lock`)
- C and C++ (`vcpkg.json`, `conan.lock`)
- Container `FROM` references in Dockerfiles

Planned features:

- CycloneDX 1.5 and 1.7, and SPDX 3.0.1
- License detection from local checkouts
- `--split` for one SBOM per project
- `--swift-build` to include build conditions

## Validation

The CI workflow in `.github/workflows/ci.yml` runs these checks on the generated output of a test fixture:

- `cyclonedx validate` from [cyclonedx-cli](https://github.com/CycloneDX/cyclonedx-cli) against CycloneDX 1.6.
- `pyspdxtools` from [spdx-tools](https://github.com/spdx/tools-python) against SPDX 2.3.
- [Grype](https://github.com/anchore/grype) scans the generated CycloneDX file and must report the known vulnerability in `lodash@4.17.20`.

Martlet does not scan for vulnerabilities itself. Pass its output to Grype, osv-scanner, or Dependency-Track.
