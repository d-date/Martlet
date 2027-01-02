# Martlet

Martlet is a command-line tool that writes a software bill of materials (SBOM) for a whole repository. It is written in Swift and builds to one binary.

Swift projects rarely stop at SwiftPM. An iOS app often ships with an Android app, a server-side Swift service with an npm front end. Martlet scans a directory, merges what it finds into one inventory, and writes CycloneDX or SPDX JSON.

It reads SwiftPM, Xcode-resolved Swift packages, npm (`package-lock.json` and `npm-shrinkwrap.json`), Gradle (`gradle.lockfile`), NuGet (`packages.lock.json`) and Go (`go.mod`). It writes CycloneDX 1.5, 1.6 and 1.7, SPDX 2.3 and 3.0.1, a [CBOM](#cbom) of the cryptography in the source, and a [GitHub Dependency Graph](#github-dependency-graph) snapshot. It concludes dependency licenses from the license files already on disk, and takes the licenses Maven dependencies declare from the POMs in Gradle's cache, offline. The [roadmap](#roadmap) lists the rest.

## Why use Martlet

1. **Swift is the best-covered ecosystem.** Martlet takes the Swift dependency graph from SwiftPM itself instead of guessing it from a lockfile. It then normalizes the purls.
2. **One tool for the whole repository.** A scan of a monorepo merges Swift, npm, Gradle, NuGet and Go into one SBOM.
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

The graph for Xcode projects is still flat. See [what Martlet ships today](#supported-ecosystems).

Sources:

- syft: <https://oss.anchore.com/docs/capabilities/swift/>, [anchore/syft#5615](https://github.com/anchore/syft/issues/5615)
- Trivy: <https://trivy.dev/latest/docs/coverage/language/swift/>, [aquasecurity/trivy#11608](https://github.com/aquasecurity/trivy/issues/11608)
- cdxgen: [cdxgen/cdxgen#921](https://github.com/cdxgen/cdxgen/issues/921)
- sbom-tool: <https://github.com/microsoft/sbom-tool>
- purl type definition: <https://github.com/package-url/purl-spec/blob/main/types/swift-definition.json>

## Install

[Releases](https://github.com/d-date/Martlet/releases) carry prebuilt binaries for Linux x86_64 and macOS arm64, with a `SHA256SUMS` file. The Linux binary has the Swift runtime linked in, so it needs no Swift toolchain:

```sh
version=v0.1.0
platform=linux-x86_64 # or macos-arm64
curl -sSfLO "https://github.com/d-date/Martlet/releases/download/$version/martlet-$version-$platform.tar.gz" &&
  curl -sSfLO "https://github.com/d-date/Martlet/releases/download/$version/SHA256SUMS" &&
  grep " martlet-$version-$platform.tar.gz\$" SHA256SUMS > martlet.sha256 &&
  sha256sum -c martlet.sha256 &&
  tar -xzf "martlet-$version-$platform.tar.gz" &&
  ./martlet --version
```

Each step runs only if the one before succeeded, so a missing or wrong checksum stops before the archive is extracted.

On a macOS without `sha256sum`, use `shasum -a 256 -c martlet.sha256`.

To build from source, use a Swift 6.4 toolchain:

```sh
git clone https://github.com/d-date/Martlet.git
cd Martlet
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

| `-f` | Format | File |
|---|---|---|
| `cyclonedx`, `cyclonedx@1.6` | CycloneDX 1.6 | `<name>.cdx.json` |
| `cyclonedx@1.5` | CycloneDX 1.5 | `<name>.cdx.json` |
| `cyclonedx@1.7` | CycloneDX 1.7 | `<name>.cdx.json` |
| `spdx`, `spdx@2.3` | SPDX 2.3 | `<name>.spdx.json` |
| `spdx@3.0.1` | SPDX 3.0.1 | `<name>.spdx3.json` |
| `github` | GitHub Dependency Graph snapshot | `<name>.github.json` |
| `cbom` | CycloneDX 1.6 CBOM | `<name>.cbom.json` |

Every CycloneDX version uses the same file name, so a run takes only one of them. Run Martlet again for a second version. CycloneDX 1.7 has the same content as 1.6. CycloneDX 1.5 has no `acknowledgement` field, so it cannot say whether a license was declared by the package or concluded from its license file. SPDX 3.0.1 leaves out a license it does not know, which is how SPDX 3 says NOASSERTION. Each project's `dependsOn` relationship carries how complete its graph is. A project that is not complete and lists no dependency points at `NoAssertionElement`.

### One SBOM per project

`--split` writes one SBOM per project instead of one for the whole repository:

```sh
martlet scan path/to/repo --split -f cyclonedx -o out
```

A monorepo with `server/`, `ios/` and `web/` gives `server.cdx.json`, `ios.cdx.json` and `web.cdx.json`. Each SBOM holds only its project, so it does not change when another project does. The file name is the project's path with `/` replaced by `-` and any character outside `A-Z`, `a-z`, `0-9`, `.`, `_` and `-` replaced by `_`. A project at the scan root is `root`. When two names are the same ignoring case, as for `apps/web` and `apps-web`, each gets `-` and the first 8 hex digits of the SHA-256 of its path. `--name` names only the scan root's project. A package dropped because another package's complete graph already lists it (see [SwiftPM needs resolved dependencies](#swiftpm-needs-resolved-dependencies)) gets no file of its own. `--split` cannot be combined with `--stdout`. `--fail-on` looks at every project. A tree with no project gives no file and a warning, so `--fail-on warning` fails the run.

Other options:

| Option | Effect |
|---|---|
| `--no-swift` | Do not run `swift`. Read `Package.resolved` files instead. |
| `--exclude GLOB` | Skip matching paths. Repeatable. `*` and `?` match within one path segment, `**` spans any depth. As in `.gitignore`, a pattern without `/` (such as `examples`) matches at any depth, and one with a leading `/` or `./`, or an inner `/` (such as `/examples`, `./examples` or `web/examples`), is relative to the scan root. A trailing `/` (such as `examples/`) does not anchor the pattern; it matches directories only. |
| `--no-default-excludes` | Scan directories that are skipped by default, such as `node_modules` and `.build`, and any directory that directly holds SwiftPM's `workspace-state.json` or a valid `CACHEDIR.TAG` (build or cache output under a custom name, such as `.build-linux`). `vendor`, `target` and `bin` are among them but can hold real projects, so each one skipped gets a note. |
| `--include-dev` | Include npm dev dependencies and Swift test-only dependencies (test products, and the packages only they use when the root package's products build all of its other targets), with scope `optional`. |
| `--timestamp auto\|now` | `auto` uses `SOURCE_DATE_EPOCH`, then the git commit time (skipped with `--no-swift`), then 1970-01-01. `now` uses the clock and breaks reproducibility. |
| `--split` | Write one SBOM per project. See [One SBOM per project](#one-sbom-per-project). |
| `--source-packages DIR` | Read the license files of an Xcode project's packages from this SourcePackages directory. See [Where license files are read](#where-license-files-are-read). |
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

The CI workflow runs this comparison on the test fixtures in every format, with and without `--split`.

## Supported ecosystems

| Ecosystem | Input | purl type | Dependency graph |
|---|---|---|---|
| SwiftPM | `swift package generate-sbom` (Swift 6.4 or later), then `Package.resolved` | `swift` | Complete with Swift 6.4 and resolved dependencies. Incomplete from `Package.resolved` alone. |
| Swift in Xcode | `Package.resolved` in `*.xcodeproj` and `*.xcworkspace` | `swift` | Incomplete. Pinned packages only, no edges. |
| npm | `package-lock.json` and `npm-shrinkwrap.json` (lockfileVersion 1, 2, and 3) | `npm` | Complete. A lockfileVersion 1 file is complete only next to its `package.json`. |
| Gradle | `gradle.lockfile` ([dependency locking](https://docs.gradle.org/current/userguide/dependency_locking.html)) | `maven` | Incomplete. Locked versions only, no edges. A dependency used only by test configurations is optional. |
| NuGet | `packages.lock.json` | `nuget` | Complete. All target frameworks and runtime identifiers are merged. |
| Go | `go.mod` | `golang` | Incomplete. Required modules only, no edges. `// indirect` modules are not roots. `replace` is applied. |

For npm, Martlet reads the declared license and the integrity hash from the lockfile. When a directory has both files, Martlet reads only `npm-shrinkwrap.json`, as npm does, and notes that it ignored `package-lock.json`. For NuGet, it reads the content hash from the lockfile and the license from each package's nuspec; see [Where license files are read](#where-license-files-are-read).

For Gradle, Martlet reads the declared license from the POMs in Gradle's cache. See [Maven POMs in the Gradle cache](#maven-poms-in-the-gradle-cache).

### SwiftPM needs resolved dependencies

By default Martlet runs `swift package generate-sbom`. That command needs the dependencies on disk at the revisions `Package.resolved` pins, so run `swift package resolve` first. If `.build` is missing, or its checkouts are missing or do not match `Package.resolved`, Martlet warns and falls back to `Package.resolved`, and marks the Swift part incomplete. If `swift` is missing or older than 6.4, the same fallback applies. `--no-swift` forces it.

A local package that another package in the scan depends on by path, such as an app's `Packages/Feature`, needs no resolving of its own. When it has neither `.build` nor `Package.resolved` but the dependent's graph from Swift 6.4 is complete and lists it, Martlet gets it from that graph and prints a note instead of a warning.

### Scanning untrusted repositories

`swift package dump-package`, `generate-sbom` and `show-dependencies` evaluate `Package.swift`, and a manifest is Swift code that runs on your machine. The sandbox SwiftPM applies on macOS limits what it can do, but it is still code from the repository. For a repository you do not trust, use `--no-swift`. Martlet then reads `Package.resolved` as data and runs nothing, not even `git` for the timestamp: `--timestamp auto` uses `SOURCE_DATE_EPOCH` or else 1970-01-01.

### No network by default

Martlet makes no network requests of its own, and does not look up licenses or hashes online. For Swift it runs the local `swift` tool with `--disable-automatic-resolution`, so SwiftPM does not re-resolve, and with `--disable-experimental-prebuilts`, so it does not download prebuilt swift-syntax for macros. Martlet runs it only for a package whose `.build/workspace-state.json` it can read and whose checkouts match its `Package.resolved`: every pin checked out under `.build` at its pinned revision and its pinned version or branch, or downloaded at its pinned registry version, and every remote binary artifact the workspace state records present on disk. Before `generate-sbom` it runs `swift package dump-package`, which evaluates the root `Package.swift` without resolving or fetching, and checks that the workspace state records every remote binary target of that manifest as downloaded from the same URL and checksum. It does the same for each local (path) or edited dependency, whose manifest is not pinned. Other dependency manifests are pinned and their checkouts checked, so they cannot add one. If any check fails, it reads `Package.resolved` instead and warns.

One gap remains. Martlet does not compare a `Package.resolved` that the scan skips or cannot read. `--no-swift` rules out network access entirely.

### Where license files are read

Martlet reads license files from dependencies already on disk and never downloads them. An npm package is read from where the lockfile says npm installed it, such as `node_modules/lodash` next to the lockfile, when that directory exists. A Swift package's dependency is read from `<package>/.build/checkouts/<name>` only when `.build/workspace-state.json` records that checkout at the revision `Package.resolved` pins and the checkout's `.git/HEAD` is a detached HEAD at that same commit. A stale checkout, a branch HEAD (`ref: ...`) or a `.git` file (a linked worktree) is not read, so an old version's license is never attached to the pinned one.

Xcode keeps package checkouts outside the repository, in DerivedData, so for an Xcode project Martlet reads them only from a directory you name with `--source-packages`. It does not search DerivedData, which can hold stale copies. Pass the directory that holds `checkouts/` and `workspace-state.json`; the same revision and `.git/HEAD` checks apply. Resolving into a known directory outside the scanned tree makes this repeatable (inside it, the scan would also catalog the checkouts as projects):

```sh
xcodebuild -resolvePackageDependencies -project App.xcodeproj -clonedSourcePackagesDirPath ../SourcePackages
martlet scan . --source-packages ../SourcePackages
```

`--source-packages` only reads files, so it works with `--no-swift`.

A NuGet package is read from NuGet's global packages folder, `NUGET_PACKAGES` or else `~/.nuget/packages`, at `<id>/<version>` with both lowercased, where restore extracts it. Martlet reads it only when that directory's `.nupkg.metadata` records the content hash that `packages.lock.json` pins, so a different package under the same version is never read. A version that the lock file pins at two content hashes, for two target frameworks, is not read either. The package's `<id>.nuspec` says where its license is:

- `<license type="expression">` is the license the package declares.
- The file named by `<license type="file">` concludes a license when it matches a bundled template, as below. No other file in the package is read.
- A package with only `<licenseUrl>` gets no license, because NuGet deprecated that element.

Martlet does not read a package directory that is a symlink or cannot be read. It does not read a `.nupkg.metadata`, nuspec or license file that is a symlink, is not a regular file, or is larger than 1 MiB, or a license file outside the package's directory, such as an absolute path. For each of these, and for a content hash that does not match, it prints a `note:` and the package gets no license. A package that is not in the folder gets no note. If restore writes elsewhere (`globalPackagesFolder` in `nuget.config`, or `RestorePackagesPath`), set `NUGET_PACKAGES` to that directory.

A license file names a license only when its whole text matches exactly one bundled SPDX template. Case, punctuation, whitespace, SPDX's equivalent words and the copyright lines before the text are ignored. Two kinds of text cannot name a single license:

- GPL, LGPL and AGPL texts conclude nothing. The `-only` and `-or-later` variants share the license text; the choice is made in each source file's notice.
- An MPL-2.0 text concludes `MPL-2.0`. `MPL-2.0-no-copyleft-exception` has the same text, and its marker ("Incompatible With Secondary Licenses") sits in the source notices, so it is not bundled. A package that uses it is reported as `MPL-2.0`.

For npm and Swift packages, Martlet reads the files directly in the package's directory whose name, ignoring case and an extension of `.txt`, `.md`, `.markdown` or `.rst`, is `license`, `licence`, `copying` or `unlicense`, or starts with `license-` or `licence-`. It concludes a license only when every such file matches the same one. A package with `LICENSE-MIT` and `LICENSE-APACHE` concludes nothing, because Martlet does not guess whether the two combine with AND or OR. Martlet does not read a license file that is a symlink, is not a regular file, or is larger than 1 MiB. It prints a `note:` for that file, and the package concludes nothing. It does not follow a symlink to a package directory, or to any directory above it, either. A package without a matching file concludes nothing and gets no note. When two installs of the same package version, in different projects, conclude different licenses, the SBOM concludes neither and prints a `note:`. A license that is not concluded stays as the package declared it, or as NOASSERTION.

Copies of one package version whose lockfiles record different content hashes, such as an npm `integrity` or a NuGet `contentHash`, are different packages. The SBOM gives that version no license, declared or concluded.

A concluded license appears in CycloneDX 1.6 and 1.7 with `"acknowledgement": "concluded"`, in SPDX 2.3 as `licenseConcluded`, and in SPDX 3.0.1 as a `hasConcludedLicense` relationship.

#### Maven POMs in the Gradle cache

A Maven dependency from `gradle.lockfile` has no package directory in the repository, so Martlet reads the license its POM declares. Gradle stores each POM it resolves under its user home: `GRADLE_USER_HOME` when that is set and not empty, otherwise `~/.gradle`. The path is `caches/modules-2/files-2.1/<group>/<artifact>/<version>/<sha1>/<artifact>-<version>.pom`. Each POM sits under its exact version and the SHA-1 of its contents, so a cached copy cannot belong to another version. That is why Martlet reads this cache without being told to, but not DerivedData. Martlet never downloads a POM, so resolve the dependencies before scanning, for example with `./gradlew dependencies`. If a group, artifact or version is not a single ASCII path segment (`..`, or one containing `/`, `\`, `:` or a non-ASCII character), Martlet does not look it up.

A `<license>` entry names an SPDX license in these cases:

- Its `<name>` is an SPDX license ID, in any case.
- Its `<name>` is the full name of exactly one license on the bundled list, such as `MIT License`.
- Its `<url>` is a see-also URL of exactly one license on that list. Before comparing, Martlet ignores case, the `http://` or `https://` scheme, a leading `www.`, and, in a URL without a query or fragment, trailing slashes and one trailing `.txt`, `.html`, `.htm` or `.php` in the path. So `http://www.apache.org/licenses/LICENSE-2.0.txt` names `Apache-2.0`.

Deprecated licenses match only by ID, not by full name or URL. A URL that two licenses share names neither. Nor does a URL of a license that has an `-only` and an `-or-later` form, such as GNU's GPL-2.0 text: both forms share that text, and the choice is made in each source file's notice. Other free text, such as `The Apache Software License, Version 2.0` or `New BSD License`, names nothing on its own. If the name and the URL name different licenses, the entry names neither.

When only the URL names a license, a name must not say more than that license's SPDX name or ID. Martlet compares the words of each. It ignores case and punctuation other than `+`, the words `the`, `software`, `license`, `licence`, `version` and `v`, and a `.0` at the end of a number. So `The Apache Software License, Version 2.0` with the Apache URL is `Apache-2.0`, because its words are those of `Apache-2.0`. But two names name nothing:

- `Apache 2.0 with Commons Clause` with the Apache URL.
- `CDDL+GPL License` with the GlassFish page that SPDX lists for CDDL-1.1.
- `MPL 2.0+` with the MPL 2.0 URL, because the `+` also allows later versions.

An entry with a URL and no name is read from the URL alone.

The POM declares a license only when every entry names the same one. Maven's model reference says a user may pick any one of several listed licenses. But POMs also list one license per part of the code: `androidx.camera:camera-core` lists Apache-2.0 and BSD-3-Clause this way. So Martlet joins several licenses with neither OR nor AND.

A POM without `<license>` entries takes its parent's, as Maven does. Martlet looks up the `<parent>` by its `groupId`, `artifactId` and `version` in the same cache, and continues up the chain if the parent lists none. A POM's own entries replace its parent's. When the cache holds several copies of one POM, the license is declared only when every copy declares it. If two copies declare different licenses, Martlet also prints a `note:`.

A POM or parent that is missing from the cache adds nothing. Each entry in the version directory counts as a copy. Martlet prints a `note:` for a copy it cannot read, and that copy declares nothing. A copy cannot be read when the entry is a symlink, is not a directory, or is not a single ASCII path segment, as Gradle's SHA-1 names are. It also cannot be read when its POM is a symlink, is not a regular file, is larger than 1 MiB, is not UTF-8, declares an encoding other than UTF-8, US-ASCII or ISO-8859-1, is not well-formed XML with a `<project>` root, or has a DOCTYPE.

The POM's license is declared, not concluded. It appears in CycloneDX as an `expression` with no `acknowledgement`, in SPDX 2.3 as `licenseDeclared`, and in SPDX 3.0.1 as a `hasDeclaredLicense` relationship.

### Bundled SPDX data

Martlet carries the SPDX License List 3.27.0: every license and exception ID, used to check license expressions; each license's name and see-also URLs, used to read POM licenses; and the templates of 59 common licenses and 5 exceptions, used to match license files. A license file outside that list concludes nothing. The data comes from the `v3.27.0` tag of [spdx/license-list-data](https://github.com/spdx/license-list-data) and the equivalent words from the same tag of [spdx/license-list-XML](https://github.com/spdx/license-list-XML). `scripts/generate-spdx-license-list.swift` downloads both, checks their SHA-256, and writes `Sources/MartletLicenses/`. To bundle another license, add its ID to the script's `curatedLicenseIDs` and run it again.

Neither repository carries a LICENSE file. The IDs and metadata are widely treated as published by SPDX under CC0-1.0, but we found no primary statement of that. The copyright in each license and exception text belongs to its authors.

### purl notes

- Git dependencies become `pkg:swift/<host>/<owner>/<repo>@<version>`. The `.git` suffix and trailing slashes are removed and the case is kept. A non-default port stays with the host, as in `pkg:swift/git.example.com:8443/team/repo`, because it names a different server.
- SwiftPM products are child components of their package and have no purl. Match vulnerabilities against the package purl.
- Dependencies from a Swift package registry (SE-0292) use `pkg:swift/<scope>/<name>`. The purl-spec does not define this form, so it is unverified.
- Local path dependencies and the root package have no purl. They carry a `file:` identifier only. A local package outside the scan root is skipped with a warning and the section is marked incomplete, because its identifier would depend on where the repository is checked out.
- npm packages installed from git or a `file:` path have no purl, because a registry purl `pkg:npm/<name>@<version>` would name different code and invite false vulnerability matches. They carry a `file:` identifier for their install location (for example `file:node_modules/lib`), and git sources record the repository and commit as a VCS reference. An http(s) `resolved` URL is a registry install, and gets `pkg:npm/<name>@<version>`, when its path has the registry tarball shape (`/-/`, as on the public registry and most private ones) or it comes from GitHub Packages (`npm.pkg.github.com`). Any other tarball URL may hold any code, so it is treated like a `file:` source. A lockfileVersion 1 file records git, file and tarball sources in place of the version, so there such components have no version. npm workspace members are local code too: they have no purl and carry a `file:` identifier for their directory. Only the members that the root `workspaces` globs declare are project code, whose dependencies count as direct. Any other directory a `file:` dependency links to is an ordinary local package with a `file:` identifier for its directory, and one outside the scan root is skipped with a warning and the section is marked incomplete.

## GitHub Dependency Graph

Pass `-f github` to write a [GitHub Dependency Graph snapshot](https://docs.github.com/en/rest/dependency-graph/dependency-submission) instead of an SBOM:

```sh
martlet scan . --no-swift -f github -o out/
```

The file is `<name>.github.json`. It contains one manifest entry per lock file (one per `Inventory.Section`), keyed by the lock file's path. Each entry lists its resolved packages, keyed by their full package URL, with `scope` (`runtime` or `development`), and with `relationship` (`direct` or `indirect`) for a lock file whose dependency graph is complete. First-party components without a package URL are omitted.

The snapshot omits `sha`, `ref`, and `job`; those values are only known at workflow-run time. The workflow sets them with `jq` before calling the submission API. Pass them as `--arg` values from the environment, not by writing `${{ github.ref }}` into the script, since a branch name could otherwise break out of the quoting:

```yaml
- name: Submit dependency snapshot
  env:
    GH_TOKEN: ${{ github.token }}
  run: |
    jq --arg sha "$GITHUB_SHA" --arg ref "$GITHUB_REF" --arg run "$GITHUB_RUN_ID" \
      '.sha = $sha | .ref = $ref | .job = {id: $run, correlator: "martlet"}' out/repo.github.json \
      | gh api --method POST "repos/$GITHUB_REPOSITORY/dependency-graph/snapshots" --input -
```

The job needs `contents: write`.

## CBOM

Pass `-f cbom` to write a CycloneDX 1.6 CBOM alongside the SBOM.

```sh
martlet scan . --no-swift -f cbom -o out/
```

The CBOM is written to `<name>.cbom.json` in the output directory. It is a CycloneDX 1.6 document with `specVersion: "1.6"` and `components` of type `cryptographic-asset` and `library`/`framework` for their providers.

With `--split`, each project gets its own `<project>.cbom.json`, holding the crypto of the files under that project (a nested project's files go to the nested project only). A file that is in no project, such as a `scripts/` directory beside no manifest, is in no CBOM: it gets a warning if it has detections, so `--fail-on warning` fails.

### What is detected

Martlet does static analysis over the walked source files:

- **Swift** (`swift` detector): CryptoKit, swift-crypto, Security and CommonCrypto API calls, matched via AST.
- **Certificates and keys** (`certificate` detector): PEM and DER files committed to the repository.
- **Go, Java, Kotlin, C#, Python, JS/TS, C, C++, Objective-C**: token-pattern rules (shipped as the `TokenCryptoDetector.all` registry; 7 language detectors covering standard crypto APIs).

Known crypto libraries in the SBOM that no asset references are included as provider components with an empty `provides` list.

### Limitations

- **Runtime-chosen algorithms**: a cipher mode resolved at runtime from configuration is not seen.
- **Key sizes elsewhere**: `AES` with the key size in a separate variable is reported as `AES`, not `AES-256`.
- **Inside dependency binaries**: crypto inside pre-built XCFrameworks or compiled libraries is out of scope.
- **Infrastructure config**: Terraform, KMS and cloud crypto configuration are not read.

### Private key warning

The `certificate` detector reports private keys committed to the repository. The finding is a `note:` diagnostic, not an error, because Martlet cannot know whether the key is a fixture or a production secret.

### Regenerating the golden file

After adding or changing detector rules, regenerate the golden file:

```sh
MARTLET_UPDATE_GOLDEN=1 swift test --filter cryptoMatchesGolden
```

## Roadmap

These ecosystems are planned and not yet implemented.

- CocoaPods (`Podfile.lock`)
- Carthage (`Cartfile.resolved`)
- Yarn, pnpm, and Bun lockfiles
- Rust (`Cargo.lock`)
- Maven (`pom.xml`), and the Gradle dependency graph beyond `gradle.lockfile`
- RubyGems (`Gemfile.lock`)
- GitHub Actions workflows
- Dart and Flutter (`pubspec.lock`)
- Python (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`)
- PHP (`composer.lock`)
- Elixir (`mix.lock`)
- C and C++ (`vcpkg.json`, `conan.lock`)
- Container `FROM` references in Dockerfiles

Planned features:

- `--swift-build` to include build conditions
- CBOM: Terraform/KMS and cloud crypto configuration
- CBOM: Rust crypto detection
- CBOM: Dart/Flutter crypto detection

## Validation

The CI workflow in `.github/workflows/ci.yml` runs these checks on the output for the test fixtures, in every format and also with `--split`:

- `cyclonedx validate` from [cyclonedx-cli](https://github.com/CycloneDX/cyclonedx-cli) against CycloneDX 1.5, 1.6 and 1.7.
- `pyspdxtools` from [spdx-tools](https://github.com/spdx/tools-python) against SPDX 2.3.
- [check-jsonschema](https://github.com/python-jsonschema/check-jsonschema) against the official [SPDX 3.0.1 JSON Schema](https://spdx.org/schema/3.0.1/spdx-json-schema.json). The schema does not hold every SPDX 3 constraint; the SHACL model is not checked.
- check-jsonschema against the request schema of GitHub's dependency submission API, for the `-f github` snapshot.
- `cyclonedx validate` against CycloneDX 1.6, for the CBOM.
- [Grype](https://github.com/anchore/grype) scans the generated CycloneDX file and must report the known vulnerability in `lodash@4.17.20`.

`swift test` also validates every golden fixture's output against the official schemas vendored in `Tests/Fixtures/schemas/` (CycloneDX 1.5, 1.6 and 1.7, SPDX 2.3 and 3.0.1, and the snapshot request), so a schema violation fails locally on every platform before CI runs.

Martlet does not scan for vulnerabilities itself. Pass its output to Grype, osv-scanner, or Dependency-Track.
