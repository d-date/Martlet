# Martlet Foundation Implementation Plan (Plan 1)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `martlet scan` で、SwiftPM（ネイティブ 6.4 統合と `Package.resolved`、Xcode の resolved）と npm（`package-lock.json`）を走査し、再現性のある CycloneDX 1.6 と SPDX 2.3 の SBOM を出せるようにする。全レイヤー（モデル → Cataloger → 統合 → Encoder → CLI → CI）を一度通す縦切り。

**Architecture:** エコシステムごとの純粋な Cataloger が `CatalogResult` を返し、`Inventory` にマージする。Swift だけは `swift` を Process で呼び、ネイティブ SBOM と `show-dependencies` を組み合わせて product 単位のグラフを作る。Encoder はフォーマット非依存の `SBOMDocument` から JSON を書く。

**Tech Stack:** Swift 6.4（Swift 6 言語モード）、Swift Testing、apple/swift-argument-parser、apple/swift-crypto（SHA-1 / SHA-256。Linux と Windows でも動く）。

**Spec:** `docs/superpowers/specs/2026-11-25-swift-sbom-design.md`

## 後続プランの範囲（このプランでは作らない）

- Plan 2: ライセンス検出（SPDX License List 同梱、テンプレート完全一致）と `.build/checkouts` からの Swift ライセンス、CycloneDX 1.5 / 1.7、SPDX 3.0.1、`--split`。
- Plan 3: JSON / YAML 系 lockfile（yarn classic / Berry、pnpm、bun、composer、NuGet、pub、GitHub Actions、Dockerfile）。Yams を導入する。
- Plan 4: TOML / 独自形式系（Cargo、uv、poetry、Pipfile、requirements、Gemfile.lock、Podfile.lock、Cartfile.resolved、mix.lock、go.mod/go.sum、vcpkg、conan）。
- Plan 5: XML とツール呼び出し系（Gradle、Maven、NuGet の props/csproj/packages.config、`--resolve go,gradle,maven,dotnet`、`--swift-build`）、静的 Linux バイナリと Windows のリリース配布。

## Global Constraints

- パッケージ名 `Martlet`、実行ファイル名 `martlet`。`// swift-tools-version: 6.2`、`platforms: [.macOS(.v13)]`、全ターゲット Swift 6 言語モード。
- Darwin 専用 API（`CryptoKit`、`NSRegularExpression` の Darwin 依存挙動など）を使わない。Foundation、swift-argument-parser、swift-crypto 以外の依存を足さない。
- コードのコメントは英語。
- 既定でネットワークに出ない。テストもネットワーク不要（fixture はすべてリポジトリに置く）。
- 分からないグラフを complete と書かない。purl-spec に反する purl を出さない。
- 同じ入力から同じバイト列を出す（`--timestamp now` を除く）。
- 既定の除外: `.git`, `.build`, `DerivedData`, `node_modules`, `Pods`, `Carthage/Checkouts`, `Carthage/Build`, `vendor`, `target`, `bin`, `.venv`, `.dart_tool`。
- 既定の形式: `cyclonedx` = 1.6、`spdx` = 2.3。このプランで受け付けるのはこの 2 つと `cyclonedx@1.6`、`spdx@2.3` だけ。それ以外は「未対応」としてエラー終了（終了コード 64）。

## Review Focus

1. **`swift` が無い、または 6.4 未満の環境**（Linux CI でよくある）: クラッシュせず `Package.resolved` にフォールバックし、警告を出し、Swift の節を incomplete にする → Task 6 のテスト `fallsBackWhenSwiftMissing`。
2. **依存を一度も解決していない SwiftPM パッケージ**（`Package.resolved` が無い）: ネイティブ統合が失敗したら、診断を出してその package を root だけの incomplete として出す。全体は失敗させない → Task 6 のテスト `nativeFailureYieldsIncompleteRootOnly`。
3. **npm の workspaces（`link: true`）と同名パッケージの多重バージョン**: リンクは実体に解決し、別バージョンは別 Component として両方残す → Task 7 のテスト `resolvesWorkspaceLinks`, `keepsMultipleVersions`。
4. **パスに空白・日本語・Windows の区切り文字**: `RelativePath` は常に `/` 区切りで保存し、出力も `/` → Task 3 のテスト `normalizesSeparatorsAndUnicode`。
5. **壊れた lockfile**（JSON 不正、未知の lockfileVersion）: その入力だけ診断付きでスキップし、終了コードは `--fail-on warning` 指定時のみ非ゼロ → Task 9 のテスト `malformedLockfileIsDiagnosedNotFatal`。

---

## File Structure

```
Package.swift
Sources/
  MartletModel/        PackageURL.swift, Component.swift, Inventory.swift, SBOMDocument.swift, RelativePath.swift
  MartletCatalogers/   Cataloger.swift (protocol + registry), FileSystem.swift, SwiftPMResolvedCataloger.swift, NPMPackageLockCataloger.swift
  MartletSwiftPM/      ToolRunner.swift, SwiftToolchain.swift, NativeSBOMReader.swift, SwiftPMIntegration.swift
  MartletEncoders/     Determinism.swift, CycloneDXEncoder.swift, SPDX23Encoder.swift, JSONOutput.swift
  Martlet/             Scanner.swift, DocumentAssembler.swift
  MartletCLI/          ScanCommand.swift, FormatSpec.swift, MartletCommand.swift
  MartletExecutable/   main.swift  (product name `martlet`; calls MartletCommand.main())
Tests/
  MartletModelTests/ MartletCatalogersTests/ MartletSwiftPMTests/ MartletEncodersTests/ MartletTests/
  Fixtures/            swiftpm/, npm/, repos/
.github/workflows/ci.yml
README.md
```

---

### Task 1: パッケージ雛形と CI

**Files:**
- Create: `Package.swift`, 各 `Sources/*/` の空でない最小ファイル, `Sources/MartletExecutable/main.swift`, `Tests/MartletModelTests/SmokeTests.swift`, `.github/workflows/ci.yml`, `.gitignore`（`.build/`, `.swiftpm/`, `out/`）

**Interfaces:**
- Produces: ターゲット依存 `MartletModel ← MartletCatalogers ← Martlet`, `MartletModel, MartletCatalogers ← MartletSwiftPM ← Martlet`, `MartletModel ← MartletEncoders ← Martlet`, `Martlet ← MartletCLI ← martlet`。`MartletSwiftPM` と `MartletEncoders` は `Crypto`（swift-crypto, from: "3.0.0"）に依存。`MartletCLI` は `ArgumentParser`（from: "1.5.0"）に依存。

- [ ] **Step 1:** `SmokeTests.swift` に `@Test func packageBuilds() { #expect(Bool(true)) }` を書き、`swift test` が通ることを確認。
- [ ] **Step 2:** `ci.yml`: push と pull_request で `macos-15`, `ubuntu-24.04`, `windows-2025` の 3 ジョブ。Swift 6.4 を入れる（macOS/Linux は `swift-actions/setup-swift` か公式 `swift:6.4` コンテナ、Windows は `compnerd/gha-setup-swift` の `swift-6.4-release`。どれを使うかは実装者が選ぶ）。各ジョブで `swift build` と `swift test`。
- [ ] **Step 3:** ローカルで `swift build && swift test` が通ることを確認。
- [ ] **Step 4:** Commit `chore: scaffold Martlet package and CI`

### Task 2: PackageURL

**Files:**
- Create: `Sources/MartletModel/PackageURL.swift`
- Test: `Tests/MartletModelTests/PackageURLTests.swift`

**Interfaces:**
- Produces:
  - `enum PurlType: String, Sendable, CaseIterable { case swift, npm }`（後続プランで case を足す）
  - `struct PackageURL: Hashable, Comparable, Sendable, CustomStringConvertible` — `init(type:namespace:name:version:qualifiers:subpath:)`、`init(parsing: String) throws(PurlError)`、`var description: String`（正準形）
  - `static func swift(gitURL: String, version: String?) -> PackageURL?` — git URL（`https://`, `ssh://`, `git@host:owner/repo`）から namespace=`host/owner…`、name=`repo` を作る。`.git` と末尾 `/` を除く。大文字小文字は保つ。host は小文字化。解釈できなければ nil。
  - `static func swiftRegistry(scope: String, name: String, version: String?) -> PackageURL`（`pkg:swift/<scope>/<name>`）
  - `static func npm(name: String, version: String?) -> PackageURL` — `@scope/name` は namespace=`@scope`（`%40scope` にエンコード）、name は小文字のまま。

- [ ] **Step 1: 失敗するテストを書く**

```swift
@Test(arguments: [
  ("https://github.com/apple/swift-log.git", "1.17.2", "pkg:swift/github.com/apple/swift-log@1.17.2"),
  ("https://github.com/Alamofire/Alamofire/", "5.4.3", "pkg:swift/github.com/Alamofire/Alamofire@5.4.3"),
  ("git@GitHub.com:pointfreeco/swift-composable-architecture.git", "1.0.0", "pkg:swift/github.com/pointfreeco/swift-composable-architecture@1.0.0"),
  ("https://gitlab.com/group/sub/repo", nil, "pkg:swift/gitlab.com/group/sub/repo"),
])
func swiftFromGitURL(url: String, version: String?, expected: String) {
  #expect(PackageURL.swift(gitURL: url, version: version)?.description == expected)
}
@Test func npmScoped() { #expect(PackageURL.npm(name: "@babel/core", version: "7.24.0").description == "pkg:npm/%40babel/core@7.24.0") }
@Test func roundTrip() throws {
  for s in ["pkg:npm/%40babel/core@7.24.0", "pkg:swift/github.com/apple/swift-log@1.17.2", "pkg:npm/foo@1.0.0?arch=x64#lib"] {
    #expect(try PackageURL(parsing: s).description == s)
  }
}
@Test func qualifiersAreSorted() {
  let p = PackageURL(type: .npm, namespace: nil, name: "a", version: "1", qualifiers: ["z": "1", "a": "2"], subpath: nil)
  #expect(p.description == "pkg:npm/a@1?a=2&z=1")
}
@Test func rejectsGarbage() { #expect(throws: PurlError.self) { try PackageURL(parsing: "npm/foo") } }
```

- [ ] **Step 2:** `swift test --filter PackageURLTests` → FAIL（未定義）。
- [ ] **Step 3:** 実装。エンコードは purl-spec の規則（namespace / name の各セグメントは percent-encode、`@` `?` `#` `/` は区切り以外ではエンコード）。
- [ ] **Step 4:** テスト PASS を確認。
- [ ] **Step 5:** Commit `feat(model): add spec-compliant PackageURL`

### Task 3: コアモデルと Inventory のマージ

**Files:**
- Create: `Sources/MartletModel/{RelativePath,Component,Inventory,SBOMDocument}.swift`
- Test: `Tests/MartletModelTests/{RelativePathTests,InventoryTests}.swift`

**Interfaces:**
- Produces:
  - `struct RelativePath: Hashable, Comparable, Sendable` — `init(_ raw: String)` は `\` を `/` に、先頭 `./` を除き、`a/../b` と `a/./b` を字句的に畳み（ルートより上に出る分は先頭の `../` として残す）、Unicode を NFC に正規化。`func appending(_ other: RelativePath) -> RelativePath`。`var string: String`、`var directory: RelativePath`（ルート直下は `RelativePath(".")`）。
  - `enum Ecosystem: String, Sendable, CaseIterable, Comparable { case swiftpm, xcode, npm }`
  - `struct ComponentID: Hashable, Comparable, Sendable { let rawValue: String }`、`static func purl(_ p: PackageURL) -> ComponentID`（= `p.description`）、`static func local(_ path: RelativePath) -> ComponentID`（= `"file:" + path.string`）、`func product(_ name: String) -> ComponentID`（= `rawValue + "#product:" + name`）
  - `enum ComponentKind: String, Sendable { case application, library, framework }`
  - `enum Scope: Int, Comparable, Sendable { case excluded = 0, optional = 1, required = 2 }`（マージでは大きい方が勝つ）
  - `struct Hash: Hashable, Comparable, Sendable { enum Algorithm: String, Sendable { case sha1 = "SHA-1", sha256 = "SHA-256", sha512 = "SHA-512" }; let algorithm: Algorithm; let hex: String }`（hex は小文字）
  - `struct LicenseInfo: Hashable, Sendable { var declared: String?; var concluded: String? }`（SPDX 式の文字列）
  - `struct VCSReference: Hashable, Sendable { let url: String; let revision: String? }`
  - `struct Component: Sendable, Equatable` — 設計書 §6.2 のフィールド（`id, purl: PackageURL?, name, version: String?, kind, scope, hashes: Set<Hash>, license: LicenseInfo?, vcs: VCSReference?, parent: ComponentID?, foundIn: Set<RelativePath>`）
  - `enum Completeness: Sendable, Equatable { case complete; case incomplete(reason: String); case unknown }`
  - `struct Diagnostic: Sendable, Equatable { enum Severity: Sendable { case warning, error }; let severity: Severity; let source: RelativePath?; let message: String }`
  - `struct CatalogResult: Sendable` — `ecosystem, source: RelativePath, roots: [ComponentID], components: [Component], edges: [ComponentID: Set<ComponentID>], completeness, diagnostics: [Diagnostic]`
  - `struct Inventory: Sendable` — `components: [ComponentID: Component]`, `edges: [ComponentID: Set<ComponentID>]`, `sections: [Section]`（`struct Section: Sendable { ecosystem; source; project: RelativePath; roots; completeness }`）、`mutating func merge(_ r: CatalogResult)`
  - `struct SBOMDocument: Sendable` — `root: Component`, `inventory: Inventory`, `diagnostics: [Diagnostic]`
- マージ規則: 同じ ID は `foundIn` と `hashes` を和集合、`scope` は max、`license` / `vcs` / `version` は nil でない方（両方あれば既存を保つ）。edges は和集合。

- [ ] **Step 1: 失敗するテスト**

```swift
@Test func normalizesSeparatorsAndUnicode() {
  #expect(RelativePath(#".\apps\日本語 App\Package.resolved"#).string == "apps/日本語 App/Package.resolved")
  #expect(RelativePath("Package.resolved").directory == RelativePath("."))
  #expect(RelativePath("App/../Lib").string == "Lib")
  #expect(RelativePath("../x").string == "../x")
}
@Test func mergeUnionsEvidenceAndKeepsStrongestScope() {
  var inv = Inventory()
  inv.merge(result(component(id: "pkg:npm/a@1", scope: .optional, foundIn: "web/package-lock.json", hash: nil)))
  inv.merge(result(component(id: "pkg:npm/a@1", scope: .required, foundIn: "api/package-lock.json", hash: Hash(algorithm: .sha512, hex: "ab"))))
  let c = inv.components[ComponentID(rawValue: "pkg:npm/a@1")]!
  #expect(c.scope == .required)
  #expect(c.foundIn == [RelativePath("web/package-lock.json"), RelativePath("api/package-lock.json")])
  #expect(c.hashes.count == 1)
  #expect(inv.sections.count == 2)
}
```
（`result` / `component` はテスト内ヘルパ。）

- [ ] **Step 2:** FAIL を確認。 **Step 3:** 実装。 **Step 4:** PASS を確認。
- [ ] **Step 5:** Commit `feat(model): add component model and inventory merge`

### Task 4: FileSystem、走査、Cataloger レジストリ

**Files:**
- Create: `Sources/MartletCatalogers/{FileSystem,Cataloger}.swift`
- Test: `Tests/MartletCatalogersTests/DiscoveryTests.swift`

**Interfaces:**
- Produces:
  - `protocol ReadOnlyFileSystem: Sendable { func read(_ p: RelativePath) throws -> Data; func exists(_ p: RelativePath) -> Bool; func walk(excluding: ExcludeRules) throws -> [RelativePath] }`（walk はソート済みのファイル一覧を返す。除外ディレクトリには降りない。シンボリックリンクはたどらない）
  - `struct LocalFileSystem: ReadOnlyFileSystem { init(root: URL) }`、`struct InMemoryFileSystem: ReadOnlyFileSystem { init(_ files: [String: String]) }`
  - `struct ExcludeRules: Sendable { static let defaults: ExcludeRules; init(directoryNames: Set<String>, globs: [String]) }` — ディレクトリ名一致（Global Constraints の一覧）と、`--exclude` の glob（`*`, `**`, `?` のみ対応）。`Carthage/Checkouts` のような 2 段の名前は末尾一致で判定。
  - `struct InputFile: Sendable { let path: RelativePath; let data: Data }`
  - `protocol Cataloger: Sendable { var ecosystem: Ecosystem { get }; func accepts(_ path: RelativePath) -> Bool; func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult }`
  - `enum CatalogerRegistry { static let all: [any Cataloger] }`（Task 5, 7 で要素を足す）、`static func catalogers(for path: RelativePath, enabled: Set<Ecosystem>) -> [any Cataloger]`

- [ ] **Step 1: 失敗するテスト**

```swift
@Test func walkSkipsDefaultExcludes() throws {
  let fs = InMemoryFileSystem([
    "Package.resolved": "{}", ".build/checkouts/x/Package.resolved": "{}",
    "web/node_modules/a/package-lock.json": "{}", "web/package-lock.json": "{}",
    "ios/Carthage/Checkouts/y/Cartfile.resolved": "", "ios/Pods/Manifest.lock": "",
  ])
  #expect(try fs.walk(excluding: .defaults).map(\.string) == ["Package.resolved", "web/package-lock.json"])
}
@Test func userGlobExcludes() throws {
  let fs = InMemoryFileSystem(["a/package-lock.json": "{}", "examples/b/package-lock.json": "{}"])
  let rules = ExcludeRules(directoryNames: ExcludeRules.defaults.directoryNames, globs: ["examples/**"])
  #expect(try fs.walk(excluding: rules).map(\.string) == ["a/package-lock.json"])
}
```
`LocalFileSystem` も同じテストを一時ディレクトリで 1 本回す（`walkSkipsDefaultExcludesOnDisk`）。

- [ ] **Step 2–4:** FAIL → 実装 → PASS。
- [ ] **Step 5:** Commit `feat(catalogers): add file discovery and cataloger registry`

### Task 5: SwiftPM の resolved Cataloger（パッケージと Xcode）

**Files:**
- Create: `Sources/MartletCatalogers/SwiftPMResolvedCataloger.swift`
- Fixtures: `Tests/Fixtures/swiftpm/resolved-v1.json`, `resolved-v2.json`, `resolved-v3.json`（v3 は Task 1 時点の実物: 上の spike の `sample/Package.resolved` と同じ形。v1 と v2 は公開 OSS から採取して出典をファイル先頭ではなく `Tests/Fixtures/SOURCES.md` に記す）
- Test: `Tests/MartletCatalogersTests/SwiftPMResolvedCatalogerTests.swift`

**Interfaces:**
- Produces: `struct SwiftPMResolvedCataloger: Cataloger` — `accepts` は basename が `Package.resolved` のもの。パスに `.xcodeproj/` か `.xcworkspace/` を含めば `ecosystem = .xcode`、それ以外 `.swiftpm`（`ecosystem` はインスタンスごとではなく結果ごとに決まるので、`catalog` が返す `CatalogResult.ecosystem` で区別する。プロトコルの `ecosystem` は `.swiftpm`）。
- 規則:
  - v1: `object.pins[]` の `repositoryURL`、`state.version ?? state.revision`。v2/v3: `pins[]` の `kind`, `location`, `state`。
  - `remoteSourceControl` / `localSourceControl` → `PackageURL.swift(gitURL:)`、vcs = `VCSReference(url: location, revision: state.revision)`。`registry` → `swiftRegistry(scope:name:)`（identity `scope.name` を分割）。
  - Component は kind `.library`、scope `.required`、hash なし。
  - roots: プロジェクトの root Component は作らない（DocumentAssembler が作る）。`roots` = 全 pin の ID。edges は空。
  - completeness: `.incomplete(reason: "Package.resolved has no dependency graph")`。
  - Xcode の場合: `foundIn` は resolved のパス。プロジェクトのディレクトリは `.xcodeproj` の親（`RelativePath` で `X.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved` → `.`）。これを `CatalogResult.source` から導けるよう、`static func projectDirectory(of: RelativePath) -> RelativePath` を公開する。

- [ ] **Step 1: 失敗するテスト** — v1/v2/v3 それぞれで purl 一覧が期待値と一致（v3 は `["pkg:swift/github.com/apple/swift-argument-parser@1.8.2", "pkg:swift/github.com/apple/swift-log@1.17.2"]`）、completeness が incomplete、`projectDirectory(of: "ios/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved") == "ios"`、branch だけの pin は version が revision になること（`branchPinUsesRevision`）、未知の version（`"version": 4`）で `CatalogerError.unsupportedFormat` を投げること。
- [ ] **Step 2–4:** FAIL → 実装（レジストリに登録）→ PASS。
- [ ] **Step 5:** Commit `feat(catalogers): read Package.resolved v1-v3 including Xcode projects`

### Task 6: SwiftPM ネイティブ統合

**Files:**
- Create: `Sources/MartletSwiftPM/{ToolRunner,SwiftToolchain,NativeSBOMReader,SwiftPMIntegration}.swift`
- Fixtures: `Tests/Fixtures/swiftpm/native-sample.cdx.json`（spike の `sample` の generate-sbom 出力）, `show-deps-sample.json`（同 `show-dependencies --format json`。絶対パスは `/FIXTURE` に置換）, `Tests/Fixtures/swiftpm/pathdep/{App,Lib}`（spike の path 依存パッケージ。統合テスト用、ネットワーク不要）
- Test: `Tests/MartletSwiftPMTests/{NativeSBOMReaderTests,SwiftPMIntegrationTests}.swift`

**Interfaces:**
- Consumes: Task 3 のモデル、Task 5 の `SwiftPMResolvedCataloger`（フォールバック用）
- Produces:
  - `protocol ToolRunner: Sendable { func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput }`、`struct ToolOutput { let status: Int32; let stdout: Data; let stderr: Data }`、`struct ProcessToolRunner: ToolRunner`（`PATH` から実行ファイルを探す。Windows では `.exe` を補う）
  - `struct SwiftToolchain { static func detect(runner: some ToolRunner) async -> SwiftVersion? }`（`swift --version` の `Swift version X.Y(.Z)` を読む）、`struct SwiftVersion: Comparable`
  - `enum NativeSBOMReader { static func read(cyclonedx: Data, showDependencies: Data, resolved: Data?, packageDirectory: RelativePath, scanRoot: String) throws -> CatalogResult }`（`scanRoot` は show-dependencies の絶対パスを走査ルートからの相対パスに直すための絶対パス）
  - `struct SwiftPMIntegration { init(runner: some ToolRunner, root: URL); func catalog(packageDirectory: RelativePath) async -> CatalogResult }` — 6.4 以上なら `swift package --package-path <dir> generate-sbom --sbom-spec cyclonedx --sbom-output-dir <tmp>` と `swift package --package-path <dir> show-dependencies --format json` を実行。失敗時のフォールバックは下記。
- 読み込み規則（NativeSBOMReader）:
  - `show-dependencies` を再帰的にたどり、identity → (url, path, version) の表を作る。
  - native の component のうち `swift-entity=swift-package` を package、`swift-product` を product とする。bom-ref の `:` より前が identity。
  - package の purl は表の url から `PackageURL.swift(gitURL:version:)`。url がローカルパス（`/` や `C:\` で始まる、`file://`）のものは purl なしで `ComponentID.local(走査ルートからの相対パス)`。ルート package は `ComponentID.local(packageDirectory)`。こうすると、同じディレクトリを別プロジェクトとして走査したときに ID が一致する。version は表の version（`unspecified` は nil）。vcs の revision は `Package.resolved` から identity で引く。
  - product は `parent = package の ID`、`id = package の ID.product(名前)`、purl なし。kind は native の type（`application` / `library`）をそのまま使う。
  - native の dependencies のうち、package → 自分の product の辺は捨てる（親子関係で表す）。それ以外の辺は ID を置き換えて残す。
  - roots = ルート package の ID。completeness は `.complete`（generate-sbom はビルド条件を反映しないことを `Diagnostic(.warning)` で残す）。
- フォールバック:
  - `swift` が無い / 6.4 未満 → 同じディレクトリの `Package.resolved` を `SwiftPMResolvedCataloger` で読み、警告 `"Swift 6.4+ not found; dependency graph is incomplete"` を足す。
  - コマンドが非ゼロ終了 → ルート package だけ（`ComponentID.local`）の結果、completeness `.unknown`、stderr の末尾 20 行を診断に入れる。

- [ ] **Step 1: 失敗するテスト**

```swift
@Test func readsNativeSample() throws {
  let r = try NativeSBOMReader.read(cyclonedx: fixture("native-sample.cdx.json"), showDependencies: fixture("show-deps-sample.json"), resolved: fixture("resolved-v3.json"), packageDirectory: RelativePath("."), scanRoot: "/FIXTURE")
  let log = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-log@1.17.2")
  #expect(r.components.contains { $0.id == log && $0.vcs?.revision == "c7413d967b97aae67c46452bf7645bdb7b200e8e" })
  #expect(r.components.contains { $0.id == log.product("Logging") && $0.parent == log && $0.purl == nil })
  #expect(r.edges[ComponentID.local(RelativePath(".")).product("App")] == [log.product("Logging"), ComponentID(rawValue: "pkg:swift/github.com/apple/swift-argument-parser@1.8.2").product("ArgumentParser")])
  #expect(r.edges[log] == nil)   // package -> own product edges are dropped
  #expect(r.completeness == .complete)
}
@Test func fallsBackWhenSwiftMissing() async { /* FakeRunner: `swift --version` throws; expects .incomplete and the warning text */ }
@Test func nativeFailureYieldsIncompleteRootOnly() async { /* FakeRunner: generate-sbom exits 1; expects one component, .unknown */ }
@Test(.enabled(if: swiftAtLeast(6, 4))) func integratesWithRealToolchain() async { /* runs on Fixtures/swiftpm/pathdep/App; SwiftPMIntegration(root: pathdep).catalog(packageDirectory: "App"); expects root local("App"), Lib as local("Lib"), edge local("App").product("app") -> local("Lib").product("Lib") */ }
```
（`FakeRunner` はテスト内の `ToolRunner` 実装。実ツールチェーンのテストは 1 本だけ。）

- [ ] **Step 2–4:** FAIL → 実装 → PASS。
- [ ] **Step 5:** Commit `feat(swiftpm): build product-level graph from SwiftPM 6.4 native SBOM`

### Task 7: npm の package-lock Cataloger

**Files:**
- Create: `Sources/MartletCatalogers/NPMPackageLockCataloger.swift`
- Fixtures: `Tests/Fixtures/npm/lock-v1.json`, `lock-v2.json`, `lock-v3.json`, `lock-v3-workspaces.json`（公開 OSS から採取、`SOURCES.md` に出典）
- Test: `Tests/MartletCatalogersTests/NPMPackageLockCatalogerTests.swift`

**Interfaces:**
- Produces: `struct NPMPackageLockCataloger: Cataloger`（`package-lock.json` と `npm-shrinkwrap.json`）
- 規則:
  - v2/v3: `packages` の `""` がプロジェクト自身（Component は作らない。その `dependencies` / `optionalDependencies` / `devDependencies` のキーが roots の元）。それ以外のキー `…/node_modules/<name>` から name を取る（scope 付きは最後の 2 セグメント）。
  - 依存の解決は Node の規則: キー `P` のパッケージが名前 `N` に依存するとき、`P/node_modules/N`、`P` の親の `node_modules/N`…と上がり、最後に `node_modules/N`。見つからない依存は診断（warning）にし、completeness を `.incomplete(reason: "unresolved: <names>")` にする。
  - `link: true` は `resolved` の指すキーの実体に置き換える。
  - `integrity` の `sha512-<base64>` / `sha1-<base64>` を `Hash` に変換（hex 小文字）。複数並んでいれば全部。
  - `dev: true` → scope `.optional`（`devOptional` も `.optional`）。`license` があれば `LicenseInfo(declared:)`。
  - v1: `dependencies` の入れ子ツリーと `requires` で同じ解決をする。
  - 同名の別バージョンは別 Component（ID は purl なので自然に分かれる）。
  - completeness は解決できない依存が無ければ `.complete`。

- [ ] **Step 1: 失敗するテスト** — `readsV3Graph`（root の直接依存と推移依存の辺が期待どおり）、`convertsIntegrityToHex`（`sha512-…` が 128 桁の hex）、`marksDevAsOptional`、`resolvesWorkspaceLinks`、`keepsMultipleVersions`（同名 2 バージョンが両方ある fixture で 2 Component）、`readsV1`、`unresolvedDependencyMakesIncomplete`。
- [ ] **Step 2–4:** FAIL → 実装（レジストリに登録）→ PASS。
- [ ] **Step 5:** Commit `feat(catalogers): read npm package-lock v1-v3 with full graph`

### Task 8: Scanner と DocumentAssembler（1 つの SBOM）

**Files:**
- Create: `Sources/Martlet/{Scanner,DocumentAssembler}.swift`
- Fixtures: `Tests/Fixtures/repos/mono/`（`server/Package.swift` + `server/Package.resolved`、`ios/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`、`web/package-lock.json`。Task 13 の脆弱性検出確認のため、直接依存に `lodash@4.17.20` を含める）
- Test: `Tests/MartletTests/ScannerTests.swift`

**Interfaces:**
- Consumes: Task 4–7
- Produces:
  - `struct ScanOptions: Sendable { var root: URL; var excludes: ExcludeRules; var ecosystems: Set<Ecosystem>; var useSwift: Bool; var includeDev: Bool; var name: String? }`
  - `struct Scanner { init(options: ScanOptions, runner: some ToolRunner); func scan() async throws -> SBOMDocument }`
  - `enum DocumentAssembler { static func assemble(results: [CatalogResult], rootName: String, includeDev: Bool) -> SBOMDocument }`
- 規則:
  - `Package.swift` があるディレクトリは、`useSwift` なら `SwiftPMIntegration` で処理し、同じディレクトリの `Package.resolved` は Cataloger に渡さない。`useSwift == false` なら resolved を Cataloger で読む。
  - プロジェクトの単位は設計書 §6.6。プロジェクト Component は `ComponentID.local(プロジェクトディレクトリ)`、名前はディレクトリ名（ルートは `rootName`）、kind `.application`。ただし SwiftPM ネイティブの結果ではルート package の Component がそのままプロジェクト Component になる（ID が同じ `local(dir)` なので自然に一致する）。
  - 最上位 Component は `ComponentID.local(".")`、名前は `--name` かルートディレクトリ名。各プロジェクト Component に最上位からの辺を張る。プロジェクトがルート直下（`.`）だけなら最上位とプロジェクトは同じもの。
  - 各 `CatalogResult.roots` へプロジェクト Component から辺を張る。
  - `includeDev == false` なら scope `.optional` かつ dev 由来（npm の dev）の Component と、その Component にしか到達しない辺を落とす。判定のため `Component` に dev 由来フラグを足さず、`Scope.optional` のものを落とす（このプランで optional を作るのは npm の dev だけ）。
  - 診断はすべて `SBOMDocument.diagnostics` に集める。Cataloger が throw したらその入力をスキップし、error 診断にする。

- [ ] **Step 1: 失敗するテスト** — `monorepoProducesOneDocument`（`useSwift: false`、最上位の子が `server`, `ios`, `web` の 3 プロジェクト、各プロジェクトから期待する root への辺、sections が 3）、`rootLevelProjectIsTopLevel`、`devDependenciesExcludedByDefault`、`malformedLockfileIsDiagnosedNotFatal`（壊れた `package-lock.json` を混ぜても他は出力され、error 診断が 1 件）。
- [ ] **Step 2–4:** FAIL → 実装 → PASS。
- [ ] **Step 5:** Commit `feat: assemble one SBOM document for a whole repository`

### Task 9: 再現性のためのメタデータ

**Files:**
- Create: `Sources/MartletEncoders/Determinism.swift`, `Sources/MartletEncoders/JSONOutput.swift`
- Test: `Tests/MartletEncodersTests/DeterminismTests.swift`

**Interfaces:**
- Produces:
  - `enum TimestampPolicy: Sendable { case auto, now }`、`func resolveTimestamp(_ p: TimestampPolicy, environment: [String: String], gitCommitTime: () async -> Date?) async -> Date` — `auto` は `SOURCE_DATE_EPOCH` → git の HEAD のコミット時刻（Scanner が `git log -1 --format=%ct` を `ToolRunner` で取る）→ `Date(timeIntervalSince1970: 0)`。
  - `struct DocumentMetadata: Sendable { let timestamp: Date; let toolVersion: String }`
  - `func contentDigest(_ doc: SBOMDocument, format: String) -> String` — `format`、最上位 ID、ソートした全 Component の (ID, version, ソートした hash)、ソートした全辺を改行区切りで並べた文字列の SHA-256 hex。
  - `func uuidV5(namespace: UUID, name: String) -> UUID`（RFC 9562、swift-crypto の `Insecure.SHA1`）。名前空間は `extension UUID { static let martlet = UUID(uuidString: "6f1d3c2e-5a4b-4e8f-9c7d-2b1a0e9f8d7c")! }`。
  - `func encodeJSON<T: Encodable>(_ v: T) throws -> Data` — `.sortedKeys`, `.prettyPrinted`, `.withoutEscapingSlashes`、末尾に改行 1 つ、日付は ISO 8601（秒まで、`Z`）。
- [ ] **Step 1: 失敗するテスト** — `sourceDateEpochWins`（env `SOURCE_DATE_EPOCH=1700000000` → その時刻）、`fallsBackToEpochZero`、`uuidV5KnownVector`（RFC 9562 付録の例: namespace DNS `6ba7b810-9dad-11d1-80b4-00c04fd430c8`、name `www.example.com` → `2ed6657d-e927-568b-95e1-2665a8aea6a2`）、`digestIgnoresInputOrder`（Component の追加順を変えても同じ digest）。
- [ ] **Step 2–4:** FAIL → 実装 → PASS。
- [ ] **Step 5:** Commit `feat(encoders): add deterministic timestamps, digests and UUIDv5`

### Task 10: CycloneDX 1.6 Encoder

**Files:**
- Create: `Sources/MartletEncoders/CycloneDXEncoder.swift`
- Golden: `Tests/Fixtures/golden/mono.cdx.json`
- Test: `Tests/MartletEncodersTests/CycloneDXEncoderTests.swift`

**Interfaces:**
- Produces: `struct CycloneDXEncoder { init(version: CycloneDXVersion = .v1_6); func encode(_ doc: SBOMDocument, _ meta: DocumentMetadata) throws -> Data }`、`enum CycloneDXVersion: String { case v1_6 = "1.6" }`
- 対応表:
  - `$schema` = `http://cyclonedx.org/schema/bom-1.6.schema.json`、`bomFormat` = `CycloneDX`、`specVersion` = `1.6`、`version` = 1、`serialNumber` = `urn:uuid:` + `uuidV5(namespace: .martlet, name: contentDigest(doc, format: "cyclonedx-1.6"))`。
  - `metadata.timestamp`、`metadata.tools.components` = `[{type: application, name: "martlet", version: toolVersion}]`、`metadata.component` = 最上位 Component。
  - 各 Component: `bom-ref` = ID、`type`（kind）、`name`、`version`（nil なら省略）、`purl`、`scope`、`hashes[{alg, content}]`、`licenses`（declared は `{expression}`、concluded は `{expression, acknowledgement: "concluded"}`）、`externalReferences[{type: vcs, url}]`、revision は `properties` の `martlet:vcs-revision`。product は親 Component の `components` にネストする（トップレベルに出さない）。
  - `dependencies`: 辺を持つ全 ID について `{ref, dependsOn}`、どちらもソート。
  - `compositions`: section ごとに `{aggregate, assemblies: [プロジェクト ID], dependencies: [プロジェクト ID]}`。`.complete` → `complete`、`.incomplete` → `incomplete`、`.unknown` → `unknown`。
  - 配列はすべて `bom-ref` または `ref` でソート。
- [ ] **Step 1: 失敗するテスト** — `matchesGolden`（Task 8 の mono fixture を `useSwift: false` で Scanner に通し、`DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")` で encode して golden とバイト一致。golden は初回に生成して目で確認し、cyclonedx-cli で検証してからコミット）、`productsAreNested`、`incompleteSectionIsReported`、`sameInputSameBytes`（2 回 encode して一致）。
- [ ] **Step 2–4:** FAIL → 実装 → PASS。
- [ ] **Step 5:** Commit `feat(encoders): write CycloneDX 1.6`

### Task 11: SPDX 2.3 Encoder

**Files:**
- Create: `Sources/MartletEncoders/SPDX23Encoder.swift`
- Golden: `Tests/Fixtures/golden/mono.spdx.json`
- Test: `Tests/MartletEncodersTests/SPDX23EncoderTests.swift`

**Interfaces:**
- Produces: `struct SPDX23Encoder { func encode(_ doc: SBOMDocument, _ meta: DocumentMetadata) throws -> Data }`
- 対応表:
  - `spdxVersion` = `SPDX-2.3`、`dataLicense` = `CC0-1.0`、`SPDXID` = `SPDXRef-DOCUMENT`、`name` = 最上位の名前、`documentNamespace` = `https://github.com/d-date/swift-sbom/spdxdocs/<name を URL 安全化>-<uuidV5(namespace: .martlet, name: contentDigest(doc, format: "spdx-2.3"))>`、`creationInfo.created`、`creationInfo.creators` = `["Tool: martlet-<version>"]`。
  - SPDXID: `SPDXRef-` + ID を `[A-Za-z0-9.-]` 以外 `-` に置換。置換後に衝突したら `-` + ID の SHA-256 先頭 8 桁を足す（衝突した全員に）。
  - packages: `name`, `SPDXID`, `versionInfo`, `downloadLocation`（vcs があれば `git+<url>` + revision があれば `@<rev>`、無ければ `NOASSERTION`）, `filesAnalyzed: false`, `licenseConcluded`（無ければ `NOASSERTION`）, `licenseDeclared`（同）, `copyrightText: NOASSERTION`, `supplier: NOASSERTION`, `checksums[{algorithm: SHA1|SHA256|SHA512, checksumValue}]`, `externalRefs[{referenceCategory: PACKAGE-MANAGER, referenceType: purl, referenceLocator}]`, `primaryPackagePurpose`（APPLICATION / LIBRARY / FRAMEWORK）。
  - relationships: `SPDXRef-DOCUMENT DESCRIBES <最上位>`、辺は `DEPENDS_ON`、親子は `<親> CONTAINS <product>`。section が `.complete` 以外なら、そのプロジェクトに `DEPENDS_ON NOASSERTION` を 1 本足し、`comment` に理由を書く。
  - packages は SPDXID、relationships は (element, type, related) でソート。
- [ ] **Step 1: 失敗するテスト** — `matchesGolden`（golden は spdx-tools で検証してからコミット）、`sanitizesAndDisambiguatesIDs`（`pkg:npm/a@1` と `pkg:npm/a-1` のように衝突する 2 つの ID で異なる SPDXID）、`incompleteProjectGetsNoAssertionEdge`、`sameInputSameBytes`。
- [ ] **Step 2–4:** FAIL → 実装 → PASS。
- [ ] **Step 5:** Commit `feat(encoders): write SPDX 2.3`

### Task 12: CLI `martlet scan`

**Files:**
- Create: `Sources/MartletCLI/{MartletCommand,ScanCommand,FormatSpec}.swift`, `Sources/MartletExecutable/main.swift`
- Test: `Tests/MartletTests/CLITests.swift`

**Interfaces:**
- Consumes: Task 8–11
- Produces:
  - `struct MartletCommand: AsyncParsableCommand`（subcommands: `ScanCommand`, `EcosystemsCommand`）、`--version` は `0.1.0`。
  - `enum FormatSpec: Hashable { case cyclonedx(CycloneDXVersion), spdx23 }`、`init(argument: String) throws`（`cyclonedx`, `cyclonedx@1.6`, `spdx`, `spdx@2.3`。それ以外は `ValidationError("unsupported format: …")`）
  - `ScanCommand` のオプション: `[path]`（既定 `.`）、`-f/--format`（複数可、既定 `cyclonedx`）、`-o/--output-dir`（既定 `.`）、`--stdout`（形式が 1 つのときだけ可）、`--exclude`（複数）、`--no-default-excludes`、`--no-swift`、`--name`、`--include-dev`、`--timestamp auto|now`、`--fail-on none|incomplete|warning`（既定 `none`）。
  - 出力ファイル名: `<name>.cdx.json`、`<name>.spdx.json`。
  - 終了コード: 成功 0、`--fail-on` の条件に当たれば 1、引数エラー 64。診断は stderr に `warning: <source>: <message>` 形式。
  - `EcosystemsCommand`: 対応する入力ファイルと完全性を表で出す（このプランでは swiftpm / xcode / npm の 3 行）。
- [ ] **Step 1: 失敗するテスト** — テストはビルド済みの `martlet` を子プロセスで実行し、環境変数 `SOURCE_DATE_EPOCH=0` を渡す。`scanWritesBothFormats`（mono fixture、`--no-swift -f cyclonedx -f spdx -o <tmp>` で 2 ファイル、内容が Task 10/11 の golden とバイト一致）、`rejectsUnsupportedFormat`（`-f spdx@3.0.1` → 64）、`failOnIncomplete`（mono は Xcode が incomplete なので 1）、`stdoutRequiresSingleFormat`。
- [ ] **Step 2–4:** FAIL → 実装 → PASS。
- [ ] **Step 5:** 手で `swift run martlet scan Tests/Fixtures/repos/mono --no-swift -f cyclonedx -f spdx -o /tmp/martlet-out` を実行し、出力を目で確認。
- [ ] **Step 6:** Commit `feat(cli): add martlet scan`

### Task 13: 公式ツールでの検証ジョブと README

**Files:**
- Modify: `.github/workflows/ci.yml`
- Create: `README.md`

- [ ] **Step 1:** CI に `validate` ジョブ（ubuntu-24.04）を足す: `swift run martlet scan Tests/Fixtures/repos/mono --no-swift -f cyclonedx -f spdx -o out` → `cyclonedx validate --input-file out/mono.cdx.json --input-version v1_6 --fail-on-errors`（CycloneDX CLI のリリースバイナリを取得）→ `pip install spdx-tools && pyspdxtools -i out/mono.spdx.json`。さらに Grype で `grype sbom:out/mono.cdx.json` を実行し、fixture に意図的に入れた既知の脆弱バージョン（`web/package-lock.json` の `lodash@4.17.20`、CVE-2021-23337）が検出されることを `grep` で確認する。
- [ ] **Step 2:** CI に `determinism` ステップ: 同じ scan を 2 回実行して `cmp`。
- [ ] **Step 3:** README: 設計書 §1.3 の 6 つの柱、§1.2 の比較表（出典リンク付き）、インストール（`swift build -c release`）、使い方、対応エコシステム表（このプラン時点の 3 つと、今後のロードマップ）、purl の扱い（registry の purl は未検証であること）。
- [ ] **Step 4:** PR を出して CI の 4 ジョブ（macOS / Ubuntu / Windows / validate）が緑になることを確認。
- [ ] **Step 5:** Commit `docs: add README and spec validation in CI`
