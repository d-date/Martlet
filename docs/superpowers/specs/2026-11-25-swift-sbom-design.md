# Martlet 設計書

- 日付: 2026-11-25
- ステータス: 承認済み（2026-11-25）
- 名前: Martlet（CLI は `martlet`）。紋章で Swift（アマツバメ）を表す鳥。リポジトリ名は swift-sbom のまま

## 1. 意図と「なぜ」

Swift 製の多言語 SBOM 生成 CLI Martlet（`martlet`）を作る。Swift プロジェクトの依存は Swift Package Manager (SwiftPM) の中で閉じていない。iOS アプリは CocoaPods や Carthage を併用し、サーバーサイド Swift は npm のフロントエンドや Go 製のサイドカー、GitHub Actions と一緒に出荷される。リポジトリ全体の SBOM を 1 つのツールで、1 つのバイナリで、どの OS でも出せることが動機である。

Swift には SwiftPM 6.4 で SBOM 生成機能が入った（SE-0509）。Swift の依存グラフ、とくに「どの product がどの依存を使うか」はこの機能が最も正確なので、本ツールは Swift 部分をこれに任せる。そのうえで、ネイティブ機能が持たない情報と出力形式を補う。

### 1.1 ネイティブ機能で実測した不足（Swift 6.4.2、サンプルパッケージで確認）

| 項目 | 実測 | 根拠 |
|---|---|---|
| 出力形式 | CycloneDX 1.7 と SPDX 3.0.1 の JSON のみ。SPDX 2.3 は出ない | `--sbom-spec` の値, SE-0509 |
| ライセンス | 依存のライセンスがない（ツール自身のライセンスだけ） | 実測, swiftlang/swift-package-manager#9717 |
| ハッシュ | ない | 実測, #9723 |
| purl | `pkg:swift/github.com/apple/swift-log:Logging@1.17.2` のように product 名が name に混入する。ルートは `pkg:swift/sample` で namespace がない | 実測, purl-spec swift-definition |
| SPDX 3 の構造 | `description: "<ResolvedPackage: sample>"` というデバッグ文字列、トップレベルに置かれた `ExternalIdentifier`、CreationInfo の `specVersion` に SwiftPM のバージョン "6.4.2" | 実測（スキーマ検証は未実施） |
| 再現性 | timestamp と serialNumber の UUID が毎回変わる | 実測（2 回生成して diff） |
| 対象 | SwiftPM パッケージだけ。Xcode プロジェクト、CocoaPods、Carthage、xcframework、SDK フレームワークは対象外 | SE-0509, #9737 |
| ビルド時の条件 | `generate-sbom` には反映されない。`swift build --build-system swiftbuild --sbom-spec` を使えば反映される | 実行時の警告, SE-0509 |

### 1.2 既存ツールとの比較（2026-11 時点の調査、出典は付録 A）

| | syft | Trivy | cdxgen | sbom-tool | **Martlet** |
|---|---|---|---|---|---|
| 実装言語・ランタイム | Go | Go | Node + Swift ツールチェーン | .NET | Swift（単一バイナリ） |
| Swift の依存グラフ | 不明（未検証） | なし（平ら） | `show-dependencies` を使う | 平ら | SwiftPM 6.4 のグラフ（product 単位、ビルド条件込み） |
| Xcode プロジェクト | なし | なし | 依存の辺が消える (#921) | なし | resolved を読む。辺がない場合は incomplete と明示する |
| Swift のライセンス | なし | なし | GitHub API 経由のみ | ClearlyDefined | ローカルのチェックアウトから検出する（オフライン） |
| SPDX 2.3 | あり | あり | なし | 2.2 | あり |
| purl の既知バグ | 名前の小文字化 (#5615) | 末尾スラッシュ (#11608) | – | – | purl-spec に沿って正規化し、テストで保証する |
| 再現性のある出力 | 未検証 | 未検証 | 未検証 | 未検証 | 同じ入力からはバイト単位で同じ出力 |

### 1.3 このツールを使う理由（README の柱）

1. **Swift が一番正確。** 依存グラフは SwiftPM 本体から取る。lockfile しか読まない他ツールより正確で、そこへライセンス、ハッシュ、正しい purl を足す。
2. **Apple プラットフォームのプロジェクトを丸ごと扱える。** SwiftPM、Xcode プロジェクト、CocoaPods、Carthage、Flutter を 1 つの SBOM にまとめる。
3. **多言語なのに単一バイナリ。** Go、Node、Ruby、JVM、.NET のランタイムが要らない。macOS、Linux（静的リンク）、Windows で同じように動く。
4. **形式を選ばない。** CycloneDX 1.5/1.6/1.7、SPDX 2.3、SPDX 3.0.1 を出せる。SwiftPM が出さない SPDX 2.3 もここで出せる。
5. **正直な SBOM。** lockfile だけでは分からない部分は、各形式の完全性フィールドに「不完全」と書く。推測で埋めない。
6. **再現性がある。** 同じ入力からは同じバイト列を出すので、CI で差分を取れ、署名や attestation に使える。

## 2. ゴール

- 指定ディレクトリ配下を走査し、下記すべてのエコシステムの依存を 1 つの SBOM にまとめる。
- 出力形式は CycloneDX 1.5 / 1.6 / 1.7（JSON）、SPDX 2.3（JSON）、SPDX 3.0.1（JSON-LD）。
- 出力は各形式の公式スキーマに通る。
- 実行環境は macOS 13 以降（arm64 / x86_64）、Linux（x86_64 / aarch64、Static Linux SDK による静的バイナリ）、Windows（x86_64 / arm64）。
- 「iOS 対応」とは、iOS アプリのプロジェクト（Xcode / SwiftPM / CocoaPods / Carthage / Flutter）を走査できることを指す。ツール自体は iOS 上では動かさない（設計者の判断）。
- 配布形態は CLI バイナリ。

### 2.1 対応エコシステム（オーナー決定: 全部対応）

| エコシステム | 入力 | purl type | 依存グラフ |
|---|---|---|---|
| Swift (SwiftPM) | `swift build --build-system swiftbuild --sbom-spec` → `generate-sbom` → `Package.resolved` v1〜v3 の順にフォールバック | `swift` | 1 本目と 2 本目は完全。resolved だけのときは incomplete |
| Swift (Xcode) | `*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`、`*.xcworkspace/xcshareddata/swiftpm/Package.resolved` | `swift` | incomplete（平ら） |
| CocoaPods | `Podfile.lock` | `cocoapods` | 完全 |
| Carthage | `Cartfile.resolved` | `github`（GitHub 以外は `generic` に vcs_url を付ける） | incomplete |
| npm | `package-lock.json` v1〜v3, `npm-shrinkwrap.json`, `yarn.lock`（classic / Berry）, `pnpm-lock.yaml`, `bun.lock` | `npm` | 完全 |
| Go | `go.mod`（+ `go.sum` でハッシュ）。オプトインで `go mod graph` | `golang` | 既定では incomplete、`go mod graph` 使用時は完全 |
| Rust | `Cargo.lock` | `cargo` | 完全 |
| Gradle | `gradle.lockfile`, `gradle/libs.versions.toml`, `gradle/verification-metadata.xml`（ハッシュ）。オプトインで `gradle dependencies` | `maven` | lockfile があれば平ら（incomplete）、オプトインで完全 |
| Maven | `pom.xml`（宣言のみ）。オプトインで `mvn dependency:tree` | `maven` | 既定では incomplete |
| RubyGems | `Gemfile.lock` | `gem` | 完全 |
| GitHub Actions | `.github/workflows/*.yml`, `**/action.yml`（composite）, reusable workflow, `docker://` | `githubactions`（syft と同じ流儀）/ `docker` | 完全（直接参照のみ） |
| NuGet | `obj/project.assets.json` → `packages.lock.json` → `Directory.Packages.props` + `*.csproj` → `packages.config` の順 | `nuget` | assets / lock は完全、それ以外は incomplete |
| Dart / Flutter | `pubspec.lock` | `pub` | incomplete（lock にグラフがない） |
| Python | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt` | `pypi` | uv / poetry は完全、それ以外は incomplete |
| PHP | `composer.lock` | `composer` | 完全 |
| Elixir | `mix.lock` | `hex` | incomplete |
| C/C++ | `vcpkg.json`（+ `vcpkg-configuration.json`）, `conan.lock` | `vcpkg`（非公式）/ `conan` | conan は完全、vcpkg は incomplete |
| コンテナ | `Dockerfile*` の `FROM` | `docker` / `oci` | 直接参照のみ |

## 3. 非ゴール

- 脆弱性スキャン（SBOM を Grype / osv-scanner / Dependency-Track に渡す前提）。将来 VEX を足す余地は残すが、今回は作らない。
- ビルド済みバイナリやコンテナイメージの中身の解析（Go の buildinfo、Mach-O のリンク情報など）。
- SBOM への署名（cosign などに任せる）。
- 既定でのネットワークアクセス。
- SwiftPM の command plugin（`swift package sbom`）。plugin のサンドボックス内から `swift package generate-sbom` を呼ぶと `.build` のロックと書き込み制限に当たるため、今回は作らない（設計者の判断）。

## 4. アンチゴール（動いても失敗とみなすもの）

- 分からないグラフを「完全」と書くこと。推測で辺を作ること。
- purl-spec に反する purl を出すこと。脆弱性 DB と照合できなくなる。
- 同じ入力から違うバイト列が出ること（`--timestamp now` を明示した場合を除く）。
- Swift 以外のランタイム（Go、Node、JVM、Python、.NET）を必須にすること。
- 既定の動作でネットワークに出ること。

## 5. 制約

- 実装言語は Swift 6.4、Swift 6 言語モード（strict concurrency）。
- 依存は最小限にする。決まっているのは swift-argument-parser と jpsim/Yams（オーナー指定）。TOML と XML は §6.5 を参照。
- 依存を含め、Foundation と依存ライブラリは Windows と Static Linux SDK でビルドできるものに限る。Darwin 専用 API は使わない。
- 外部コマンドは Swift 以外すべてオプトイン（`--resolve go,gradle,maven,dotnet`。`dotnet` は `dotnet restore` を実行して `project.assets.json` を作る）。Swift だけは常に `swift` を呼ぶ。`--no-swift` で無効化できる。`swift` がないか 6.4 未満なら `Package.resolved` にフォールバックし、警告を出して incomplete とする。

## 6. 決めた設計

### 6.1 全体の形（設計者の判断）

全エコシステムを 1 つのフォーマット非依存な内部モデルに集め、そこから各形式へ書き出す。エコシステム N 個 × 形式 M 個の組み合わせを書かずに済む。もう一案として、SwiftPM の出力 JSON をそのまま書き換え、他のエコシステムは形式ごとに直接書き出す方法も検討した。しかし N×M の実装が要り、SPDX 2.3 を出せないので却下した。

```
入力ファイル ──► Cataloger（エコシステムごと, 純粋関数）──► CatalogResult
                                                            │
SwiftPM 6.4 (Process) ──► SwiftPM SBOM の読み込み ──────────┤
                                                            ▼
                                                  Inventory（マージ・正規化）
                                                            │
                                Enricher（ライセンス・ハッシュ, ローカルのみ）
                                                            ▼
                                     Encoder（CDX 1.5/1.6/1.7, SPDX 2.3, SPDX 3.0.1）
```

### 6.2 中心となるデータ型（スケッチ）

```swift
// Parsed and normalized per purl-spec; the only way to construct is via validated init.
struct PackageURL: Hashable, Comparable, Sendable {
    let type: PurlType            // enum of supported types
    let namespace: String?
    let name: String
    let version: String?
    let qualifiers: [String: String]   // sorted when printed
    let subpath: String?
}

enum Ecosystem: String, CaseIterable, Sendable { case swiftpm, xcode, cocoapods, carthage, npm, go, cargo, gradle, maven, rubygems, githubActions, nuget, pub, python, composer, hex, vcpkg, conan, docker }

struct ComponentID: Hashable, Comparable, Sendable { let rawValue: String } // derived from purl, stable

struct Component: Sendable {
    let id: ComponentID
    var purl: PackageURL?          // nil for path deps, local roots, products
    var name: String
    var version: String?
    var kind: Kind                 // application, library, framework, action, container
    var scope: Scope               // required, optional (dev/test), excluded
    var hashes: Set<Hash>          // algorithm + hex
    var license: LicenseInfo?      // declared vs concluded, SPDX expression or raw text
    var vcs: VCSReference?         // url + revision
    var parent: ComponentID?       // set for SwiftPM products nested under their package
    var foundIn: Set<RelativePath> // evidence: which input files mention it
}

enum Completeness: Sendable { case complete, incomplete(reason: String), unknown }

struct CatalogResult: Sendable {
    let ecosystem: Ecosystem
    let source: RelativePath
    let roots: [ComponentID]
    let components: [Component]
    let edges: [ComponentID: Set<ComponentID>]
    let completeness: Completeness
    let diagnostics: [Diagnostic]
}

protocol Cataloger: Sendable {
    static var ecosystem: Ecosystem { get }
    // Pure: file name match only, no I/O.
    func accepts(_ path: RelativePath) -> Bool
    // Pure over the provided bytes plus sibling lookup through a read-only FileSystem.
    func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult
}

struct Inventory: Sendable {   // merged, deduplicated by ComponentID
    var components: [ComponentID: Component]
    var edges: [ComponentID: Set<ComponentID>]
    var sections: [CatalogResult.Summary]   // per input file completeness, for compositions
}

protocol Encoder { func encode(_ inv: Inventory, _ meta: DocumentMetadata) throws -> Data }
```

- Cataloger の一覧は 1 か所のレジストリ（配列）に置く。ファイル名から Cataloger を選ぶ分岐をあちこちに書かない。
- 外部入力の検証は境界（Cataloger の parse、CLI 引数、SwiftPM の出力の読み込み）で済ませる。内部では型を信頼する。
- 同じ入力ファイルを Cataloger 2 つが取り合わない。優先順位は各エコシステム内で決める（例: NuGet は assets → lock → props）。

### 6.3 Swift の扱い

1. `swift --version` で 6.4 以上を確認する。
2. 既定では `swift package generate-sbom --sbom-spec cyclonedx` を呼び、CycloneDX 1.7 の出力を読み込む。`--swift-build` を付けると `swift build --build-system swiftbuild --sbom-spec cyclonedx [--triple …]` を使い、ビルド条件まで反映する（ビルドが走るので既定にはしない）。
3. 読み込み時に purl を正規化し、package と product を次のように表す（設計者の判断）。
   - package は 1 つの Component。purl は package の purl（例: `pkg:swift/github.com/apple/swift-log@1.17.2`）で、ComponentID もこれから作る。`Package.resolved` や Xcode 由来の同じ package と、この ID でマージされる。
   - product は package の子 Component（`Component.parent` に package の ID を入れる）。ID は `<package の ID>#product:<名前>` で、purl は持たない。脆弱性の照合は package の purl で行う。CycloneDX ではネストした `components`、SPDX 2.3 では `CONTAINS`、SPDX 3.0.1 では `contains` の関係で表す。
   - product 単位の依存の辺は product の ID の間に張る。product を持たない入力（resolved だけの場合）では辺を package の ID の間に張る。
   - purl の作り方: git の依存は URL から `<host>/<owner…>/<repo>` を取り、`.git` と末尾のスラッシュを除き、大文字小文字は保つ。registry の依存（SE-0292）は `pkg:swift/<scope>/<name>` とする（purl-spec に定義がないため、未検証であることを README に書く）。path の依存とルート package は purl を持たず、`file:` 形式の bom-ref だけを持つ。Carthage の GitHub 以外の依存も同じく purl を持たず、`vcs_url` だけを付ける。
4. `.build/checkouts/<name>` から LICENSE ファイルを探してライセンスを判定し、`Package.resolved` の revision を VCS 参照として付ける。
5. Xcode プロジェクトの resolved は SwiftPM を呼べないので、平らな一覧として incomplete で出す。

### 6.4 ライセンスとハッシュ（ローカルのみ）

- ライセンスは、lockfile やマニフェストの宣言（npm の `license`、Cargo レジストリキャッシュの `Cargo.toml`、gemspec、`.nuspec`、pub、composer など）を declared として使う。ローカルにある LICENSE ファイル（`.build/checkouts`、`node_modules`、`~/.cargo/registry`、`vendor/bundle`、`~/.nuget/packages`、`Pods/`）は、同梱の SPDX License List のテンプレートと照合して concluded とする。照合は、空白・句読点・著作権行を正規化したうえでテンプレートと完全に一致した場合だけ成功とする。一致しなければ concluded は `NOASSERTION` とし、推測しない（設計者の判断）。
- ハッシュは lockfile にあるもの（npm の integrity、Cargo の checksum、go.sum、Gemfile.lock の CHECKSUMS、NuGet の contentHash、Podfile.lock の checksum、composer の dist.shasum、pub の sha256、uv / poetry のハッシュ）を使う。SwiftPM は git の revision を VCS 参照として付け、ハッシュには入れない。
- オンラインでの補完（GitHub API、deps.dev、ClearlyDefined）は今回作らない。

### 6.5 出力

- 再現性: キーをソートし、配列もソートする。timestamp は `SOURCE_DATE_EPOCH`、なければ git の HEAD のコミット時刻、それもなければ 1970-01-01。CycloneDX の serialNumber と SPDX の ID は、内容のハッシュから UUIDv5 で作る。
- 完全性: CycloneDX は `compositions[].aggregate` に `complete` / `incomplete_first_party_only` / `unknown` を書く。SPDX 2.3 は `NOASSERTION` と注記、SPDX 3.0.1 は `Relationship.completeness` に書く。
- 既定の形式（設計者の判断）: `cyclonedx` は 1.6（Dependency-Track などの受け側の対応が最も広い）。`spdx` は 2.3。新しい版は `cyclonedx@1.7` や `spdx@3.0.1` で明示する。
- 複数の形式を 1 回の実行で出せる（`-f cyclonedx -f spdx`）。

### 6.6 複数プロジェクトの扱い（オーナー決定: 既定は 1 つの SBOM、オプションで分割）

- **プロジェクトの単位**: Cataloger が読んだ入力ファイルのあるディレクトリを 1 つのプロジェクトとする。同じディレクトリにある入力（たとえば `App.xcodeproj` と `Podfile.lock`）は同じプロジェクトにまとめる。GitHub Actions は `.github` を 1 つのプロジェクトとする。
- **既定（1 つの SBOM）**: 走査したルートディレクトリを最上位の Component（kind は application、名前は `--name`、なければディレクトリ名）にする。各プロジェクトはその子 Component になり、各プロジェクトの直接依存はプロジェクトの Component からの辺として張る。CycloneDX では最上位を `metadata.component` に、SPDX では `DESCRIBES`（3.0.1 では `rootElement`）の対象にする。
- **`--split`**: プロジェクトごとに 1 つの SBOM を出す。各文書の最上位はそのプロジェクトの Component になる。ファイル名は `<プロジェクトの相対パスを slug 化したもの>.<形式>.json` とする（ルート直下は `root`）。
- 再現性のための ID は、文書ごとに「最上位の Component の ID と、含まれる全 Component の ID と辺」から作る。

### 6.7 CLI（スケッチ）

```
martlet scan [PATH] [-f cyclonedx[@1.5|1.6|1.7]]... [-f spdx[@2.3|3.0.1]]...
                [-o DIR | --stdout] [--exclude GLOB]... [--ecosystem LIST]
                [--resolve go,gradle,maven,dotnet] [--no-swift] [--swift-build [--triple T]]
                [--split] [--name NAME] [--include-dev] [--timestamp source-date-epoch|git|now]
                [--fail-on incomplete|warning]
martlet ecosystems          # list supported inputs and completeness
```

### 6.8 モジュール構成（設計者の判断）

- `SBOMModel`: PackageURL、Component、Inventory、SPDX License List（生成コードで同梱）
- `Catalogers`: エコシステムごとに 1 ファイル、レジストリ 1 つ
- `SwiftPMIntegration`: Process 実行、SwiftPM の CycloneDX の読み込み
- `Encoders`: CycloneDX、SPDX 2.3、SPDX 3.0.1
- `martlet`: CLI（ArgumentParser）

### 6.9 検証

- テスト: Cataloger ごとに実物の lockfile（公開 OSS から採取し、ライセンスを確認したもの）をフィクスチャにし、出力の purl・グラフ・完全性を検証する。
- スキーマ: 出力 JSON を各形式の公式 JSON Schema で検証するテストを置く。スキーマは同梱する。
- 実ツール: CI で cyclonedx-cli と spdx-tools（2.3 / 3.0.1）による検証、Grype への入力で既知の脆弱な依存が検出されることを確認する。
- CI: GitHub Actions の macOS、Ubuntu（静的バイナリ）、Windows で build と test を回す。
- 再現性: 同じ入力から 2 回生成し、バイト単位で一致することをテストする。

## 7. 実装者に任せること

- 各 lockfile パーサの内部実装（yarn classic 形式や Gemfile.lock の手書きパーサの書き方など）。
- TOML パーサの選定。Windows と Static Linux SDK でビルドできることが条件。純 Swift の dduan/TOMLDecoder が第一候補で、通らなければ lockfile に必要な範囲だけの自前パーサを書く。
- XML は Foundation の XMLParser（Linux / Windows では FoundationXML）を使う。
- SPDX License List の同梱方法（生成スクリプトとコード生成）。
- 既定の除外パス（設計者の判断。`--exclude` で追加、`--no-default-excludes` で無効化）: `.git`, `.build`, `DerivedData`, `node_modules`, `Pods`（`Podfile.lock` は対象、`Pods/Manifest.lock` は対象外）, `Carthage/Checkouts`, `Carthage/Build`, `vendor`, `target`, `bin`, `.venv`, `.dart_tool`。`obj/` は `project.assets.json` だけを読む。依存の中にある lockfile を新たなルートとして数えないためである。
- 実装順。ただし最初の縦切りは「SwiftPM + npm → CycloneDX 1.6 + SPDX 2.3」とし、全レイヤーを一度通してからエコシステムを横に広げる。

## 付録 A: 出典

- SE-0509: https://github.com/swiftlang/swift-evolution/blob/main/proposals/0509-swift-sboms-via-swiftpm.md
- SwiftPM issues: #9717（ライセンス）, #9723（ハッシュ）, #9737（SDK・バイナリ）, PR #10802（決定的 ID）
- purl swift 定義: https://github.com/package-url/purl-spec/blob/main/types/swift-definition.json
- syft: https://oss.anchore.com/docs/capabilities/swift/ , anchore/syft#5615, #2759, #1936, #3961
- Trivy: https://trivy.dev/latest/docs/coverage/language/swift/ , aquasecurity/trivy#11608
- cdxgen: cdxgen/cdxgen#921, #4415
- osv-scalibr: google/osv-scalibr#2598, google/osv-scanner#3240
- sbom-tool: https://github.com/microsoft/sbom-tool , component-detection docs/detectors/swift.md
- GitHub dependency graph: docs.github.com の supported ecosystems ページ
