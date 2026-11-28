import Foundation
import MartletCatalogers
import MartletModel

#if canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif

/// Catalogs one SwiftPM package with the toolchain's native SBOM support (Swift 6.4+), falling back to
/// `Package.resolved` when the package has not resolved its dependencies locally or the toolchain is
/// missing or too old. It runs the toolchain only when the checkouts match `Package.resolved`, and never
/// resolves dependencies itself, so it neither touches the network nor rewrites `Package.resolved`.
public struct SwiftPMIntegration {
  static let minimumVersion = SwiftVersion(major: 6, minor: 4, patch: 0)
  static let toolchainWarning = "Swift 6.4+ not found; dependency graph is incomplete"
  static let unresolvedWarning =
    "dependencies are not resolved locally; run `swift package resolve` for a complete graph"
  static let nativeFailureReason = "SwiftPM native SBOM failed; dependency graph is incomplete"
  static let staleCheckoutsWarning =
    "checkouts are missing or do not match Package.resolved; run `swift package resolve` for a complete graph"
  static let missingArtifactsWarning =
    "binary artifacts are missing from .build; run `swift package resolve` for a complete graph"
  static let unreadableStateWarning =
    "cannot read .build/workspace-state.json; run `swift package resolve` for a complete graph"

  private let runner: any ToolRunner
  private let root: URL
  private let walked: WalkedFileSystem
  private let toolchain = ToolchainCache()

  /// - Parameters:
  ///   - root: The scan root; package directories are relative to it.
  ///   - walked: The scan's walk of `root`. A `Package.resolved` is read only where it lists the file, so
  ///     a symlinked or excluded one is missing here as it is to `--no-swift`. Its base maps paths to
  ///     their raw on-disk names, which RelativePath does not preserve.
  public init(runner: some ToolRunner, root: URL, walked: WalkedFileSystem) {
    self.runner = runner
    self.root = Self.realPath(root)
    self.walked = walked
  }

  /// SwiftPM reports real paths (e.g. `/private/var/...` for `/var/...` on macOS), so the scan root must be
  /// one too. Foundation's `resolvingSymlinksInPath` strips `/private` on Darwin, hence `realpath`.
  private static func realPath(_ url: URL) -> URL {
    #if os(Windows)
      return url.resolvingSymlinksInPath()
    #else
      guard let resolved = realpath(url.path, nil) else { return url }
      defer { free(resolved) }
      return URL(fileURLWithPath: String(cString: resolved), isDirectory: true)
    #endif
  }

  public func catalog(packageDirectory: RelativePath) async -> CatalogResult {
    let workspaceState = packageDirectory.appending(".build/workspace-state.json")
    guard FileManager.default.fileExists(atPath: url(workspaceState).path) else {
      return resolvedFallback(packageDirectory, reason: Self.unresolvedWarning)
    }
    guard let state = readWorkspaceState(packageDirectory) else {
      return resolvedFallback(packageDirectory, reason: Self.unreadableStateWarning)
    }
    if let problem = checkoutProblem(packageDirectory, state) {
      return resolvedFallback(packageDirectory, reason: problem)
    }
    guard let version = await toolchain.version(runner, cwd: root), version >= Self.minimumVersion else {
      return resolvedFallback(packageDirectory, reason: Self.toolchainWarning)
    }
    // A failing tool (for example a stale checkout that --disable-automatic-resolution rejects) still
    // leaves the pins in Package.resolved.
    let packagePath = Self.realPath(url(packageDirectory)).path
    let message: String
    do {
      // `dump-package` evaluates the manifest without resolving or fetching anything.
      let manifest = try await swiftPackage(packagePath, "dump-package", [])
      guard try binaryTargetsAreDownloaded(manifest, state, owner: nil) else {
        return resolvedFallback(packageDirectory, reason: Self.missingArtifactsWarning)
      }
      for (identity, path) in mutableDependencies(state, packagePath: packagePath) {
        let dump = try await swiftPackage(path, "dump-package", [])
        guard try binaryTargetsAreDownloaded(dump, state, owner: identity) else {
          return resolvedFallback(packageDirectory, reason: Self.missingArtifactsWarning)
        }
      }
      return try await native(packageDirectory, packagePath: packagePath, manifest: manifest)
    } catch let failure as Failure {
      message = failure.message
    } catch {
      message = "SwiftPM native SBOM failed: \(plainDescription(error))"
    }
    return resolvedFallback(packageDirectory, reason: Self.nativeFailureReason, warning: message)
  }

  private struct Failure: Error { let message: String }

  /// Why SwiftPM could still fetch something for this package, or nil when nothing is missing:
  /// `--disable-automatic-resolution` only stops re-resolving, and SwiftPM still clones, checks out or
  /// downloads what `Package.resolved` pins and `.build` lacks. Every source-control dependency in the
  /// workspace state needs its checkout directory and every registry one its download directory, and
  /// each pin of a listed `Package.resolved` needs a dependency in the same state: SwiftPM compares the
  /// revision together with the version or branch, so the same commit checked out on a branch does not
  /// satisfy a version pin. Local and edited packages need nothing fetched. Every remote binary artifact
  /// the state records must be on disk, or SwiftPM downloads it again.
  private func checkoutProblem(_ packageDirectory: RelativePath, _ state: WorkspaceState) -> String? {
    let build = packageDirectory.appending(".build")

    func isDirectory(_ path: String) -> Bool {
      var isDirectory: ObjCBool = false
      return FileManager.default.fileExists(atPath: url(build.appending(path)).path, isDirectory: &isDirectory)
        && isDirectory.boolValue
    }
    enum Available: Equatable { case checkout(ResolvedPin.State), version(String), local }
    var available: [String: Available] = [:]
    for dependency in state.object.dependencies {
      let s = dependency.state
      switch (s.name, s.checkoutState, s.version, dependency.subpath) {
      case ("sourceControlCheckout", let checkout?, _, let subpath?) where checkout.revision != nil:
        guard isDirectory("checkouts/\(subpath)") else { return Self.staleCheckoutsWarning }
        available[dependency.packageRef.identity] = .checkout(checkout)
      case ("registryDownload", _, let version?, let subpath?):
        guard isDirectory("registry/downloads/\(subpath)") else { return Self.staleCheckoutsWarning }
        available[dependency.packageRef.identity] = .version(version)
      case ("fileSystem", _, _, _), ("edited", _, _, _):
        available[dependency.packageRef.identity] = .local
      default:
        return Self.unreadableStateWarning
      }
    }

    for artifact in state.object.artifacts where artifact.source.type == "remote" {
      guard FileManager.default.fileExists(atPath: artifact.path) else { return Self.missingArtifactsWarning }
    }

    // One that is missing or cannot be read is not compared; the native scan reports it.
    let resolvedPath = packageDirectory.appending("Package.resolved")
    guard let resolved = try? walked.read(resolvedPath), let file = try? JSONDecoder().decode(ResolvedFile.self, from: resolved)
    else { return nil }
    for pin in file.pins ?? file.object?.pins ?? [] {
      guard let identity = pin.identity ?? pin.repositoryURL.map(NativeSBOMReader.identity(fromURL:)) else { continue }
      switch available[identity] {
      case .local: continue
      case .checkout(let have) where have == pin.state: continue
      case .version(let have) where pin.state == ResolvedPin.State(version: have, revision: nil, branch: nil): continue
      default: return Self.staleCheckoutsWarning
      }
    }
    return nil
  }

  private func readWorkspaceState(_ packageDirectory: RelativePath) -> WorkspaceState? {
    guard let data = try? Data(contentsOf: url(packageDirectory.appending(".build/workspace-state.json"))),
      let state = try? JSONDecoder().decode(WorkspaceState.self, from: data), state.version == 7
    else { return nil }
    return state
  }

  /// The identity and directory of every local (path) or edited dependency. Their manifests are not
  /// pinned, so, like the root manifest, they can gain a remote binary target after the last resolve.
  /// An edited package without a recorded path lives in `Packages/<subpath>` of the root package.
  private func mutableDependencies(_ state: WorkspaceState, packagePath: String) -> [(String, String)] {
    state.object.dependencies.compactMap { dependency in
      switch dependency.state.name {
      case "fileSystem":
        return dependency.state.path.map { (dependency.packageRef.identity, $0) }
      case "edited":
        let path = dependency.state.path
          ?? dependency.subpath.map { URL(fileURLWithPath: packagePath).appendingPathComponent("Packages/\($0)").path }
        return path.map { (dependency.packageRef.identity, $0) }
      default:
        return nil
      }
    }
  }

  /// Whether every remote binary target of a manifest is downloaded: SwiftPM downloads one that the
  /// workspace state does not record for that package (`owner`, or the root when nil) from the same URL
  /// and checksum, or whose artifact is gone, as after adding it to the manifest since the last resolve.
  /// Pinned dependency manifests and their checkouts are checked separately, so only the root and local
  /// or edited manifests can add one. `dump` is the manifest as `dump-package` prints it.
  private func binaryTargetsAreDownloaded(_ dump: Data, _ state: WorkspaceState, owner: String?) throws -> Bool {
    struct Manifest: Decodable {
      struct Target: Decodable { let name: String, type: String, url: String?, checksum: String? }
      let targets: [Target]
    }
    guard let manifest = try? JSONDecoder().decode(Manifest.self, from: dump) else {
      throw Failure(message: "swift package dump-package printed a manifest Martlet cannot read")
    }
    return manifest.targets.allSatisfy { target in
      guard target.type == "binary", let url = target.url else { return true }
      return state.object.artifacts.contains { artifact in
        let ref = artifact.packageRef
        let ownsIt = owner.map { ref.kind != "root" && ref.identity == $0 } ?? (ref.kind == "root")
        return ownsIt && artifact.targetName == target.name && artifact.source.type == "remote"
          && artifact.source.url == url && artifact.source.checksum == target.checksum
          && FileManager.default.fileExists(atPath: artifact.path)
      }
    }
  }

  /// The parts of `.build/workspace-state.json` (version 7, written by SwiftPM 6.x) that say what is on disk.
  private struct WorkspaceState: Decodable {
    struct Object: Decodable {
      let dependencies: [Dependency]
      let artifacts: [Artifact]
    }
    /// A binary target's artifact; `path` is absolute. A remote one records where it was downloaded from.
    struct Artifact: Decodable {
      struct Ref: Decodable { let identity: String, kind: String }
      struct Source: Decodable { let type: String, url: String?, checksum: String? }
      let packageRef: Ref
      let targetName: String
      let path: String
      let source: Source
    }
    struct Dependency: Decodable {
      struct Ref: Decodable { let identity: String }
      struct State: Decodable {
        let name: String
        /// Decoded as a pin state: both hold a revision and an optional version or branch.
        let checkoutState: ResolvedPin.State?
        let version: String?
        /// Where a local or edited package lives; nil for an edited one in the default location.
        let path: String?
      }
      let packageRef: Ref
      let state: State
      let subpath: String?
    }
    let version: Int
    let object: Object
  }

  /// Runs `swift --version` once, on first use, for every package this integration catalogs. Every
  /// `swift package` call runs in the scan root, so one detection there serves them all.
  private final class ToolchainCache: @unchecked Sendable {
    private let lock = NSLock()
    private var detection: Task<SwiftVersion?, Never>?

    func version(_ runner: any ToolRunner, cwd: URL) async -> SwiftVersion? {
      let task = lock.withLock {
        if let detection { return detection }
        let started = Task { await SwiftToolchain.detect(runner: runner, cwd: cwd) }
        detection = started
        return started
      }
      // The detection is its own task, so the caller's cancellation (an interrupted scan) is passed on.
      return await withTaskCancellationHandler { await task.value } onCancel: { task.cancel() }
    }
  }

  private func native(_ packageDirectory: RelativePath, packagePath: String, manifest: Data) async throws
    -> CatalogResult
  {
    let outputDirectory = try makePrivateTemporaryDirectory(prefix: "martlet-sbom-")
    defer { try? FileManager.default.removeItem(at: outputDirectory) }

    try await swiftPackage(
      packagePath, "generate-sbom", ["--sbom-spec", "cyclonedx", "--sbom-output-dir", outputDirectory.path])
    let files = try FileManager.default.contentsOfDirectory(atPath: outputDirectory.path)
      .filter { $0.hasPrefix("cyclonedx") && $0.hasSuffix(".json") }
    guard files.count == 1 else {
      throw Failure(message: "generate-sbom wrote \(files.count) CycloneDX files, expected 1")
    }
    let cyclonedx = try Data(contentsOf: outputDirectory.appendingPathComponent(files[0]))
    let showDependencies = try await swiftPackage(packagePath, "show-dependencies", ["--format", "json"])
    let resolvedPath = packageDirectory.appending("Package.resolved")
    let resolved = try? walked.read(resolvedPath)
    let r = try NativeSBOMReader.read(
      cyclonedx: cyclonedx, showDependencies: showDependencies, resolved: resolved, packageDump: manifest,
      packageDirectory: packageDirectory, scanRoot: root.path)
    // One that is there but cannot be read is reported like a malformed one; the reader marks the graph
    // incomplete when a package needed its revision.
    guard resolved == nil, walked.exists(resolvedPath) else { return r }
    return r.adding(diagnostics: [
      Diagnostic(
        severity: .warning, source: resolvedPath, message: "Revisions unavailable: Package.resolved cannot be read")
    ])
  }

  /// Runs `swift package --package-path <path> --disable-experimental-prebuilts <subcommand>
  /// --disable-automatic-resolution <args>` and returns stdout; a non-zero exit carries the last 20 lines
  /// of stderr, with credentials removed from URLs. Without automatic resolution a stale checkout fails the
  /// command instead of fetching or rewriting `Package.resolved`; without prebuilts SwiftPM does not
  /// download prebuilt swift-syntax for macros.
  @discardableResult
  private func swiftPackage(_ packagePath: String, _ subcommand: String, _ args: [String]) async throws -> Data {
    let output = try await runner.run(
      "swift",
      ["package", "--package-path", packagePath, "--disable-experimental-prebuilts", subcommand,
       "--disable-automatic-resolution"] + args,
      cwd: root)
    guard output.status == 0 else {
      let stderr = removingURLUserinfo(in: String(decoding: output.stderr, as: UTF8.self))
      let tail = stderr.trimmingCharacters(in: .newlines)
        .split(separator: "\n", omittingEmptySubsequences: false).suffix(20).joined(separator: "\n")
      throw Failure(message: "swift package \(subcommand) exited with status \(output.status):\n\(tail)")
    }
    return output.stdout
  }

  /// - Parameter message: The warning to report; defaults to `reason`.
  private func resolvedFallback(
    _ packageDirectory: RelativePath, reason: String, warning message: String? = nil
  ) -> CatalogResult {
    let path = packageDirectory.appending("Package.resolved")
    // Without Package.resolved the warning belongs to the manifest, the only file that exists.
    guard walked.exists(path) else {
      return Self.packageOnly(packageDirectory, rootName: root.lastPathComponent, reason: reason, warning: message ?? reason)
    }
    let warning = Diagnostic(severity: .warning, source: path, message: message ?? reason)
    // A file that cannot be read or parsed is reported like the file loop reports it, as with `--no-swift`.
    func unknown(_ error: Diagnostic) -> CatalogResult {
      SwiftPMResolvedCataloger().unknownResult(for: path, diagnostic: error).prepending(diagnostics: [warning])
    }
    // An entry the walk could not inspect may be a symlink, so it is not opened.
    guard walked.status(path) == .file else { return unknown(.skipped(Diagnostic.cannotBeRead, source: path)) }
    do {
      let file = InputFile(path: path, data: try walked.read(path))
      return try SwiftPMResolvedCataloger().catalog(file, in: walked).prepending(diagnostics: [warning])
    } catch {
      return unknown(.skipped(error, source: path))
    }
  }

  /// The directory of a package `catalog` could only list alone because it has neither resolved its
  /// dependencies locally nor a Package.resolved; nil for any other result.
  public static func unresolvedPackage(_ r: CatalogResult) -> RelativePath? {
    guard r.source.lastComponent == "Package.swift", r.completeness == .incomplete(reason: unresolvedWarning)
    else { return nil }
    return r.source.directory
  }

  /// The package alone, for when its dependencies cannot be read: incomplete for `reason`, with `warning`
  /// on its manifest. A package at the scan root is named `rootName`.
  public static func packageOnly(
    _ packageDirectory: RelativePath, rootName: String, reason: String, warning: String
  ) -> CatalogResult {
    let manifest = packageDirectory.appending("Package.swift")
    let id = ComponentID.local(packageDirectory)
    let name = packageDirectory.string == "." ? rootName : packageDirectory.lastComponent
    return CatalogResult(
      ecosystem: .swiftpm, source: manifest, roots: [id],
      components: [Component(id: id, name: name, kind: .application, foundIn: [manifest])], edges: [:],
      completeness: .incomplete(reason: reason),
      diagnostics: [Diagnostic(severity: .warning, source: manifest, message: warning)])
  }

  /// The raw on-disk URL of `path`, which may not be a real path; see `realPath`.
  private func url(_ path: RelativePath) -> URL {
    (try? walked.base.url(path)) ?? root.appendingPathComponent(path.string)
  }
}
