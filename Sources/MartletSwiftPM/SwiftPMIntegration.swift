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
  static let unreadableStateWarning =
    "cannot read .build/workspace-state.json; run `swift package resolve` for a complete graph"

  private let runner: any ToolRunner
  private let root: URL
  private let fs: LocalFileSystem
  /// Files and uninspectable entries of the scan's walk.
  private let listed: Set<RelativePath>
  private let unreadable: Set<RelativePath>
  private let toolchain = ToolchainCache()

  /// - Parameters:
  ///   - root: The scan root; package directories are relative to it.
  ///   - fileSystem: The scan's file system over `root`. After a walk it maps paths to their raw
  ///     on-disk names, which RelativePath does not preserve.
  ///   - walk: The scan's walk of `root`. A `Package.resolved` is read only where it lists the file, so a
  ///     symlinked or excluded one is missing here as it is to `--no-swift`. Defaults to walking `root`
  ///     with the default excludes.
  public init(runner: some ToolRunner, root: URL, fileSystem: LocalFileSystem? = nil, walk: WalkResult? = nil) {
    self.runner = runner
    self.root = Self.realPath(root)
    let fs = fileSystem ?? LocalFileSystem(root: root)
    self.fs = fs
    let walk = walk ?? (try? fs.walk(excluding: .defaults)) ?? WalkResult(files: [], unreadable: [])
    self.listed = Set(walk.files)
    self.unreadable = Set(walk.unreadable)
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
    let workspaceState = packageDirectory.appending(RelativePath(".build/workspace-state.json"))
    guard FileManager.default.fileExists(atPath: url(workspaceState).path) else {
      return resolvedFallback(packageDirectory, reason: Self.unresolvedWarning)
    }
    if let problem = checkoutProblem(packageDirectory) {
      return resolvedFallback(packageDirectory, reason: problem)
    }
    guard let version = await toolchain.version(runner, cwd: root), version >= Self.minimumVersion else {
      return resolvedFallback(packageDirectory, reason: Self.toolchainWarning)
    }
    // A failing tool (for example a stale checkout that --disable-automatic-resolution rejects) still
    // leaves the pins in Package.resolved.
    let message: String
    do {
      return try await native(packageDirectory)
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
  /// each pin of a listed `Package.resolved` needs a dependency at its revision (or registry version).
  /// Local and edited packages need nothing fetched.
  private func checkoutProblem(_ packageDirectory: RelativePath) -> String? {
    let build = packageDirectory.appending(RelativePath(".build"))
    guard let data = try? Data(contentsOf: url(build.appending(RelativePath("workspace-state.json")))),
      let state = try? JSONDecoder().decode(WorkspaceState.self, from: data), state.version == 7
    else { return Self.unreadableStateWarning }

    func isDirectory(_ path: String) -> Bool {
      var isDirectory: ObjCBool = false
      return FileManager.default.fileExists(atPath: url(build.appending(RelativePath(path))).path, isDirectory: &isDirectory)
        && isDirectory.boolValue
    }
    enum Available { case revision(String), version(String), local }
    var available: [String: Available] = [:]
    for dependency in state.object.dependencies {
      let s = dependency.state
      switch (s.name, s.checkoutState?.revision, s.version, dependency.subpath) {
      case ("sourceControlCheckout", let revision?, _, let subpath?):
        guard isDirectory("checkouts/\(subpath)") else { return Self.staleCheckoutsWarning }
        available[dependency.packageRef.identity] = .revision(revision)
      case ("registryDownload", _, let version?, let subpath?):
        guard isDirectory("registry/downloads/\(subpath)") else { return Self.staleCheckoutsWarning }
        available[dependency.packageRef.identity] = .version(version)
      case ("fileSystem", _, _, _), ("edited", _, _, _):
        available[dependency.packageRef.identity] = .local
      default:
        return Self.unreadableStateWarning
      }
    }

    // One that is missing or cannot be read is not compared; the native scan reports it.
    let resolvedPath = packageDirectory.appending(RelativePath("Package.resolved"))
    guard listed.contains(resolvedPath), let resolved = try? Data(contentsOf: url(resolvedPath)),
      let file = try? JSONDecoder().decode(ResolvedFile.self, from: resolved)
    else { return nil }
    for pin in file.pins ?? file.object?.pins ?? [] {
      guard let identity = pin.identity ?? pin.repositoryURL.map(NativeSBOMReader.identity(fromURL:)) else { continue }
      switch (available[identity], pin.state.revision, pin.state.version) {
      case (.local, _, _): continue
      case (.revision(let have), let want?, _) where have == want: continue
      case (.version(let have), nil, let want?) where have == want: continue
      default: return Self.staleCheckoutsWarning
      }
    }
    return nil
  }

  /// The parts of `.build/workspace-state.json` (version 7, written by SwiftPM 6.x) that say what is on disk.
  private struct WorkspaceState: Decodable {
    struct Object: Decodable { let dependencies: [Dependency] }
    struct Dependency: Decodable {
      struct Ref: Decodable { let identity: String }
      struct State: Decodable {
        struct Checkout: Decodable { let revision: String }
        let name: String
        let checkoutState: Checkout?
        let version: String?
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
      return await task.value
    }
  }

  private func native(_ packageDirectory: RelativePath) async throws -> CatalogResult {
    let packagePath = Self.realPath(url(packageDirectory)).path
    let outputDirectory = FileManager.default.temporaryDirectory
      .appendingPathComponent("martlet-sbom-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)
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
    let resolvedPath = packageDirectory.appending(RelativePath("Package.resolved"))
    let resolved = listed.contains(resolvedPath) ? try? Data(contentsOf: url(resolvedPath)) : nil
    let r = try NativeSBOMReader.read(
      cyclonedx: cyclonedx, showDependencies: showDependencies, resolved: resolved,
      packageDirectory: packageDirectory, scanRoot: root.path)
    // One that is there but cannot be read is reported like a malformed one; the reader marks the graph
    // incomplete when a package needed its revision.
    guard resolved == nil, listed.contains(resolvedPath) || unreadable.contains(resolvedPath) else { return r }
    let warning = Diagnostic(
      severity: .warning, source: resolvedPath, message: "Revisions unavailable: Package.resolved cannot be read")
    return CatalogResult(
      ecosystem: r.ecosystem, source: r.source, roots: r.roots, components: r.components, edges: r.edges,
      completeness: r.completeness, diagnostics: r.diagnostics + [warning], project: r.project)
  }

  /// Runs `swift package --package-path <path> <subcommand> --disable-automatic-resolution <args>` and
  /// returns stdout; a non-zero exit carries the last 20 lines of stderr, with credentials removed from
  /// URLs. Without automatic resolution a stale checkout fails the command instead of fetching or rewriting
  /// `Package.resolved`.
  @discardableResult
  private func swiftPackage(_ packagePath: String, _ subcommand: String, _ args: [String]) async throws -> Data {
    let output = try await runner.run(
      "swift", ["package", "--package-path", packagePath, subcommand, "--disable-automatic-resolution"] + args,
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
    let path = packageDirectory.appending(RelativePath("Package.resolved"))
    var warning = Diagnostic(severity: .warning, source: path, message: message ?? reason)
    // Without Package.resolved the warning belongs to the manifest, the only file that exists.
    guard listed.contains(path) || unreadable.contains(path) else {
      warning = Diagnostic(
        severity: .warning, source: packageDirectory.appending(RelativePath("Package.swift")),
        message: warning.message)
      return rootOnly(packageDirectory, completeness: .incomplete(reason: reason), diagnostics: [warning])
    }
    // A file that cannot be read or parsed is reported like the file loop reports it, as with `--no-swift`.
    func unknown(_ message: String) -> CatalogResult {
      let error = Diagnostic(severity: .error, source: path, message: message)
      let r = SwiftPMResolvedCataloger().unknownResult(for: path, diagnostic: error)
      return CatalogResult(
        ecosystem: r.ecosystem, source: r.source, roots: r.roots, components: r.components, edges: r.edges,
        completeness: r.completeness, diagnostics: [warning] + r.diagnostics, project: r.project)
    }
    // An entry the walk could not inspect may be a symlink, so it is not opened.
    guard listed.contains(path) else { return unknown("Skipped: cannot be read") }
    do {
      let file = InputFile(path: path, data: try Data(contentsOf: url(path)))
      let r = try SwiftPMResolvedCataloger().catalog(file, in: fs)
      return CatalogResult(
        ecosystem: r.ecosystem, source: r.source, roots: r.roots, components: r.components, edges: r.edges,
        completeness: r.completeness, diagnostics: [warning] + r.diagnostics, project: r.project)
    } catch {
      return unknown("Skipped: \(plainDescription(error))")
    }
  }

  /// Only the root package, for when its dependencies cannot be read.
  private func rootOnly(
    _ packageDirectory: RelativePath, completeness: Completeness, diagnostics: [Diagnostic]
  ) -> CatalogResult {
    let manifest = packageDirectory.appending(RelativePath("Package.swift"))
    let id = ComponentID.local(packageDirectory)
    let name = packageDirectory.string == "." ? root.lastPathComponent : String(packageDirectory.string.split(separator: "/").last!)
    return CatalogResult(
      ecosystem: .swiftpm, source: manifest, roots: [id],
      components: [Component(id: id, name: name, kind: .application, foundIn: [manifest])], edges: [:], completeness: completeness,
      diagnostics: diagnostics)
  }

  /// The raw on-disk URL of `path`, which may not be a real path; see `realPath`.
  private func url(_ path: RelativePath) -> URL {
    (try? fs.url(path)) ?? root.appendingPathComponent(path.string)
  }
}
