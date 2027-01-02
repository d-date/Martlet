import Foundation
import MartletCatalogers
import MartletCrypto
import MartletModel
import MartletSwiftPM

public struct ScanOptions: Sendable {
  public var root: URL
  public var excludes: ExcludeRules
  public var ecosystems: Set<Ecosystem>
  /// Catalog SwiftPM packages through the toolchain instead of reading their `Package.resolved`.
  public var useSwift: Bool
  public var includeDev: Bool
  /// Name of the top-level component; defaults to the root directory's name.
  public var name: String?
  /// Xcode's SourcePackages directory (`checkouts/` and `workspace-state.json`), read for the license
  /// files of Xcode projects' packages. Never found automatically.
  public var sourcePackages: URL?
  /// NuGet's global packages folder, read for the nuspec of each NuGet package. nil reads none.
  public var nugetPackages: URL?
  /// Gradle user home (`GRADLE_USER_HOME`) whose cached POMs declare Maven components' licenses; nil reads none.
  public var gradleUserHome: URL?
  /// Run CryptoScanner over the walked files and attach the result to the document.
  public var detectCrypto: Bool

  public init(
    root: URL, excludes: ExcludeRules = .defaults, ecosystems: Set<Ecosystem> = Set(Ecosystem.allCases),
    useSwift: Bool = true, includeDev: Bool = false, name: String? = nil, sourcePackages: URL? = nil,
    nugetPackages: URL? = nil, gradleUserHome: URL? = nil, detectCrypto: Bool = false
  ) {
    self.root = root
    self.sourcePackages = sourcePackages
    self.nugetPackages = nugetPackages
    self.gradleUserHome = gradleUserHome
    self.excludes = excludes
    self.ecosystems = ecosystems
    self.useSwift = useSwift
    self.includeDev = includeDev
    self.name = name
    self.detectCrypto = detectCrypto
  }

  /// The top-level component's name: `name`, else the root directory's name, else `sbom` for a filesystem root.
  public var rootName: String { name ?? Self.directoryName(root) }

  static func directoryName(_ url: URL) -> String {
    let last = url.standardizedFileURL.lastPathComponent
    return last.isEmpty || last == "/" ? "sbom" : last
  }
}

/// One project's document from `Scanner.scanSplit()`.
public struct ProjectDocument: Sendable {
  public let project: RelativePath
  public let document: SBOMDocument
}

/// What `Scanner.scanSplit()` found: one document per project, in project order, and every diagnostic
/// of the scan (each document's `diagnostics` holds only its own project's).
public struct SplitScan: Sendable {
  public let documents: [ProjectDocument]
  public let diagnostics: [Diagnostic]
}

/// Walks a repository, catalogs every input it finds and assembles one document, or one per project.
public struct Scanner {
  private let options: ScanOptions
  private let runner: any ToolRunner

  public init(options: ScanOptions, runner: some ToolRunner) {
    self.options = options
    self.runner = runner
  }

  public func scan() async throws -> SBOMDocument {
    let collected = try await collect()
    let assembled = DocumentAssembler.assemble(
      results: collected.results, rootName: options.rootName, includeDev: options.includeDev)
    var crypto: CryptoInventory? = nil
    var cryptoDiags: [Diagnostic] = []
    if options.detectCrypto {
      let result = await CryptoScanner.scan(
        files: collected.walked.walk.files,
        fileSystem: collected.walked)
      crypto = result.inventory
      cryptoDiags = result.diagnostics
    }
    return SBOMDocument(
      root: assembled.root, inventory: assembled.inventory,
      diagnostics: collected.diagnostics + assembled.diagnostics + cryptoDiags,
      crypto: crypto)
  }

  /// One document per project, each assembled from that project's results alone, so it is the same
  /// whatever else the tree holds. The scan root's project is named like `scan()`'s top level; any other
  /// is named after its directory unless a result names it (a SwiftPM root package).
  public func scanSplit() async throws -> SplitScan {
    let collected = try await collect()
    let byProject = Dictionary(grouping: collected.results + collected.covered) { $0.project ?? $0.source.directory }
    let projects = byProject.keys.sorted()
    var crypto: [RelativePath: (inventory: CryptoInventory, diagnostics: [Diagnostic])] = [:]
    var orphanDiagnostics: [Diagnostic] = []
    if options.detectCrypto {
      // Each file goes to the deepest project directory containing it, and each project is scanned on its
      // own, so its providers link to its own components and its CBOM is what it would be alone.
      var owned: [RelativePath: [RelativePath]] = [:]
      var orphans: [RelativePath] = []
      for file in collected.walked.walk.files {
        let owner = projects.filter { $0 == RelativePath(".") || file.string.hasPrefix($0.string + "/") }
          .max { $0.string.count < $1.string.count }
        if let owner { owned[owner, default: []].append(file) } else { orphans.append(file) }
      }
      for project in projects {
        crypto[project] = await CryptoScanner.scan(files: owned[project] ?? [], fileSystem: collected.walked)
      }
      // No document is written for these files, so a detection here would otherwise vanish silently.
      for file in orphans {
        let result = await CryptoScanner.scan(files: [file], fileSystem: collected.walked)
        orphanDiagnostics += result.diagnostics
        if !result.inventory.assets.isEmpty {
          orphanDiagnostics.append(
            Diagnostic(
              severity: .warning, source: file,
              message: "Crypto assets in this file are not in any CBOM because it belongs to no project"))
        }
      }
    }
    let documents = projects.map { project in
      let assembled = DocumentAssembler.assemble(
        results: byProject[project]!, rootName: project == RelativePath(".") ? options.rootName : project.lastComponent,
        includeDev: options.includeDev, top: project)
      return ProjectDocument(
        project: project,
        document: SBOMDocument(
          root: assembled.root, inventory: assembled.inventory,
          diagnostics: assembled.diagnostics + (crypto[project]?.diagnostics ?? []),
          crypto: crypto[project]?.inventory))
    }
    // With no project there is no file to write, which a caller would otherwise not notice.
    let empty =
      documents.isEmpty
      ? [Diagnostic(severity: .warning, source: RelativePath("."), message: "No project found, so no SBOM is written")]
      : []
    return SplitScan(
      documents: documents,
      diagnostics: collected.diagnostics + documents.flatMap(\.document.diagnostics) + orphanDiagnostics + empty)
  }

  /// Every result with its licenses, after packages another graph covers are dropped, and the
  /// diagnostics that belong to no result. `covered` holds each dropped package as its part of the graph
  /// covering it, for a split scan to keep as its own project.
  private func collect() async throws -> (
    results: [CatalogResult], diagnostics: [Diagnostic], walked: WalkedFileSystem, covered: [CatalogResult]
  ) {
    let fs = LocalFileSystem(root: options.root)
    let walk = try fs.walk(excluding: options.excludes)
    let walked = WalkedFileSystem(base: fs, walk: walk)

    let packages =
      options.useSwift && options.ecosystems.contains(.swiftpm)
      ? walk.files.filter { $0.lastComponent == "Package.swift" }.map(\.directory) : []
    // The integration reads these itself when it falls back.
    let handled = Set(packages.map { $0.appending("Package.resolved") })

    let inputs = Self.catalogInputs(
      walked, ecosystems: options.ecosystems, handled: handled, isDirectory: { isDirectory($0, in: fs) })
    var results = inputs.results
    let integration = SwiftPMIntegration(runner: runner, root: options.root, walked: walked)
    for package in packages {
      results.append(await integration.catalog(packageDirectory: package))
    }
    // `fs` is the instance that walked, so paths resolve to the raw names the walk saw.
    let sourcePackages = options.sourcePackages.map { LocalFileSystem(root: $0) }
    let nugetPackages = options.nugetPackages.map { LocalFileSystem(root: $0) }
    let gradleUserHome = options.gradleUserHome.map { LocalFileSystem(root: $0) }
    results = results.map {
      MavenPOMLicenses.enrich(
        NuGetLicenses.enrich(
          LicenseEnricher.enrich(
            SwiftCheckouts.locate($0, in: fs, sourcePackages: sourcePackages), in: fs, sourcePackages: sourcePackages),
          packages: nugetPackages),
        gradleUserHome: gradleUserHome)
    }
    let coverage = Self.droppingCoveredPackages(results, includeDev: options.includeDev)
    results = coverage.results

    // Without the toolchain a package is read from its Package.resolved; one without it still counts as a project.
    if !options.useSwift && options.ecosystems.contains(.swiftpm) {
      results += Self.manifestsWithoutResolvedFile(walked).map {
        SwiftPMIntegration.packageOnly(
          $0, rootName: ScanOptions.directoryName(options.root), reason: Self.unresolvedReason,
          warning: Self.unresolvedReason)
      }
    }
    return (
      results, Self.skipWarnings(walk) + Self.defaultExclusionNotes(walk) + inputs.diagnostics + coverage.notes,
      walked, coverage.covered)
  }

  /// A package the integration could only list alone for want of resolving, but that another package's
  /// complete SwiftPM graph lists (as a path dependency), is described there in full: its section is
  /// dropped and its warning becomes a note. Complete results are never dropped, so the outcome does not
  /// depend on result order. A dev-only dependency covers it only with `includeDev`, since it is pruned
  /// otherwise. `covered` is each dropped package as the part of its covering graph reachable from it.
  static func droppingCoveredPackages(
    _ results: [CatalogResult], includeDev: Bool
  ) -> (results: [CatalogResult], notes: [Diagnostic], covered: [CatalogResult]) {
    let complete = results.filter { $0.ecosystem == .swiftpm && $0.completeness == .complete }
    var notes: [Diagnostic] = []
    var covered: [CatalogResult] = []
    let kept = results.filter { r in
      guard let package = SwiftPMIntegration.unresolvedPackage(r) else { return true }
      let id = ComponentID.local(package)
      let covering = complete.filter { other in
        other.components.contains { $0.id == id && (includeDev || $0.scope != .optional) }
      }
      guard let by = covering.min(by: { $0.source < $1.source }) else { return true }
      covered.append(subgraph(of: by, from: id, as: r))
      notes.append(
        Diagnostic(
          severity: .note, source: r.source,
          message: "Not resolved locally; covered by the dependency graph of \(by.source.string)"))
      return false
    }
    return (kept, notes.sorted { ($0.source?.string ?? "") < ($1.source?.string ?? "") }, covered)
  }

  /// What `graph` lists from `id` on, as `package`'s complete result.
  private static func subgraph(of graph: CatalogResult, from id: ComponentID, as package: CatalogResult) -> CatalogResult {
    var reachable: Set<ComponentID> = []
    var pending = [id]
    while let next = pending.popLast() {
      if reachable.insert(next).inserted { pending += graph.edges[next] ?? [] }
    }
    return CatalogResult(
      ecosystem: .swiftpm, source: package.source, roots: [id],
      components: graph.components.filter { reachable.contains($0.id) },
      edges: graph.edges.filter { reachable.contains($0.key) }, completeness: .complete, project: package.project,
      packageDirectories: graph.packageDirectories.filter { reachable.contains($0.key) })
  }

  /// Ecosystems whose catalogers run; see `catalogInputs`.
  private static func selectable(_ ecosystems: Set<Ecosystem>) -> Set<Ecosystem> {
    ecosystems.union(ecosystems.contains(.xcode) ? [.swiftpm] : [])
  }

  /// npm installs from npm-shrinkwrap.json and ignores a package-lock.json beside it, so the note for a
  /// package-lock.json with a shrinkwrap the walk found, readable or not; nil for any other path. A
  /// shrinkwrap the walk could not read still wins with its unknown section.
  static func shrinkwrapPrecedenceNote(
    _ path: RelativePath, ecosystems: Set<Ecosystem>, walked: (RelativePath) -> Bool
  ) -> Diagnostic? {
    guard path.lastComponent == "package-lock.json", ecosystems.contains(.npm),
      walked(path.directory.appending("npm-shrinkwrap.json"))
    else { return nil }
    return Diagnostic(severity: .note, source: path, message: "Ignored: npm-shrinkwrap.json takes precedence")
  }

  /// Sections for every input the walk listed or could not read; `handled` files are reported by the
  /// Swift path instead. A file that fails, or an unreadable entry named like an input file, is kept as an
  /// unknown section of its project with the error. What an unreadable directory holds is unknown for
  /// every ecosystem scanned, and so is a collision where any colliding entry is a directory (the walk
  /// records that, since `isDirectory` sees only one of them); any other unreadable entry only gets a
  /// warning.
  static func catalogInputs(
    _ walked: WalkedFileSystem, ecosystems: Set<Ecosystem>, handled: Set<RelativePath>,
    isDirectory: (RelativePath) -> Bool
  ) -> (results: [CatalogResult], diagnostics: [Diagnostic]) {
    var results: [CatalogResult] = []
    var diagnostics: [Diagnostic] = []
    var inputs = walked.walk.files.filter { !handled.contains($0) }
    for (path, reason) in walked.walk.unreadable.sorted(by: { $0.key < $1.key }) where !handled.contains(path) {
      let directory = if case .collision(_, let hasDirectory) = reason { hasDirectory } else { isDirectory(path) }
      guard directory else {
        inputs.append(path)
        continue
      }
      diagnostics.append(.skipped(Diagnostic.cannotBeRead, severity: .warning, source: path))
      results += ecosystems.sorted().map { .unknown(ecosystem: $0, source: path, project: path) }
    }
    for path in inputs.sorted() {
      if let note = shrinkwrapPrecedenceNote(path, ecosystems: ecosystems, walked: walked.exists) {
        diagnostics.append(note)
        continue
      }
      let readable = walked.status(path) == .file
      // The resolved cataloger is registered as .swiftpm but reports Xcode projects as .xcode, so it runs
      // for either, and results are filtered on their own ecosystem.
      let catalogers = CatalogerRegistry.catalogers(for: path, enabled: selectable(ecosystems))
      var found: [CatalogResult] = []
      if !catalogers.isEmpty {
        // An unreadable entry is reported like a lockfile that cannot be read (README "Exit codes").
        let data: Result<Data, any Error> = readable ? Result { try walked.read(path) } : .failure(CannotBeRead())
        found = catalogers.map { cataloger in
          do {
            return try cataloger.catalog(InputFile(path: path, data: data.get()), in: walked)
          } catch {
            return cataloger.unknownResult(for: path, diagnostic: .skipped(error, source: path))
          }
        }.filter { ecosystems.contains($0.ecosystem) }
      }
      if !readable {
        // A package is a project even when its manifest cannot be read. A Package.resolved beside it,
        // readable or not, already gives the package its section.
        if path.lastComponent == "Package.swift", ecosystems.contains(.swiftpm),
          !walked.exists(path.directory.appending("Package.resolved"))
        {
          found.append(.unknown(ecosystem: .swiftpm, source: path, diagnostics: [.skipped(CannotBeRead(), source: path)]))
        }
        if found.isEmpty { diagnostics.append(.skipped(Diagnostic.cannotBeRead, severity: .warning, source: path)) }
      }
      results += found
    }
    return (results, diagnostics)
  }

  private struct CannotBeRead: LocalizedError {
    var errorDescription: String? { Diagnostic.cannotBeRead }
  }

  /// A note for each directory skipped by a default name that can also hold a real project.
  static func defaultExclusionNotes(_ walk: WalkResult) -> [Diagnostic] {
    walk.ambiguousDefaultExclusions.map {
      Diagnostic(
        severity: .note, source: $0,
        message: "Skipped by the default exclude '\($0.lastComponent)'; to scan it, pass --no-default-excludes and "
          + "--exclude for the directories that should stay skipped (such as node_modules and .build)")
    }
  }

  /// Why each colliding path or rejected name is also reported as one that cannot be read.
  static func skipWarnings(_ walk: WalkResult) -> [Diagnostic] {
    walk.unreadable.keys.sorted().compactMap { path in
      let reason: String
      switch walk.unreadable[path]! {
      case .unreadable: return nil
      case .collision(let names, _):
        reason = names.map { "'\($0)'" }.joined(separator: " and ")
          + " have the same path once `\\` is read as `/` and names are NFC-normalized"
      case .rejectedName(let name):
        reason = "'\(name)' does not read as a path below its directory once `\\` is read as `/`"
      }
      return .skipped(reason, severity: .warning, source: path)
    }
  }

  /// Directories of the walk's Package.swift files that have no Package.resolved beside them. One the walk
  /// could not read is reported as an unknown section by `catalogInputs` instead.
  static func manifestsWithoutResolvedFile(_ walked: WalkedFileSystem) -> [RelativePath] {
    walked.walk.files.filter { $0.lastComponent == "Package.swift" }.map(\.directory)
      .filter { !walked.exists($0.appending("Package.resolved")) }
  }

  /// Root is excluded: an unreadable root fails the walk instead.
  private func isDirectory(_ path: RelativePath, in fs: LocalFileSystem) -> Bool {
    var isDirectory: ObjCBool = false
    guard path.string != ".", let url = try? fs.url(path) else { return false }
    return FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) && isDirectory.boolValue
  }

  /// The package may have no dependencies, and then it never gets a Package.resolved; Martlet cannot tell
  /// without evaluating the manifest, so it stays incomplete either way.
  static let unresolvedReason =
    "Package.swift without Package.resolved: its dependencies are unknown. A package with no dependencies has none to resolve; otherwise resolve them or run with Swift 6.4"
}
