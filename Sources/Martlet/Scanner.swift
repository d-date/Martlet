import Foundation
import MartletCatalogers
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

  public init(
    root: URL, excludes: ExcludeRules = .defaults, ecosystems: Set<Ecosystem> = Set(Ecosystem.allCases),
    useSwift: Bool = true, includeDev: Bool = false, name: String? = nil
  ) {
    self.root = root
    self.excludes = excludes
    self.ecosystems = ecosystems
    self.useSwift = useSwift
    self.includeDev = includeDev
    self.name = name
  }

  /// The top-level component's name: `name`, else the root directory's name, else `sbom` for a filesystem root.
  public var rootName: String { name ?? Self.directoryName(root) }

  static func directoryName(_ url: URL) -> String {
    let last = url.standardizedFileURL.lastPathComponent
    return last.isEmpty || last == "/" ? "sbom" : last
  }
}

/// Walks a repository, catalogs every input it finds and assembles one document.
public struct Scanner {
  private let options: ScanOptions
  private let runner: any ToolRunner

  public init(options: ScanOptions, runner: some ToolRunner) {
    self.options = options
    self.runner = runner
  }

  public func scan() async throws -> SBOMDocument {
    let fs = LocalFileSystem(root: options.root)
    let walk = try fs.walk(excluding: options.excludes)
    let selectable = Self.selectable(options.ecosystems)

    let packages =
      options.useSwift && options.ecosystems.contains(.swiftpm)
      ? walk.files.filter { $0.string.split(separator: "/").last == "Package.swift" }.map(\.directory) : []
    // The integration reads these itself when it falls back.
    let handled = Set(packages.map { $0.appending(RelativePath("Package.resolved")) })

    let unreadable = Self.unreadableResults(
      walk.unreadable, files: walk.files, ecosystems: options.ecosystems, handled: handled, isDirectory: { isDirectory($0, in: fs) })
    var results = unreadable.results
    let integration = SwiftPMIntegration(runner: runner, root: options.root, fileSystem: fs, walk: walk)
    for package in packages {
      results.append(await integration.catalog(packageDirectory: package))
    }

    // Without the toolchain a package is read from its Package.resolved; one without it still counts as a project.
    if !options.useSwift && options.ecosystems.contains(.swiftpm) {
      results += Self.manifestsWithoutResolvedFile(walk).map(unresolvedPackage)
    }

    let walked = WalkedFileSystem(base: fs, walk: walk)
    var notes: [Diagnostic] = []
    for path in walk.files where !handled.contains(path) {
      if let note = Self.shrinkwrapPrecedenceNote(path, ecosystems: options.ecosystems, walked: walked.exists) {
        notes.append(note)
        continue
      }
      // The resolved cataloger is registered as .swiftpm but reports Xcode projects as .xcode, so it runs
      // for either, and results are filtered on their own ecosystem below.
      let catalogers = CatalogerRegistry.catalogers(for: path, enabled: selectable)
      guard !catalogers.isEmpty else { continue }
      let data: Result<Data, any Error> = Result { try fs.read(path) }
      for cataloger in catalogers {
        // A file that fails is kept as an unknown section of its project, with the error.
        let result: CatalogResult
        do {
          result = try cataloger.catalog(InputFile(path: path, data: data.get()), in: walked)
        } catch {
          let diagnostic = Diagnostic(severity: .error, source: path, message: "Skipped: \(plainDescription(error))")
          result = cataloger.unknownResult(for: path, diagnostic: diagnostic)
        }
        if options.ecosystems.contains(result.ecosystem) { results.append(result) }
      }
    }

    let assembled = DocumentAssembler.assemble(
      results: results, rootName: options.rootName,
      includeDev: options.includeDev)
    return SBOMDocument(
      root: assembled.root, inventory: assembled.inventory, diagnostics: Self.collisionWarnings(walk) + Self.rejectedNameWarnings(walk) + unreadable.diagnostics + notes + assembled.diagnostics)
  }

  /// Ecosystems whose catalogers run; see the file loop in `scan`.
  private static func selectable(_ ecosystems: Set<Ecosystem>) -> Set<Ecosystem> {
    ecosystems.union(ecosystems.contains(.xcode) ? [.swiftpm] : [])
  }

  /// npm installs from npm-shrinkwrap.json and ignores a package-lock.json beside it, so the note for a
  /// package-lock.json with a shrinkwrap the walk found, readable or not; nil for any other path. A
  /// shrinkwrap the walk could not read still wins; its unknown section comes from `unreadableResults`.
  static func shrinkwrapPrecedenceNote(
    _ path: RelativePath, ecosystems: Set<Ecosystem>, walked: (RelativePath) -> Bool
  ) -> Diagnostic? {
    guard path.string.split(separator: "/").last == "package-lock.json", ecosystems.contains(.npm),
      walked(path.directory.appending(RelativePath("npm-shrinkwrap.json")))
    else { return nil }
    return Diagnostic(severity: .note, source: path, message: "Ignored: npm-shrinkwrap.json takes precedence")
  }

  /// Sections for entries the walk could not read. What an unreadable directory holds is unknown for
  /// every ecosystem scanned; an unreadable entry named like an input file, or a Package.swift without a
  /// Package.resolved in `files` or `unreadable`, is that file's unknown section and carries an error.
  /// Any other entry only gets a warning. `handled` files are reported by the Swift path instead.
  static func unreadableResults(
    _ unreadable: [RelativePath], files: [RelativePath], ecosystems: Set<Ecosystem>, handled: Set<RelativePath>,
    isDirectory: (RelativePath) -> Bool
  ) -> (results: [CatalogResult], diagnostics: [Diagnostic]) {
    var results: [CatalogResult] = []
    var diagnostics: [Diagnostic] = []
    for path in unreadable where !handled.contains(path) {
      let warning = Diagnostic(severity: .warning, source: path, message: "Skipped: cannot be read")
      if isDirectory(path) {
        diagnostics.append(warning)
        results += ecosystems.sorted().map {
          CatalogResult(
            ecosystem: $0, source: path, roots: [], components: [], edges: [:], completeness: .unknown,
            project: path)
        }
        continue
      }
      if let note = shrinkwrapPrecedenceNote(
        path, ecosystems: ecosystems, walked: { files.contains($0) || unreadable.contains($0) })
      {
        diagnostics.append(note)
        continue
      }
      // Reported like a lockfile that cannot be read (README "Exit codes").
      let error = Diagnostic(severity: .error, source: path, message: warning.message)
      var unknown = CatalogerRegistry.catalogers(for: path, enabled: selectable(ecosystems))
        .map { $0.unknownResult(for: path, diagnostic: error) }.filter { ecosystems.contains($0.ecosystem) }
      // A package is a project even when its manifest cannot be read. A Package.resolved beside it,
      // readable or not, already gives the package its section.
      let resolved = path.directory.appending(RelativePath("Package.resolved"))
      if path.string.split(separator: "/").last == "Package.swift", ecosystems.contains(.swiftpm),
        !files.contains(resolved), !unreadable.contains(resolved)
      {
        unknown.append(
          CatalogResult(
            ecosystem: .swiftpm, source: path, roots: [], components: [], edges: [:], completeness: .unknown,
            diagnostics: [error]))
      }
      if unknown.isEmpty { diagnostics.append(warning) }
      results += unknown
    }
    return (results, diagnostics)
  }

  /// Why each colliding path is also reported as one that cannot be read.
  static func collisionWarnings(_ walk: WalkResult) -> [Diagnostic] {
    walk.collisions.keys.sorted().map { path in
      let names = walk.collisions[path]!.map { "'\($0)'" }.joined(separator: " and ")
      return Diagnostic(
        severity: .warning, source: path,
        message: "Skipped: \(names) have the same path once `\\` is read as `/` and names are NFC-normalized")
    }
  }

  /// Why each rejected name is also reported as one that cannot be read.
  static func rejectedNameWarnings(_ walk: WalkResult) -> [Diagnostic] {
    walk.rejectedNames.keys.sorted().map { path in
      Diagnostic(
        severity: .warning, source: path,
        message: "Skipped: '\(walk.rejectedNames[path]!)' does not read as a path below its directory once `\\` is read as `/`")
    }
  }

  /// Directories of the walk's Package.swift files that have no Package.resolved beside them. One the walk
  /// could not read is reported as an unknown section by `unreadableResults` instead.
  static func manifestsWithoutResolvedFile(_ walk: WalkResult) -> [RelativePath] {
    let files = Set(walk.files + walk.unreadable)
    return walk.files.filter { $0.string.split(separator: "/").last == "Package.swift" }.map(\.directory)
      .filter { !files.contains($0.appending(RelativePath("Package.resolved"))) }
  }

  /// Root is excluded: an unreadable root fails the walk instead.
  private func isDirectory(_ path: RelativePath, in fs: LocalFileSystem) -> Bool {
    var isDirectory: ObjCBool = false
    guard path.string != ".", let url = try? fs.url(path) else { return false }
    return FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) && isDirectory.boolValue
  }

  static let unresolvedReason =
    "Package.swift without Package.resolved; run with Swift 6.4 or resolve dependencies"

  /// The package alone, for a manifest whose dependencies cannot be read without the toolchain.
  private func unresolvedPackage(_ directory: RelativePath) -> CatalogResult {
    let manifest = directory.appending(RelativePath("Package.swift"))
    let id = ComponentID.local(directory)
    let name = directory.string == "." ? ScanOptions.directoryName(options.root)
      : String(directory.string.split(separator: "/").last!)
    return CatalogResult(
      ecosystem: .swiftpm, source: manifest, roots: [id],
      components: [Component(id: id, name: name, kind: .application, foundIn: [manifest])], edges: [:],
      completeness: .incomplete(reason: Self.unresolvedReason),
      diagnostics: [Diagnostic(severity: .warning, source: manifest, message: Self.unresolvedReason)])
  }
}

/// The scan's file system as catalogers see it: a file the walk did not list, such as a symlink or an
/// excluded file, is missing, as a skipped Package.resolved is to the Swift path.
private struct WalkedFileSystem: ReadOnlyFileSystem {
  let base: LocalFileSystem
  let files: Set<RelativePath>
  let unreadable: Set<RelativePath>

  init(base: LocalFileSystem, walk: WalkResult) {
    self.base = base
    files = Set(walk.files)
    unreadable = Set(walk.unreadable)
  }

  func read(_ p: RelativePath) throws -> Data {
    // An entry the walk could not inspect may be a symlink, so it is not opened either.
    guard files.contains(p) else { throw NotListed(path: p) }
    return try base.read(p)
  }

  struct NotListed: Error { let path: RelativePath }

  func exists(_ p: RelativePath) -> Bool { files.contains(p) || unreadable.contains(p) }

  func walk(excluding rules: ExcludeRules) throws -> WalkResult { try base.walk(excluding: rules) }
}
