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
    var diagnostics = walk.unreadable.map {
      Diagnostic(severity: .warning, source: $0, message: "Skipped: cannot be read")
    }
    var results: [CatalogResult] = []

    let packages =
      options.useSwift && options.ecosystems.contains(.swiftpm)
      ? walk.files.filter { $0.string.split(separator: "/").last == "Package.swift" }.map(\.directory) : []
    let integration = SwiftPMIntegration(runner: runner, root: options.root)
    for package in packages {
      results.append(await integration.catalog(packageDirectory: package))
    }

    // The integration reads these itself when it falls back.
    let handled = Set(packages.map { $0.appending(RelativePath("Package.resolved")) })
    for path in walk.files where !handled.contains(path) {
      // Filter on each result's ecosystem: one cataloger can report more than one (SwiftPM and Xcode).
      let catalogers = CatalogerRegistry.catalogers(for: path, enabled: Set(Ecosystem.allCases))
      guard !catalogers.isEmpty else { continue }
      let file: InputFile
      do {
        file = InputFile(path: path, data: try fs.read(path))
      } catch {
        diagnostics.append(Diagnostic(severity: .error, source: path, message: "Skipped: \(error)"))
        continue
      }
      for cataloger in catalogers {
        do {
          let result = try cataloger.catalog(file, in: fs)
          if options.ecosystems.contains(result.ecosystem) { results.append(result) }
        } catch {
          diagnostics.append(Diagnostic(severity: .error, source: path, message: "Skipped: \(error)"))
        }
      }
    }

    let assembled = DocumentAssembler.assemble(
      results: results, rootName: options.name ?? options.root.standardizedFileURL.lastPathComponent,
      includeDev: options.includeDev)
    return SBOMDocument(
      root: assembled.root, inventory: assembled.inventory, diagnostics: diagnostics + assembled.diagnostics)
  }
}
