import Foundation
import MartletCatalogers
import MartletModel

public struct NativeSBOMError: Error, Equatable {
  public let message: String
}

/// Combines `swift package generate-sbom` (CycloneDX) with `swift package show-dependencies --format json`
/// into a product-level graph.
///
/// The native SBOM supplies packages, products and product edges; show-dependencies supplies each
/// package's URL or path and version, keyed by identity (the bom-ref before `:`).
public enum NativeSBOMReader {
  /// - Parameters:
  ///   - packageDirectory: The root package's directory, relative to the scan root.
  ///   - scanRoot: Absolute path of the scan root, used to make path dependencies relative.
  public static func read(
    cyclonedx: Data, showDependencies: Data, resolved: Data?, packageDirectory: RelativePath, scanRoot: String
  ) throws -> CatalogResult {
    let decoder = JSONDecoder()
    let bom: BOM
    let tree: DependencyNode
    do {
      bom = try decoder.decode(BOM.self, from: cyclonedx)
      tree = try decoder.decode(DependencyNode.self, from: showDependencies)
    } catch {
      throw NativeSBOMError(message: "cannot read SwiftPM output: \(error)")
    }

    let manifest = packageDirectory.appending(RelativePath("Package.swift"))
    var diagnostics = [
      Diagnostic(
        severity: .warning, source: manifest,
        message: "swift package generate-sbom ignores build-time conditionals (platforms, traits); "
          + "the graph may list dependencies a given build does not use")
    ]
    let revisions = revisionsByID(resolved, packageDirectory: packageDirectory, diagnostics: &diagnostics)

    var nodes: [String: DependencyNode] = [:]
    tree.visit { nodes[$0.identity] = nodes[$0.identity] ?? $0 }

    // Packages first, so products can find their parent.
    var idsByRef: [String: ComponentID] = [:]
    var components: [ComponentID: Component] = [:]
    var skipped = false
    for entry in bom.components where entry.entity == "swift-package" {
      let identity = entry.identity
      guard let node = nodes[identity] else {
        diagnostics.append(Diagnostic(severity: .warning, source: manifest, message: "Skipped package '\(identity)': not in show-dependencies output"))
        skipped = true
        continue
      }
      let version = node.version == "unspecified" ? nil : node.version
      let component: Component
      if identity == tree.identity {
        component = Component(id: .local(packageDirectory), name: node.name, kind: entry.kind, foundIn: [manifest])
      } else if let path = localPath(node.url) {
        component = Component(
          id: .local(relative(path, to: scanRoot)), name: node.name, version: version, kind: entry.kind,
          foundIn: [manifest])
      } else if let purl = PackageURL.swift(gitURL: node.url, version: version) {
        let id = ComponentID.purl(purl)
        component = Component(
          id: id, purl: purl, name: node.name, version: version, kind: entry.kind,
          vcs: VCSReference(url: node.url, revision: revisions[id]), foundIn: [manifest])
      } else if let purl = registryURL(identity: identity, url: node.url, version: version) {
        component = Component(
          id: .purl(purl), purl: purl, name: node.name, version: version, kind: entry.kind, foundIn: [manifest])
      } else {
        diagnostics.append(Diagnostic(severity: .warning, source: manifest, message: "Skipped package '\(identity)': cannot derive a package URL from '\(node.url)'"))
        skipped = true
        continue
      }
      idsByRef[entry.ref] = component.id
      components[component.id] = component
    }

    var parents: [ComponentID: ComponentID] = [:]
    for entry in bom.components where entry.entity == "swift-product" {
      guard let packageID = idsByRef[entry.identity], let package = components[packageID] else { continue }
      let id = packageID.product(entry.name)
      idsByRef[entry.ref] = id
      parents[id] = packageID
      components[id] = Component(
        id: id, name: entry.name, version: package.version, kind: entry.kind, parent: packageID, foundIn: [manifest])
    }

    var edges: [ComponentID: Set<ComponentID>] = [:]
    for dependency in bom.dependencies ?? [] {
      guard let from = idsByRef[dependency.ref] else { continue }
      // A package's edge to its own product is expressed by `parent` instead.
      let targets = (dependency.dependsOn ?? []).compactMap { idsByRef[$0] }.filter { parents[$0] != from }
      if !targets.isEmpty { edges[from, default: []].formUnion(targets) }
    }

    return CatalogResult(
      ecosystem: .swiftpm, source: manifest, roots: [.local(packageDirectory)],
      components: components.values.sorted { $0.id < $1.id }, edges: edges,
      completeness: skipped ? .incomplete(reason: "some SwiftPM packages could not be identified") : .complete,
      diagnostics: diagnostics)
  }

  /// Revisions from `Package.resolved`, keyed by the component ID the resolved cataloger derives for
  /// each pin. Matching on that ID (URL plus version) rather than identity also covers v1 files.
  private static func revisionsByID(
    _ resolved: Data?, packageDirectory: RelativePath, diagnostics: inout [Diagnostic]
  ) -> [ComponentID: String] {
    guard let resolved else { return [:] }
    let path = packageDirectory.appending(RelativePath("Package.resolved"))
    do {
      let result = try SwiftPMResolvedCataloger().catalog(InputFile(path: path, data: resolved), in: InMemoryFileSystem([:]))
      return Dictionary(result.components.compactMap { c in c.vcs?.revision.map { (c.id, $0) } }) { a, _ in a }
    } catch {
      diagnostics.append(Diagnostic(severity: .warning, source: path, message: "Revisions unavailable: \(error)"))
      return [:]
    }
  }

  /// Registry packages (SE-0292) have identity `scope.name` and no git URL.
  private static func registryURL(identity: String, url: String, version: String?) -> PackageURL? {
    let parts = identity.split(separator: ".", maxSplits: 1)
    guard parts.count == 2, !url.contains("/") else { return nil }
    return PackageURL.swiftRegistry(scope: String(parts[0]), name: String(parts[1]), version: version)
  }

  /// The filesystem path in `url`, or nil when it is not a local path (`/…`, `C:\…`, `\\…`, `file://…`).
  static func localPath(_ url: String) -> String? {
    if url.hasPrefix("file://") {
      return URL(string: url)?.path ?? String(url.dropFirst("file://".count))
    }
    if url.hasPrefix("/") || url.hasPrefix("\\") { return url }
    let c = Array(url.prefix(3))
    if c.count == 3, c[0].isASCII, c[0].isLetter, c[1] == ":", c[2] == "/" || c[2] == "\\" { return url }
    return nil
  }

  /// `path` relative to `base`, both absolute; walks up with `..` when `path` lies outside `base`.
  static func relative(_ path: String, to base: String) -> RelativePath {
    func segments(_ s: String) -> [Substring] {
      s.replacing("\\", with: "/").split(separator: "/").filter { $0 != "." }
    }
    let p = segments(path)
    let b = segments(base)
    var common = 0
    while common < min(p.count, b.count), p[common] == b[common] { common += 1 }
    let up = Array(repeating: "..", count: b.count - common)
    return RelativePath((up + p[common...].map(String.init)).joined(separator: "/"))
  }
}

// MARK: - SwiftPM output shapes

private struct BOM: Decodable {
  struct Entry: Decodable {
    struct Property: Decodable {
      let name: String
      let value: String?
    }
    let ref: String
    let name: String
    let type: String?
    let properties: [Property]?

    enum CodingKeys: String, CodingKey {
      case ref = "bom-ref", name, type, properties
    }

    var entity: String? { properties?.first { $0.name == "swift-entity" }?.value }
    /// Package identity: the bom-ref is `<identity>` for packages and `<identity>:<Product>` for products.
    var identity: String { String(ref.prefix { $0 != ":" }) }
    var kind: ComponentKind { type.flatMap(ComponentKind.init(rawValue:)) ?? .library }
  }

  struct Dependency: Decodable {
    let ref: String
    let dependsOn: [String]?
  }

  let components: [Entry]
  let dependencies: [Dependency]?
}

private struct DependencyNode: Decodable {
  let identity: String
  let name: String
  let url: String
  let version: String
  let dependencies: [DependencyNode]

  func visit(_ body: (DependencyNode) -> Void) {
    body(self)
    for child in dependencies { child.visit(body) }
  }
}
