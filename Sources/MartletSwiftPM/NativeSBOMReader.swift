import Foundation
import MartletModel

public struct NativeSBOMError: Error, Equatable, LocalizedError {
  public let message: String

  public var errorDescription: String? { message }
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
      throw NativeSBOMError(message: "cannot read SwiftPM output: \(plainDescription(error))")
    }

    let manifest = packageDirectory.appending(RelativePath("Package.swift"))
    var diagnostics = [
      Diagnostic(
        severity: .note, source: manifest,
        message: "swift package generate-sbom ignores build-time conditionals (platforms, traits); "
          + "the graph may list dependencies a given build does not use")
    ]
    let pins = pinsByIdentity(resolved, packageDirectory: packageDirectory, diagnostics: &diagnostics)

    var nodes: [String: DependencyNode] = [:]
    tree.visit { nodes[$0.identity] = nodes[$0.identity] ?? $0 }

    // Packages first, so products can find their parent.
    var idsByRef: [String: ComponentID] = [:]
    var components: [ComponentID: Component] = [:]
    var incomplete = false
    for entry in bom.components where entry.entity == "swift-package" {
      let identity = entry.identity
      guard let node = nodes[identity] else {
        diagnostics.append(Diagnostic(severity: .warning, source: manifest, message: "Skipped package '\(identity)': not in show-dependencies output"))
        incomplete = true
        continue
      }
      let pin = pins[identity]
      // Branch and revision pins have no version; use the pinned revision, as the Package.resolved
      // cataloger does, so both produce the same ID.
      let version = node.version.flatMap { $0 == "unspecified" ? nil : $0 } ?? pin?.version ?? pin?.revision
      let component: Component
      if identity == tree.identity {
        component = Component(id: .local(packageDirectory), name: node.name, kind: .application, foundIn: [manifest])
      } else if let path = localPath(node.url) {
        let location = relative(path, to: scanRoot)
        // A `../` ID would depend on where the scan root is checked out; skip it as the Package.resolved
        // cataloger skips absolute local pins.
        if location.string == ".." || location.string.hasPrefix("../") {
          diagnostics.append(Diagnostic(severity: .warning, source: manifest, message: "Skipped package '\(identity)': local path '\(path)' is outside the scan root"))
          incomplete = true
          continue
        }
        component = Component(id: .local(location), name: node.name, version: version, foundIn: [manifest])
      } else if let purl = PackageURL.swift(gitURL: node.url, version: version) {
        component = Component(
          id: .purl(purl), purl: purl, name: node.name, version: version,
          vcs: VCSReference(url: node.url, revision: pin?.revision), foundIn: [manifest])
      } else if let purl = registryURL(identity: identity, url: node.url, version: version) {
        component = Component(id: .purl(purl), purl: purl, name: node.name, version: version, foundIn: [manifest])
      } else {
        diagnostics.append(Diagnostic(severity: .warning, source: manifest, message: "Skipped package '\(identity)': cannot derive a package URL from '\(removingUserinfo(node.url))'"))
        incomplete = true
        continue
      }
      if component.purl != nil, version == nil {
        // Without its pin's revision a branch or revision pin gets an ID that `--no-swift` does not give it.
        diagnostics.append(Diagnostic(severity: .warning, source: manifest, message: "Package '\(identity)' has no version: its pinned revision is not in Package.resolved"))
        incomplete = true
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
      // A test product (native scope `excluded`) is dev-only, like an npm dev dependency, even when
      // `testOnly` cannot tell what else only tests use.
      components[id] = Component(
        id: id, name: entry.name, version: package.version, kind: entry.kind,
        scope: entry.scope == "excluded" ? .optional : .required, parent: packageID, foundIn: [manifest])
    }

    var edges: [ComponentID: Set<ComponentID>] = [:]
    var unknownRefs: Set<String> = []
    for dependency in bom.dependencies ?? [] {
      let dependsOn = dependency.dependsOn ?? []
      guard let from = idsByRef[dependency.ref] else {
        unknownRefs.insert(dependency.ref)
        continue
      }
      unknownRefs.formUnion(dependsOn.filter { idsByRef[$0] == nil })
      // A package's edge to its own product is expressed by `parent` instead.
      let targets = dependsOn.compactMap { idsByRef[$0] }.filter { parents[$0] != from }
      if !targets.isEmpty { edges[from, default: []].formUnion(targets) }
    }
    for id in testOnly(components: components, parents: parents, edges: edges, root: .local(packageDirectory)) {
      components[id]?.scope = .optional
    }
    for ref in unknownRefs.sorted() {
      diagnostics.append(
        Diagnostic(severity: .warning, source: manifest, message: "Dropped dependencies of or on unknown reference '\(ref)'"))
      incomplete = true
    }

    return CatalogResult(
      ecosystem: .swiftpm, source: manifest, roots: [.local(packageDirectory)],
      components: components.values.sorted { $0.id < $1.id }, edges: edges,
      completeness: incomplete
        ? .incomplete(reason: "some SwiftPM packages or dependency references could not be identified") : .complete,
      diagnostics: diagnostics)
  }

  /// Test products (already `.optional`) and what only they reach, which become `.optional` like npm
  /// dev dependencies. The native SBOM marks only the test product itself; a package that only tests use
  /// stays `required` there and is listed among the root package's dependencies.
  ///
  /// Reachability follows product edges: from the root package's products, split into test products and
  /// the rest. A package is used when one of its products is reached.
  private static func testOnly(
    components: [ComponentID: Component], parents: [ComponentID: ComponentID],
    edges: [ComponentID: Set<ComponentID>], root: ComponentID
  ) -> Set<ComponentID> {
    let rootProducts = components.values.filter { $0.parent == root }
    func reach(_ seeds: [ComponentID]) -> Set<ComponentID> {
      var seen = Set(seeds)
      var queue = seeds
      while let next = queue.popLast() {
        for target in edges[next, default: []] where parents[target] != nil && seen.insert(target).inserted {
          queue.append(target)
        }
      }
      return seen
    }
    let tests = rootProducts.filter { $0.scope == .optional }.map(\.id)
    let nonTests = rootProducts.filter { $0.scope != .optional }.map(\.id)
    // Plain targets that no product exposes leave no trace in the native SBOM, so what the package's own
    // code uses is unknown; nothing is marked rather than risk dropping a dependency it uses.
    guard !tests.isEmpty, !nonTests.isEmpty else { return [] }
    let used = reach(nonTests)
    let usedPackages = Set(used.compactMap { parents[$0] }).union([root])
    // A package only tests reach is test-only as a whole: its other products, and what only they
    // reach, are test-only too. Repeat until no new package turns up.
    var testProducts = reach(tests).subtracting(used)
    var testPackages: Set<ComponentID> = []
    while true {
      let packages = Set(testProducts.compactMap { parents[$0] }).subtracting(usedPackages)
      guard packages != testPackages else { break }
      testPackages = packages
      let siblings = parents.filter { packages.contains($0.value) }.map(\.key)
      testProducts.formUnion(reach(siblings).subtracting(used))
    }
    return testProducts.union(tests).union(testPackages)
  }

  /// Pinned version and revision per package identity from `Package.resolved`. v1 files have no
  /// identity, so it is derived from the repository URL as SwiftPM does: the last path component,
  /// without `.git`, lowercased.
  private static func pinsByIdentity(
    _ resolved: Data?, packageDirectory: RelativePath, diagnostics: inout [Diagnostic]
  ) -> [String: ResolvedPin.State] {
    guard let resolved else { return [:] }
    do {
      let file = try JSONDecoder().decode(ResolvedFile.self, from: resolved)
      let pins = (file.pins ?? file.object?.pins ?? []).compactMap { pin -> (String, ResolvedPin.State)? in
        guard let identity = pin.identity ?? pin.repositoryURL.map(identity(fromURL:)) else { return nil }
        return (identity, pin.state)
      }
      return Dictionary(pins) { a, _ in a }
    } catch {
      diagnostics.append(
        Diagnostic(
          severity: .warning, source: packageDirectory.appending(RelativePath("Package.resolved")),
          message: "Revisions unavailable: \(plainDescription(error))"))
      return [:]
    }
  }

  private static func identity(fromURL url: String) -> String {
    var last = url.split(whereSeparator: { $0 == "/" || $0 == ":" }).last.map(String.init) ?? url
    if last.hasSuffix(".git") { last.removeLast(4) }
    return last.lowercased()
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
    /// `excluded` marks test products.
    let scope: String?
    let properties: [Property]?

    enum CodingKeys: String, CodingKey {
      case ref = "bom-ref", name, type, scope, properties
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

/// The parts of `Package.resolved` (v1: `object.pins`; v2/v3: `pins`) needed to look up pins by identity.
private struct ResolvedFile: Decodable {
  struct Object: Decodable { let pins: [ResolvedPin] }
  let pins: [ResolvedPin]?
  let object: Object?
}

private struct ResolvedPin: Decodable {
  struct State: Decodable {
    let version: String?
    let revision: String?
  }
  let identity: String?
  let repositoryURL: String?
  let state: State
}

private struct DependencyNode: Decodable {
  let identity: String
  let name: String
  let url: String
  let version: String?
  let dependencies: [DependencyNode]

  func visit(_ body: (DependencyNode) -> Void) {
    body(self)
    for child in dependencies { child.visit(body) }
  }
}
