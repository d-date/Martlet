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
/// package's URL or path and version, keyed by identity (the bom-ref before `:`). Neither lists targets,
/// so `dump-package` output says which root targets the root products build.
public enum NativeSBOMReader {
  /// - Parameters:
  ///   - packageDump: `swift package dump-package` output for the root package, or nil. Without it, or when it
  ///     cannot be read, only test products are marked test-only.
  ///   - packageDirectory: The root package's directory, relative to the scan root.
  ///   - scanRoot: Absolute path of the scan root, used to make path dependencies relative.
  public static func read(
    cyclonedx: Data, showDependencies: Data, resolved: Data?, packageDump: Data?, packageDirectory: RelativePath,
    scanRoot: String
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

    let manifest = packageDirectory.appending("Package.swift")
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
        if location.escapesRoot {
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
    let rootManifest = packageDump.flatMap { try? JSONDecoder().decode(RootManifest.self, from: $0) }
    for id in testOnly(
      components: components, parents: parents, edges: edges, root: .local(packageDirectory), manifest: rootManifest)
    {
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
  ///
  /// The native SBOM has no targets, so a non-test target that no non-test product builds leaves no trace
  /// there, and what it uses could look test-only. The inference runs only when `manifest` shows every
  /// non-test root target built by a non-test root product.
  private static func testOnly(
    components: [ComponentID: Component], parents: [ComponentID: ComponentID],
    edges: [ComponentID: Set<ComponentID>], root: ComponentID, manifest: RootManifest?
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
    let nonTests = rootProducts.filter { $0.scope != .optional }
    // What an uncovered target uses is unknown; nothing is marked rather than risk dropping a dependency
    // it uses.
    guard !tests.isEmpty, let manifest, manifest.productsBuildEveryNonTestTarget(nonTests.map(\.name)) else {
      return []
    }
    let nonTestIDs = nonTests.map(\.id)
    let used = reach(nonTestIDs)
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
          severity: .warning, source: packageDirectory.appending("Package.resolved"),
          message: "Revisions unavailable: \(plainDescription(error))"))
      return [:]
    }
  }

  static func identity(fromURL url: String) -> String {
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
    guard RelativePath.isAbsolute(url) else { return nil }
    guard url.hasPrefix("file://") else { return url }
    return URL(string: url)?.path ?? String(url.dropFirst("file://".count))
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

/// The parts of `swift package dump-package` output that say which root targets each product builds.
struct RootManifest: Decodable {
  struct Product: Decodable {
    let name: String
    let targets: [String]
  }

  struct Target: Decodable {
    let name: String
    /// `regular`, `executable`, `test`, `macro`, `plugin`, `system` or `binary`.
    let type: String
    /// Targets named by `.target` or `.byName` dependencies; `.product` ones name other packages' products.
    let localDependencies: [String]

    private enum CodingKeys: String, CodingKey { case name, type, dependencies }

    init(from decoder: any Decoder) throws {
      let container = try decoder.container(keyedBy: CodingKeys.self)
      name = try container.decode(String.self, forKey: .name)
      type = try container.decode(String.self, forKey: .type)
      localDependencies = try container.decodeIfPresent([Dependency].self, forKey: .dependencies)?
        .compactMap(\.localName) ?? []
    }
  }

  /// One of `{"byName": [name, condition]}`, `{"target": [name, condition]}` or `{"product": [...]}`.
  private struct Dependency: Decodable {
    let localName: String?

    private struct Key: CodingKey {
      let stringValue: String
      init?(stringValue: String) { self.stringValue = stringValue }
      var intValue: Int? { nil }
      init?(intValue: Int) { nil }
    }

    init(from decoder: any Decoder) throws {
      let container = try decoder.container(keyedBy: Key.self)
      guard let key = container.allKeys.first(where: { $0.stringValue == "byName" || $0.stringValue == "target" })
      else {
        localName = nil
        return
      }
      var values = try container.nestedUnkeyedContainer(forKey: key)
      localName = try values.decode(String.self)
    }
  }

  let products: [Product]
  let targets: [Target]

  /// Whether the products named `productNames` build every non-test target, following local target
  /// dependencies. A name no declared product has is the product SwiftPM synthesizes for the root
  /// executable target of that name.
  func productsBuildEveryNonTestTarget(_ productNames: [String]) -> Bool {
    let targetsByName = Dictionary(targets.map { ($0.name, $0) }) { first, _ in first }
    let productTargets = Dictionary(products.map { ($0.name, $0.targets) }) { first, _ in first }
    var queue = productNames.flatMap { name in
      productTargets[name] ?? (targetsByName[name]?.type == "executable" ? [name] : [])
    }
    var built = Set(queue)
    while let next = queue.popLast() {
      for dependency in targetsByName[next]?.localDependencies ?? []
      where targetsByName[dependency] != nil && built.insert(dependency).inserted {
        queue.append(dependency)
      }
    }
    return targets.allSatisfy { $0.type == "test" || built.contains($0.name) }
  }
}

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
struct ResolvedFile: Decodable {
  struct Object: Decodable { let pins: [ResolvedPin] }
  let pins: [ResolvedPin]?
  let object: Object?
}

struct ResolvedPin: Decodable {
  struct State: Decodable, Equatable {
    let version: String?
    let revision: String?
    let branch: String?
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
