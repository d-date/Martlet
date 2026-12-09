import Foundation
import MartletModel

/// Writes an `SBOMDocument` as a GitHub Dependency Graph snapshot (version 0).
///
/// The output omits `sha`, `ref`, and `job`; the CI workflow adds them with jq before submission,
/// because those values are only known at workflow-run time. Validate the file after adding
/// placeholder values:
///
///     jq '.sha = "0000…" | .ref = "refs/heads/main" | .job = {"id":"0","correlator":"martlet"}'
///
/// See https://docs.github.com/en/rest/dependency-graph/dependency-submission for the full schema.
public struct GitHubSnapshotEncoder: Sendable {
  public init() {}

  public func encode(_ doc: SBOMDocument, _ meta: DocumentMetadata) throws -> Data {
    let snapshot = GHSnapshot(
      version: 0,
      detector: GHDetector(name: "martlet", version: meta.toolVersion, url: "https://github.com/d-date/Martlet"),
      scanned: meta.timestamp,
      manifests: buildManifests(doc.inventory))
    return try encodeJSON(snapshot)
  }

  private func buildManifests(_ inventory: Inventory) -> [String: GHManifest] {
    var result: [String: GHManifest] = [:]
    for section in inventory.sections {
      let key = section.source.string
      result[key] = GHManifest(
        name: key,
        file: GHFile(sourceLocation: key),
        resolved: buildResolved(section: section, inventory: inventory))
    }
    return result
  }

  private func buildResolved(
    section: Inventory.Section, inventory: Inventory
  ) -> [String: GHPackage] {
    // Only what this manifest records: the merged inventory also holds other manifests' edges and scopes.
    // A root that is the section's own project (a SwiftPM package read from its native graph) is not a
    // dependency; the packages it depends on are the direct ones. Other roots without a purl, such as a
    // local npm package or a NuGet project reference, are dependencies themselves.
    // A SwiftPM product has no purl; its edges count as its owning package's, so A.product → B.product
    // is A → B.
    func owner(_ id: ComponentID) -> ComponentID {
      inventory.components[id]?.purl == nil ? inventory.components[id]?.parent ?? id : id
    }
    var edges: [ComponentID: Set<ComponentID>] = [:]
    for (from, tos) in section.edges {
      for to in tos where owner(from) != owner(to) { edges[owner(from), default: []].insert(owner(to)) }
    }
    let project = ComponentID.local(section.project)
    let rootIDs = Set(section.roots.map(owner).flatMap { root in
      root == project ? Array(edges[root, default: []]) : [root]
    })
    // Packages reached only as a root, an edge end, or a product's owner still belong to this manifest.
    var packages: [ComponentID: Scope] = [:]
    for (id, scope) in section.scopes { packages[owner(id)] = max(packages[owner(id)] ?? scope, scope) }
    for id in rootIDs.union(edges.keys).union(edges.values.joined()) where packages[id] == nil {
      packages[id] = inventory.components[id]?.scope ?? .required
    }
    var result: [String: GHPackage] = [:]
    for (id, ownScope) in packages {
      guard let purl = inventory.components[id]?.purl else { continue }
      let purlStr = purl.description
      // relationship: only when the section is complete enough to know direct vs indirect.
      let relationship: String? =
        section.completeness == .complete ? (rootIDs.contains(id) ? "direct" : "indirect") : nil
      let scope = ownScope == .optional ? "development" : "runtime"
      // Dependencies are the purls of edge targets that carry purls; skip no-purl components.
      let deps = edges[id, default: []].sorted().compactMap {
        inventory.components[$0]?.purl?.description
      }
      result[purlStr] = GHPackage(
        packageUrl: purlStr,
        relationship: relationship,
        scope: scope,
        dependencies: deps.isEmpty ? nil : deps)
    }
    return result
  }
}

// MARK: - Wire format

private struct GHSnapshot: Encodable {
  let version: Int
  let detector: GHDetector
  let scanned: Date
  let manifests: [String: GHManifest]
}

private struct GHDetector: Encodable {
  let name: String
  let version: String
  let url: String
}

private struct GHManifest: Encodable {
  let name: String
  let file: GHFile
  let resolved: [String: GHPackage]
}

private struct GHFile: Encodable {
  let sourceLocation: String

  enum CodingKeys: String, CodingKey {
    case sourceLocation = "source_location"
  }
}

private struct GHPackage: Encodable {
  let packageUrl: String
  let relationship: String?
  let scope: String
  let dependencies: [String]?

  enum CodingKeys: String, CodingKey {
    case packageUrl = "package_url"
    case relationship, scope, dependencies
  }
}
