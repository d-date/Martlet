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
    // Components the manifest lists, plus everything reachable from its roots. A manifest without
    // edges (go.mod) lists indirect modules that no root reaches.
    let rootIDs = Set(section.roots)
    var visited: Set<ComponentID> = []
    var queue: [ComponentID] =
      Array(rootIDs) + inventory.components.values.filter { $0.foundIn.contains(section.source) }.map(\.id)
    while let id = queue.first {
      queue.removeFirst()
      guard visited.insert(id).inserted else { continue }
      for target in inventory.edges[id, default: []] where !visited.contains(target) {
        queue.append(target)
      }
    }

    var result: [String: GHPackage] = [:]
    for id in visited {
      guard let component = inventory.components[id], let purl = component.purl else { continue }
      let purlStr = purl.description
      // relationship: only when the section is complete enough to know direct vs indirect.
      let relationship: String? =
        section.completeness == .complete ? (rootIDs.contains(id) ? "direct" : "indirect") : nil
      let scope = component.scope == .optional ? "development" : "runtime"
      // Dependencies are the purls of edge targets that carry purls; skip no-purl components.
      let deps = inventory.edges[id, default: []].sorted().compactMap {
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
