import Foundation
import MartletModel

/// Reads `packages.lock.json` (NuGet lock file format version 1 and 2) into a full graph.
///
/// Each `dependencies` section is keyed by TFM (target framework moniker), optionally with a RID
/// (runtime identifier) suffix like `net8.0/win-x64`. One component is produced per unique
/// (id, resolved version) pair, merged across all TFM and TFM/RID sections.
public struct NuGetPackagesLockCataloger: Cataloger {
  public init() {}

  public var ecosystem: Ecosystem { .nuget }

  public func accepts(_ path: RelativePath) -> Bool {
    path.lastComponent == "packages.lock.json"
  }

  public func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult {
    let fileName = file.path.lastComponent
    let lock: Lock
    do {
      lock = try JSONDecoder().decode(Lock.self, from: file.data)
    } catch {
      throw CatalogerError.malformed("\(fileName): \(plainDescription(error))")
    }

    // "lowercased(id)@version" → ComponentID; deduplicates across TFM sections.
    var mergeKeys: [String: ComponentID] = [:]
    var components: [ComponentID: Component] = [:]
    var roots: Set<ComponentID> = []
    var edges: [ComponentID: Set<ComponentID>] = [:]
    var diagnostics: [Diagnostic] = []
    func warn(_ message: String) {
      diagnostics.append(Diagnostic(severity: .warning, source: file.path, message: message))
    }

    // Sorted so the spelling kept for an id is the one in the first TFM section, every run.
    let named = lock.dependencies.sorted { $0.key < $1.key }.map { (name: $0.key, packages: $0.value.sorted { $0.key < $1.key }) }
    let sections = named.map(\.packages)

    // Pass 1: build components and collect roots.
    for packages in sections {
      for (id, entry) in packages {
        if entry.isProject {
          let compID = projectID(id, in: file.path)
          if components[compID] == nil {
            components[compID] = Component(
              id: compID, name: id, scope: .required, foundIn: [file.path])
          }
          roots.insert(compID)
        } else if let resolved = entry.resolved {
          let mergeKey = "\(id.lowercased())@\(resolved)"
          let purl = PackageURL.nuget(id: id, version: resolved)
          let compID: ComponentID
          if let existing = mergeKeys[mergeKey] {
            compID = existing
          } else {
            compID = .purl(purl)
            mergeKeys[mergeKey] = compID
          }

          var hashes: Set<Hash> = []
          if let contentHash = entry.contentHash, let h = sha512Hash(from: contentHash) {
            hashes.insert(h)
          }

          let incoming = Component(
            id: compID, purl: purl, name: id, version: resolved,
            scope: .required, hashes: hashes, foundIn: [file.path])

          if var existing = components[compID] {
            existing.hashes.formUnion(incoming.hashes)
            existing.foundIn.formUnion(incoming.foundIn)
            components[compID] = existing
          } else {
            components[compID] = incoming
          }

          if entry.isDirect {
            roots.insert(compID)
          }
        } else {
          warn("Skipped '\(id)': no resolved version")
        }
      }
    }

    // Pass 2: build edges within each TFM section. A TFM/RID section lists only the packages with
    // runtime-specific assets, so a dependency it does not list resolves in its TFM's section.
    var lookups: [String: [String: ComponentID]] = [:]
    for (name, packages) in named {
      var lookup: [String: ComponentID] = [:]
      for (id, entry) in packages {
        let lowerId = id.lowercased()
        if entry.isProject {
          lookup[lowerId] = projectID(id, in: file.path)
        } else if let resolved = entry.resolved, let compID = mergeKeys["\(lowerId)@\(resolved)"] {
          lookup[lowerId] = compID
        }
      }
      lookups[name] = lookup
    }
    for (name, packages) in named {
      let own = lookups[name, default: [:]]
      let framework = name.split(separator: "/", maxSplits: 1).first.map(String.init) ?? name
      let base = framework == name ? [:] : lookups[framework, default: [:]]
      for (id, entry) in packages {
        guard let deps = entry.dependencies, !deps.isEmpty, let fromID = own[id.lowercased()] else { continue }
        for (depId, _) in deps {
          guard let toID = own[depId.lowercased()] ?? base[depId.lowercased()] else {
            warn("Dropped the dependency of '\(id)' on '\(depId)', which the lock file does not list")
            continue
          }
          if toID != fromID { edges[fromID, default: []].insert(toID) }
        }
      }
    }

    return CatalogResult(
      ecosystem: .nuget, source: file.path, roots: roots.sorted(),
      components: components.values.sorted { $0.id < $1.id }, edges: edges,
      completeness: diagnostics.isEmpty
        ? .complete : .incomplete(reason: "some packages.lock.json entries could not be resolved"),
      diagnostics: diagnostics,
      project: file.path.directory)
  }
}

// MARK: - Helpers

/// The lock file names a referenced project but not its directory, so the id is scoped to the lock
/// file and kept out of the `file:` space, where it could merge with an unrelated directory.
private func projectID(_ name: String, in lockFile: RelativePath) -> ComponentID {
  ComponentID(rawValue: "nuget-project:\(lockFile.string):\(name.lowercased())")
}

/// Decodes a NuGet `contentHash` (base64 SHA-512) into a `Hash`. Returns `nil` for invalid input.
private func sha512Hash(from base64: String) -> Hash? {
  guard let data = Data(base64Encoded: base64), data.count == 64 else { return nil }
  let hex = data.map { String(format: "%02x", $0) }.joined()
  return Hash(algorithm: .sha512, hex: hex)
}

// MARK: - Lock file schema

private struct Lock: Decodable {
  let version: Int
  let dependencies: [String: [String: PackageEntry]]
}

private struct PackageEntry: Decodable {
  let type: String
  let resolved: String?
  let contentHash: String?
  let dependencies: [String: String]?

  /// True for entries declared directly in the project file; CentralTransitive is managed
  /// via Directory.Packages.props and is transitive, not a project-declared root.
  var isDirect: Bool { type == "Direct" }
  var isProject: Bool { type == "Project" }
}
